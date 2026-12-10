//! Deterministic authorization. Callers must authenticate identity and network evidence.
mod policy_error;
pub use policy_error::PolicyError;
// Construct diagnostics only on a failed check.
macro_rules! issue {
    ($reason:literal $(, $part:expr)* $(,)?) => {
        PolicyError { reason: $reason, path: vec![$($part.to_string()),*] }
    };
}
macro_rules! check {
    ($condition:expr, $reason:literal $(, $part:expr)* $(,)?) => {
        if !$condition { return Err(issue!($reason $(, $part)*)); }
    };
}
pub mod kubernetes_authorization;
use anyhow::{Result, ensure};
use guard_core::prefix::PrefixTrie;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::IpAddr,
};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kubernetes_authorization: Option<kubernetes_authorization::KubernetesAuthorization>,
    pub information_classes: Vec<String>,
    pub services: BTreeMap<String, Service>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub resources: BTreeMap<String, Resource>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    /// Explicit opt-in for API-server authorization without client network evidence.
    #[serde(default, skip_serializing_if = "AuthorizationContext::is_default")]
    pub authorization_context: AuthorizationContext,
    pub permissions: Vec<String>,
    pub roles: BTreeMap<String, Role>,
    pub users: BTreeMap<String, Vec<String>>,
    /// Canonical Hopae Workload subjects only; never falls back to `users`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub workload_users: BTreeMap<String, Vec<String>>,
    /// Canonical Human metadata only; never falls back to other principal maps.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub human_users: BTreeMap<String, Vec<String>>,
    pub networks: Vec<Network>,
    #[serde(default = "yes")]
    pub require_guard: bool,
}
/// Native policy applicability, never selected by request headers or claims.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorizationContext {
    #[default]
    NetworkAndGuard,
    KubernetesApi,
}
impl AuthorizationContext {
    fn is_default(&self) -> bool {
        *self == Self::NetworkAndGuard
    }
}
/// Metadata label selected by a server-owned Kubernetes API identity mapping.
/// Parsing validates its namespace only: this is NOT authenticated identity,
/// a Hopae principal, a receipt, an assurance claim or an authorization capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KubernetesApiSubject<'a>(&'a str);
impl<'a> KubernetesApiSubject<'a> {
    pub fn parse(subject: &'a str) -> Result<Self> {
        ensure!(
            kubernetes_api_subject(subject),
            "invalid Kubernetes API subject"
        );
        Ok(Self(subject))
    }
    pub fn as_str(self) -> &'a str {
        self.0
    }
}
fn kubernetes_api_subject(subject: &str) -> bool {
    policy_identifier(subject)
        && subject
            .strip_prefix("k8sapi:")
            .is_some_and(|suffix| !suffix.is_empty())
}
/// Native resource metadata: request callers select an action, never its class.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resource {
    pub service: String,
    pub information_class: String,
    pub actions: BTreeMap<String, String>,
    #[serde(default)]
    pub minimum_aal: u8,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceDecision {
    UnknownResource,
    UnknownAction,
    Decided(Decision),
}
struct CompiledResource {
    metadata: Resource,
    actions: HashMap<String, u64>,
    class: u64,
}
fn yes() -> bool {
    true
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Role {
    pub permissions: Vec<String>,
    pub information_classes: Vec<String>,
    #[serde(default)]
    pub inherits: Vec<String>,
    #[serde(default)]
    pub minimum_aal: u8,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    pub cidr: IpNet,
    pub roles: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardEvidence {
    EnforcedAllow,
    Deny,
    Observe,
    Unavailable,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    UnknownService,
    Guest,
    NetworkGuest,
    PermissionDenied,
    ClassDenied,
    AssuranceDenied,
    GuardDenied,
    GuardUnavailable,
}
#[derive(Clone, Copy, Default)]
struct Rights {
    permissions: u64,
    classes: u64,
    aal: u8,
}
impl Rights {
    fn union(self, other: Self) -> Self {
        Self {
            permissions: self.permissions | other.permissions,
            classes: self.classes | other.classes,
            aal: self.aal.max(other.aal),
        }
    }
}
pub struct CompiledPolicy {
    kubernetes_authorization: kubernetes_authorization::CompiledMapping,
    services: HashMap<String, CompiledService>,
    classes: HashMap<String, u64>,
    resources: HashMap<String, CompiledResource>,
}
struct CompiledService {
    permissions: HashMap<String, u64>,
    users: HashMap<String, Rights>,
    workload_users: HashMap<String, Rights>,
    human_users: HashMap<String, Rights>,
    networks: PrefixTrie<Rights>,
    hosts: HashMap<IpAddr, Rights>,
    require_guard: bool,
    authorization_context: AuthorizationContext,
}
/// Canonical Human subject metadata, never authentication or permission evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HumanSubject<'a>(&'a str);
impl<'a> HumanSubject<'a> {
    pub fn parse(subject: &'a str) -> Result<Self> {
        ensure!(
            subject
                .strip_prefix("human1:")
                .is_some_and(|digest| digest.len() == 64
                    && digest
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))),
            "invalid Human subject"
        );
        Ok(Self(subject))
    }
    pub fn as_str(self) -> &'a str {
        self.0
    }
}
/// Canonical public identity encoding, not authentication evidence.
pub fn workload_subject(s: &str) -> bool {
    s.strip_prefix("s_").is_some_and(|digest| {
        digest.len() == 48
            && digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}
/// Identifier accepted in native policies and for legacy decision subjects.
pub fn policy_identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
}
const MAX_POLICY_AAL: u8 = 2;
fn vocabulary(values: &[String]) -> Result<HashMap<String, u64>, PolicyError> {
    check!(
        !values.is_empty() && values.len() <= 64,
        "vocabulary must contain 1..64 entries"
    );
    let mut result = HashMap::new();
    for (i, v) in values.iter().enumerate() {
        check!(
            policy_identifier(v) && result.insert(v.clone(), 1u64 << i).is_none(),
            "invalid or duplicate vocabulary",
            i
        );
    }
    Ok(result)
}
fn mask(values: &[String], vocabulary: &HashMap<String, u64>) -> Result<u64, PolicyError> {
    check!(values.len() <= 64, "too many rights");
    let mut seen = BTreeSet::new();
    let mut result = 0;
    for (i, value) in values.iter().enumerate() {
        check!(seen.insert(value), "duplicate right", i);
        result |= *vocabulary
            .get(value)
            .ok_or_else(|| issue!("unknown right", i))?;
    }
    Ok(result)
}
fn resolve_role(
    id: &str,
    service: &Service,
    permissions: &HashMap<String, u64>,
    classes: &HashMap<String, u64>,
    visiting: &mut BTreeSet<String>,
    done: &mut HashMap<String, Rights>,
) -> Result<Rights, PolicyError> {
    if id == "guest" {
        return Ok(Rights::default());
    }
    if let Some(rights) = done.get(id) {
        return Ok(*rights);
    }
    check!(visiting.insert(id.to_owned()), "role inheritance cycle");
    let role = service
        .roles
        .get(id)
        .ok_or_else(|| issue!("unknown role"))?;
    check!(role.inherits.len() <= 8, "too many parents", id, "inherits");
    check!(
        role.minimum_aal <= MAX_POLICY_AAL,
        "minimum_aal must be 0, 1 or 2",
        id,
        "minimum_aal"
    );
    let mut rights = Rights {
        permissions: mask(&role.permissions, permissions)
            .map_err(|e| e.under(&[id, "permissions"]))?,
        classes: mask(&role.information_classes, classes)
            .map_err(|e| e.under(&[id, "information_classes"]))?,
        aal: role.minimum_aal,
    };
    let mut parents = BTreeSet::new();
    for (i, parent) in role.inherits.iter().enumerate() {
        check!(
            parents.insert(parent),
            "duplicate parent",
            id,
            "inherits",
            i
        );
        let inherited = resolve_role(parent, service, permissions, classes, visiting, done)
            .map_err(|error| {
                if error.path.is_empty() {
                    error.under(&[id, "inherits", &i.to_string()])
                } else {
                    error
                }
            })?;
        rights = rights.union(inherited);
    }
    visiting.remove(id);
    done.insert(id.to_owned(), rights);
    Ok(rights)
}
fn assignment(ids: &[String], roles: &HashMap<String, Rights>) -> Result<Rights, PolicyError> {
    check!(
        !ids.is_empty() && ids.len() <= 8,
        "assignment must contain 1..8 roles"
    );
    check!(
        !ids.iter().any(|id| id == "guest") || ids.len() == 1,
        "guest cannot be combined with roles"
    );
    let mut seen = BTreeSet::new();
    let mut rights = Rights::default();
    for (i, id) in ids.iter().enumerate() {
        check!(seen.insert(id), "duplicate assigned role", i);
        rights = rights.union(
            *roles
                .get(id)
                .ok_or_else(|| issue!("unknown assigned role", i))?,
        );
    }
    Ok(rights)
}
impl Policy {
    pub fn compile(&self) -> Result<CompiledPolicy> {
        Ok(self.compile_with_location()?)
    }

    /// Compile the policy, identifying the first rejected field for an administrator.
    pub fn compile_with_location(&self) -> Result<CompiledPolicy, PolicyError> {
        check!(self.version == 1, "unsupported policy version", "version");
        check!(self.services.len() <= 128, "too many services", "services");
        let classes =
            vocabulary(&self.information_classes).map_err(|e| e.under(&["information_classes"]))?;
        let mut services = HashMap::new();
        let mut total_users = 0usize;
        let mut total_networks = 0usize;
        for (id, service) in &self.services {
            check!(
                policy_identifier(id),
                "invalid service name",
                "services",
                id
            );
            check!(
                service.roles.len() <= 64,
                "too many roles",
                "services",
                id,
                "roles"
            );
            if service.authorization_context == AuthorizationContext::KubernetesApi {
                check!(
                    !service.require_guard
                        && service.networks.is_empty()
                        && service.workload_users.is_empty()
                        && service.human_users.is_empty(),
                    "Kubernetes API context forbids network/guard requirements and typed assignments",
                    "services",
                    id,
                    "authorization_context"
                );
                check!(
                    service
                        .users
                        .keys()
                        .all(|subject| kubernetes_api_subject(subject)),
                    "Kubernetes API context requires namespaced API subjects",
                    "services",
                    id,
                    "users"
                );
            }
            total_users +=
                service.users.len() + service.workload_users.len() + service.human_users.len();
            total_networks += service.networks.len();
            check!(
                total_users <= 65536 && total_networks <= 65536,
                "policy assignment limit",
                "services",
                id
            );
            let permissions = vocabulary(&service.permissions)
                .map_err(|e| e.under(&["services", id, "permissions"]))?;
            check!(
                !service.roles.contains_key("guest"),
                "guest is reserved",
                "services",
                id,
                "roles",
                "guest"
            );
            let mut roles = HashMap::from([("guest".to_owned(), Rights::default())]);
            for role in service.roles.keys() {
                check!(
                    policy_identifier(role),
                    "invalid role name",
                    "services",
                    id,
                    "roles",
                    role
                );
                resolve_role(
                    role,
                    service,
                    &permissions,
                    &classes,
                    &mut BTreeSet::new(),
                    &mut roles,
                )
                .map_err(|e| e.under(&["services", id, "roles"]))?;
            }
            let mut users = HashMap::new();
            for (subject, ids) in &service.users {
                check!(
                    policy_identifier(subject),
                    "invalid subject",
                    "services",
                    id,
                    "users",
                    subject
                );
                users.insert(
                    subject.clone(),
                    assignment(ids, &roles)
                        .map_err(|e| e.under(&["services", id, "users", subject]))?,
                );
            }
            let mut workload_users = HashMap::new();
            for (subject, ids) in &service.workload_users {
                check!(
                    workload_subject(subject),
                    "invalid workload subject",
                    "services",
                    id,
                    "workload_users",
                    subject
                );
                workload_users.insert(
                    subject.clone(),
                    assignment(ids, &roles)
                        .map_err(|e| e.under(&["services", id, "workload_users", subject]))?,
                );
            }
            let mut human_users = HashMap::new();
            for (subject, ids) in &service.human_users {
                check!(
                    HumanSubject::parse(subject).is_ok(),
                    "invalid Human subject",
                    "services",
                    id,
                    "human_users",
                    subject
                );
                human_users.insert(
                    subject.clone(),
                    assignment(ids, &roles)
                        .map_err(|e| e.under(&["services", id, "human_users", subject]))?,
                );
            }
            let mut networks = PrefixTrie::default();
            let mut hosts = HashMap::new();
            for (i, network) in service.networks.iter().enumerate() {
                let cidr = network.cidr.trunc();
                check!(
                    cidr == network.cidr,
                    "network has host bits",
                    "services",
                    id,
                    "networks",
                    i,
                    "cidr"
                );
                let rights = assignment(&network.roles, &roles)
                    .map_err(|e| e.under(&["services", id, "networks", &i.to_string(), "roles"]))?;
                let exact = matches!(cidr, IpNet::V4(n) if n.prefix_len() == 32)
                    || matches!(cidr, IpNet::V6(n) if n.prefix_len() == 128);
                let previous = if exact {
                    hosts.insert(cidr.addr().to_canonical(), rights)
                } else {
                    networks.insert(cidr, rights)
                };
                check!(
                    previous.is_none(),
                    "duplicate network",
                    "services",
                    id,
                    "networks",
                    i,
                    "cidr"
                );
            }
            services.insert(
                id.clone(),
                CompiledService {
                    permissions,
                    users,
                    workload_users,
                    human_users,
                    networks,
                    hosts,
                    require_guard: service.require_guard,
                    authorization_context: service.authorization_context,
                },
            );
        }
        check!(
            self.resources.len() <= 65536,
            "resource catalog capacity",
            "resources"
        );
        let mut resources = HashMap::new();
        let mut total_actions = 0usize;
        for (id, resource) in &self.resources {
            check!(
                policy_identifier(id),
                "invalid resource name",
                "resources",
                id
            );
            check!(
                resource.minimum_aal <= MAX_POLICY_AAL,
                "minimum_aal must be 0, 1 or 2",
                "resources",
                id,
                "minimum_aal"
            );
            check!(
                !resource.actions.is_empty() && resource.actions.len() <= 64,
                "expected 1..64 actions",
                "resources",
                id,
                "actions"
            );
            total_actions += resource.actions.len();
            check!(
                total_actions <= 65536,
                "resource action capacity",
                "resources",
                id,
                "actions"
            );
            let service = services
                .get(&resource.service)
                .ok_or_else(|| issue!("unknown resource service", "resources", id, "service"))?;
            let class = *classes.get(&resource.information_class).ok_or_else(|| {
                issue!(
                    "unknown resource class",
                    "resources",
                    id,
                    "information_class"
                )
            })?;
            let mut actions = HashMap::new();
            for (action, permission) in &resource.actions {
                check!(
                    policy_identifier(action),
                    "invalid resource action",
                    "resources",
                    id,
                    "actions",
                    action
                );
                actions.insert(
                    action.clone(),
                    *service.permissions.get(permission).ok_or_else(|| {
                        issue!(
                            "unknown resource permission",
                            "resources",
                            id,
                            "actions",
                            action
                        )
                    })?,
                );
            }
            resources.insert(
                id.clone(),
                CompiledResource {
                    metadata: resource.clone(),
                    actions,
                    class,
                },
            );
        }
        let mut compiled = CompiledPolicy {
            services,
            classes,
            resources,
            kubernetes_authorization: Default::default(),
        };
        if let Some(mapping) = &self.kubernetes_authorization {
            compiled.kubernetes_authorization = mapping
                .compile(&compiled)
                .map_err(|e| e.under(&["kubernetes_authorization"]))?;
        }
        Ok(compiled)
    }
}
enum Principal<'a> {
    Legacy(&'a str),
    Workload(&'a str),
    Human(&'a str),
}
fn evaluate_rights(
    service: &CompiledService,
    user: Option<&Rights>,
    ip: IpAddr,
    permission: impl FnOnce() -> Option<u64>,
    class: impl FnOnce() -> Option<u64>,
    assurance: (u8, u8),
    guard: GuardEvidence,
) -> Decision {
    if service.authorization_context != AuthorizationContext::NetworkAndGuard {
        return Decision::PermissionDenied;
    }
    if guard == GuardEvidence::Deny {
        return Decision::GuardDenied;
    }
    if service.require_guard && guard != GuardEvidence::EnforcedAllow {
        return Decision::GuardUnavailable;
    }
    let Some(user) = user else {
        return Decision::Guest;
    };
    if user.permissions == 0 {
        return Decision::Guest;
    }
    let Some(network) = service
        .hosts
        .get(&ip.to_canonical())
        .or_else(|| service.networks.longest(ip))
    else {
        return Decision::NetworkGuest;
    };
    evaluate_entitlements(
        user.permissions & network.permissions,
        user.classes & network.classes,
        user.aal.max(network.aal),
        permission,
        class,
        assurance,
    )
}
fn evaluate_entitlements(
    permissions: u64,
    classes: u64,
    minimum_aal: u8,
    permission: impl FnOnce() -> Option<u64>,
    class: impl FnOnce() -> Option<u64>,
    assurance: (u8, u8),
) -> Decision {
    let Some(permission) = permission() else {
        return Decision::PermissionDenied;
    };
    if permissions & permission == 0 {
        return Decision::PermissionDenied;
    }
    let Some(class) = class() else {
        return Decision::ClassDenied;
    };
    if classes & class == 0 {
        return Decision::ClassDenied;
    }
    if assurance.0 > 3 || assurance.0 < minimum_aal.max(assurance.1) {
        return Decision::AssuranceDenied;
    }
    Decision::Allow
}
impl CompiledPolicy {
    /// Evaluate an explicitly network-free Kubernetes API catalog context at AAL0.
    /// The caller must authenticate the API server, resolve an exact server-owned
    /// identity/resource mapping, and fence the current policy/source publication.
    /// This pure compiler method establishes none of those facts. Ordinary services
    /// never enter this path, and it creates no receipt or permission capability.
    pub fn evaluate_kubernetes_api_resource(
        &self,
        service: &str,
        resource: &str,
        action: &str,
        subject: KubernetesApiSubject<'_>,
    ) -> ResourceDecision {
        let Some(resource) = self.resources.get(resource) else {
            return ResourceDecision::UnknownResource;
        };
        if resource.metadata.service != service {
            return ResourceDecision::Decided(Decision::UnknownService);
        }
        let service = &self.services[&resource.metadata.service];
        if service.authorization_context != AuthorizationContext::KubernetesApi {
            return ResourceDecision::Decided(Decision::PermissionDenied);
        }
        let Some(permission) = resource.actions.get(action) else {
            return ResourceDecision::UnknownAction;
        };
        let Some(user) = service
            .users
            .get(subject.as_str())
            .filter(|user| user.permissions != 0)
        else {
            return ResourceDecision::Decided(Decision::Guest);
        };
        ResourceDecision::Decided(evaluate_entitlements(
            user.permissions,
            user.classes,
            user.aal,
            || Some(*permission),
            || Some(resource.class),
            (0, resource.metadata.minimum_aal),
        ))
    }
    pub fn resource_metadata(&self, resource: &str) -> Option<&Resource> {
        self.resources.get(resource).map(|r| &r.metadata)
    }
    /// Bind a native gateway service scope to the catalog before evaluating rights.
    /// Callers must obtain the service from trusted route/authentication context.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_scoped_resource(
        &self,
        service: &str,
        resource: &str,
        action: &str,
        subject: &str,
        ip: IpAddr,
        aal: u8,
        guard: GuardEvidence,
    ) -> ResourceDecision {
        let Some(resource) = self.resources.get(resource) else {
            return ResourceDecision::UnknownResource;
        };
        if resource.metadata.service != service {
            return ResourceDecision::Decided(Decision::UnknownService);
        }
        self.evaluate_catalog_entry(resource, action, Principal::Legacy(subject), ip, aal, guard)
    }
    /// Resource class and minimum assurance are owned by the compiled catalog.
    pub fn evaluate_resource(
        &self,
        resource: &str,
        action: &str,
        subject: &str,
        ip: IpAddr,
        aal: u8,
        guard: GuardEvidence,
    ) -> ResourceDecision {
        let Some(resource) = self.resources.get(resource) else {
            return ResourceDecision::UnknownResource;
        };
        self.evaluate_catalog_entry(resource, action, Principal::Legacy(subject), ip, aal, guard)
    }
    /// Native Workload-only resource evaluation. The caller must authenticate the
    /// Workload and bind service/subject before using this deterministic compiler.
    /// Workloads have AAL0; client assurance claims cannot elevate this entrypoint.
    /// Legacy `users` assignments are never consulted.
    pub fn evaluate_scoped_workload_resource(
        &self,
        service: &str,
        resource: &str,
        action: &str,
        subject: &str,
        ip: IpAddr,
        guard: GuardEvidence,
    ) -> ResourceDecision {
        let Some(resource) = self.resources.get(resource) else {
            return ResourceDecision::UnknownResource;
        };
        if resource.metadata.service != service {
            return ResourceDecision::Decided(Decision::UnknownService);
        }
        self.evaluate_catalog_entry(resource, action, Principal::Workload(subject), ip, 0, guard)
    }
    /// Pure scoped Human metadata evaluation; callers own actual authentication.
    /// Only actual verified AAL1/2 may be supplied at an enforcement boundary.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_scoped_human_resource(
        &self,
        service: &str,
        resource: &str,
        action: &str,
        subject: &str,
        ip: IpAddr,
        aal: u8,
        guard: GuardEvidence,
    ) -> ResourceDecision {
        let Some(resource) = self.resources.get(resource) else {
            return ResourceDecision::UnknownResource;
        };
        if resource.metadata.service != service
            || self.services[service].authorization_context != AuthorizationContext::NetworkAndGuard
        {
            return ResourceDecision::Decided(Decision::UnknownService);
        }
        if HumanSubject::parse(subject).is_err() {
            return ResourceDecision::Decided(Decision::Guest);
        }
        if !matches!(aal, 1 | 2) {
            return ResourceDecision::Decided(Decision::AssuranceDenied);
        }
        self.evaluate_catalog_entry(resource, action, Principal::Human(subject), ip, aal, guard)
    }
    fn evaluate_catalog_entry(
        &self,
        resource: &CompiledResource,
        action: &str,
        subject: Principal<'_>,
        ip: IpAddr,
        aal: u8,
        guard: GuardEvidence,
    ) -> ResourceDecision {
        let Some(permission) = resource.actions.get(action) else {
            return ResourceDecision::UnknownAction;
        };
        let service = &self.services[&resource.metadata.service];
        ResourceDecision::Decided(evaluate_rights(
            service,
            match subject {
                Principal::Legacy(subject) => service.users.get(subject),
                Principal::Workload(subject) => service.workload_users.get(subject),
                Principal::Human(subject) => service.human_users.get(subject),
            },
            ip,
            || Some(*permission),
            || Some(resource.class),
            (aal, resource.metadata.minimum_aal),
            guard,
        ))
    }
    /// Allocation-free evaluation over immutable policy. Never accept client claims as evidence.
    // Explicit trusted evidence and route scope remain separate at the enforcement boundary.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate(
        &self,
        service_id: &str,
        subject: &str,
        ip: IpAddr,
        permission: &str,
        information_class: &str,
        aal: u8,
        guard: GuardEvidence,
    ) -> Decision {
        let Some(service) = self.services.get(service_id) else {
            return Decision::UnknownService;
        };
        evaluate_rights(
            service,
            service.users.get(subject),
            ip,
            || service.permissions.get(permission).copied(),
            || self.classes.get(information_class).copied(),
            (aal, 0),
            guard,
        )
    }
}
