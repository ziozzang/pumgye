//! Policy validation locations. Map keys used for lookup can contain private identities.
use std::fmt;

pub struct PolicyError {
    pub reason: &'static str,
    /// Components relative to the policy object, for locating the submitted value.
    pub path: Vec<String>,
}

impl PolicyError {
    pub(crate) fn under(mut self, prefix: &[&str]) -> Self {
        self.path
            .splice(0..0, prefix.iter().map(|s| (*s).to_owned()));
        self
    }

    /// Only well-formed policy identifiers may appear in operator output. Assignment
    /// keys identify principals and are always suppressed, including well-formed ones.
    pub fn field(&self) -> String {
        let mut field = String::from("/policy");
        for (i, part) in self.path.iter().enumerate() {
            field.push('/');
            if (i == 3
                && self.path[0] == "services"
                && matches!(
                    self.path[2].as_str(),
                    "users" | "workload_users" | "human_users"
                ))
                || !super::policy_identifier(part)
            {
                field.push('*');
            } else {
                field.push_str(part);
            }
        }
        field
    }
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field(), self.reason)
    }
}
impl fmt::Debug for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}
impl std::error::Error for PolicyError {}
