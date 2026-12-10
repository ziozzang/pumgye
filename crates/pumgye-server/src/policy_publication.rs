//! Preserve the submitted source for line numbers on rejected publications.
use super::{Authority, Document, PeerIdentity, publish};
use axum::{
    Json,
    body::{Body, Bytes},
    extract::{FromRequest, Request, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use pumgye_core::PolicyError;
use serde_json::value::RawValue;
use std::{collections::BTreeMap, sync::Arc};

#[derive(Debug)]
pub(super) enum Failure {
    Status(StatusCode),
    Invalid(PolicyError),
}
impl From<StatusCode> for Failure {
    fn from(status: StatusCode) -> Self {
        Self::Status(status)
    }
}

// Walk only the path of the failed check. Borrowed raw values retain offsets
// in the original JSON, including whitespace and escaped object keys.
fn source_line(source: &[u8], issue: &PolicyError) -> Option<usize> {
    let root: &RawValue = serde_json::from_slice(source).ok()?;
    let mut value = root;
    for key in std::iter::once("policy").chain(issue.path.iter().map(String::as_str)) {
        value = match value.get().as_bytes().first()? {
            b'{' => *serde_json::from_str::<BTreeMap<String, &RawValue>>(value.get())
                .ok()?
                .get(key)?,
            b'[' => *serde_json::from_str::<Vec<&RawValue>>(value.get())
                .ok()?
                .get(key.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    let offset = value.get().as_ptr() as usize - source.as_ptr() as usize;
    Some(1 + source[..offset].iter().filter(|&&b| b == b'\n').count())
}

pub(super) async fn http(
    state: State<Arc<Authority>>,
    headers: HeaderMap,
    peer: axum::Extension<PeerIdentity>,
    request: Request,
) -> Response {
    // Keep Axum's size limit, accepted JSON media types and typed schema checks.
    let (parts, body) = request.into_parts();
    let source = match Bytes::from_request(Request::from_parts(parts.clone(), body), &()).await {
        Ok(bytes) => bytes,
        Err(error) => return error.into_response(),
    };
    let request = Request::from_parts(parts, Body::from(source.clone()));
    let document = match Json::<Document>::from_request(request, &()).await {
        Ok(document) => document,
        Err(error) => return error.into_response(),
    };
    match publish(state, headers, peer, document).await {
        Ok(document) => document.into_response(),
        Err(Failure::Status(status)) => status.into_response(),
        Err(Failure::Invalid(issue)) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({
                "error": issue.reason, "field": issue.field(), "line": source_line(&source, &issue)
            })),
        )
            .into_response(),
    }
}
