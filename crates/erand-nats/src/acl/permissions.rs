//! `Permissions`: the NATS publish/subscribe allow/deny lists embedded in a credential, with
//! **deny-by-default, deny-wins** evaluation (SG-2.2) on top of the strict matcher in
//! [`crate::acl::subject`].

use serde::{Deserialize, Serialize};

use crate::acl::codec::{put_str_list, Reader};
use crate::acl::error::CodecError;
use crate::acl::subject::{
    pattern_covers, patterns_overlap, subject_matches, validate_pattern, validate_subject,
    MAX_SUBJECT_BYTES,
};

/// Maximum entries per list.
pub const MAX_LIST_ENTRIES: usize = 64;

/// Scoped NATS permissions (unified canonical permission model across `erand-nats`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Permissions {
    pub publish_allow: Vec<String>,
    pub publish_deny: Vec<String>,
    pub subscribe_allow: Vec<String>,
    pub subscribe_deny: Vec<String>,
    /// Request-reply response cap; `None` = server default.
    pub max_response_count: Option<u32>,
}

impl Permissions {
    /// Minimal self-issue default: a node may only publish/subscribe to its own
    /// `erend.{network}.peers.{node_id}.>` subject tree.
    pub fn self_issue_default(network: &str, node_id: &str) -> Self {
        let own_tree = format!("erend.{network}.peers.{node_id}.>");
        Self {
            publish_allow: vec![own_tree.clone()],
            publish_deny: Vec::new(),
            subscribe_allow: vec![own_tree],
            subscribe_deny: Vec::new(),
            max_response_count: None,
        }
    }

    pub(crate) fn encode_into(&self, out: &mut Vec<u8>) {
        put_str_list(out, &self.publish_allow);
        put_str_list(out, &self.publish_deny);
        put_str_list(out, &self.subscribe_allow);
        put_str_list(out, &self.subscribe_deny);
        match self.max_response_count {
            None => out.push(0),
            Some(n) => {
                out.push(1);
                out.extend_from_slice(&n.to_le_bytes());
            }
        }
    }

    pub(crate) fn decode_from(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        fn list(r: &mut Reader<'_>) -> Result<Vec<String>, CodecError> {
            let n = r.count(MAX_LIST_ENTRIES)?;
            let mut v = Vec::with_capacity(n);
            for _ in 0..n {
                v.push(r.string(MAX_SUBJECT_BYTES)?);
            }
            Ok(v)
        }
        let publish_allow = list(r)?;
        let publish_deny = list(r)?;
        let subscribe_allow = list(r)?;
        let subscribe_deny = list(r)?;
        let max_response_count = match r.u8()? {
            0 => None,
            1 => Some(r.u32()?),
            _ => return Err(CodecError::InvalidTag),
        };
        Ok(Self {
            publish_allow,
            publish_deny,
            subscribe_allow,
            subscribe_deny,
            max_response_count,
        })
    }

    /// Canonical encoding (bincode-1.x layout).
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        self.encode_into(&mut v);
        v
    }

    /// Every entry must be a syntactically valid pattern. A credential carrying an invalid
    /// pattern (e.g. an empty token) is refused instead of being interpreted leniently.
    pub fn validate(&self) -> Result<(), crate::acl::subject::SubjectError> {
        for p in self
            .publish_allow
            .iter()
            .chain(&self.publish_deny)
            .chain(&self.subscribe_allow)
            .chain(&self.subscribe_deny)
        {
            validate_pattern(p)?;
        }
        Ok(())
    }

    /// May the holder publish to the concrete `subject`? Invalid subjects are denied.
    pub fn is_publish_allowed(&self, subject: &str) -> bool {
        if validate_subject(subject).is_err() {
            return false;
        }
        if self
            .publish_deny
            .iter()
            .any(|p| subject_matches(p, subject))
        {
            return false;
        }
        self.publish_allow
            .iter()
            .any(|p| subject_matches(p, subject))
    }

    /// May the holder subscribe to `requested` (a subject **or a pattern**)? Allowed only if a
    /// single allow entry covers every subject the request can match and **no** deny entry
    /// overlaps it. Invalid requests are denied.
    pub fn is_subscribe_allowed(&self, requested: &str) -> bool {
        if validate_pattern(requested).is_err() {
            return false;
        }
        if self
            .subscribe_deny
            .iter()
            .any(|p| patterns_overlap(p, requested))
        {
            return false;
        }
        self.subscribe_allow
            .iter()
            .any(|p| pattern_covers(p, requested))
    }
}
