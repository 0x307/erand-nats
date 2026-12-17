//! Role → [`Permissions`] templates over the `erend.{net}.…` taxonomy (spec §9.4) plus, since
//! WP6, the `$JS.API.*` / `$KV.*` grants each role needs (spec §18, [`crate::acl::js`]).
//!
//! Every template is **deny-by-default**; the explicit `*_deny` entries are belt-and-braces
//! (deny wins) so that a later widening of an allow entry cannot silently re-open them.
//!
//! | Role (`name`) | publish_allow | subscribe_allow |
//! |---|---|---|
//! | `full_validator` | `erend.{n}.{e}.gossip.*`, `erend.{n}.peers.{id}.discovery`, `erend.{n}.control.quorum.reply.*.{id}`, `erend.{n}.control.quorum.request.*`; **JS read**: stream info + direct get on all gossip streams, KV read/watch on all four buckets | `erend.{n}.{e}.gossip.>`, `erend.{n}.peers.*.discovery`, `erend.{n}.control.>`, `_INBOX.{id}.>` |
//! | `light_client` | `erend.{n}.peers.{id}.discovery`; **JS read**: blocks + consensus streams, KV registry + revocation | `erend.{n}.{e}.gossip.block-proposal`, `…finality-vote`, `_INBOX.{id}.>` |
//! | `archive` (alias `observer`) | **JS read only** (all streams, all buckets) | `erend.{n}.>`, `_INBOX.{id}.>` |
//! | `sentinel` | `erend.{n}.control.revocation`, `erend.{n}.control.security-advisory`; **JS read**: control stream, all buckets | `erend.{n}.peers.*.discovery`, `erend.{n}.control.>`, `_INBOX.{id}.>` |
//! | `governance_issuer` | **`$KV.{bucket}.>` on the four buckets (the only KV writer)** + JS read of the buckets; no `erend.` subjects | `_INBOX.{id}.>` |
//!
//! Stream/bucket **creation** and deletion is granted to no role (operator account only), see
//! [`crate::acl::js::DESTRUCTIVE_JS_API`]. A JetStream client must use
//! `custom_inbox_prefix(`[`crate::acl::js::inbox_prefix`]`(id))` so that its replies are covered by the
//! narrow `_INBOX.{id}.>` grant.
//!
//! Differences from the §9.4 table (recorded as deviations in §15/§18): the validator's quorum
//! reply grant is narrowed from `…reply.>` to `…reply.*.{id}` (a validator may only publish
//! acks **as itself**, matching the `reply.{message_id_hex}.{node_id}` taxonomy) and
//! `…quorum.request.*` is added (the proposer must be able to open a quorum); `{e}` is the
//! literal epoch if given, otherwise `*` (a 900 s credential outlives a consensus epoch).

use core::fmt;

use crate::acl::js::{
    inbox_prefix, kv_write_grants, read_publish_grants, JsStream, KvBucket, DESTRUCTIVE_JS_API,
};
use crate::acl::permissions::Permissions;
use crate::acl::subject::validate_subject;

/// Roles defined by the spec (mirrors `erand_nats::NodeRole` plus the off-network issuer).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    FullValidator,
    LightClient,
    Archive,
    Sentinel,
    GovernanceIssuer,
}

/// Inputs of a template.
#[derive(Debug, Clone, Copy)]
pub struct RoleParams<'a> {
    /// Network token (single subject token).
    pub network: &'a str,
    /// The **witan** node id the credential names (single subject token).
    pub node_id: &'a str,
    /// Consensus epoch token, or `None` for any epoch (`*`).
    pub epoch: Option<&'a str>,
}

/// Invalid template parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleError(pub String);

impl fmt::Display for RoleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid role parameter: {}", self.0)
    }
}

impl std::error::Error for RoleError {}

impl Role {
    /// All roles.
    pub const ALL: [Role; 5] = [
        Role::FullValidator,
        Role::LightClient,
        Role::Archive,
        Role::Sentinel,
        Role::GovernanceIssuer,
    ];

    /// Stable lowercase name.
    pub fn name(self) -> &'static str {
        match self {
            Role::FullValidator => "full_validator",
            Role::LightClient => "light_client",
            Role::Archive => "archive",
            Role::Sentinel => "sentinel",
            Role::GovernanceIssuer => "governance_issuer",
        }
    }

    /// Parse a name (`validator`/`observer` accepted as aliases).
    pub fn from_name(s: &str) -> Option<Role> {
        Some(match s {
            "full_validator" | "validator" => Role::FullValidator,
            "light_client" => Role::LightClient,
            "archive" | "observer" => Role::Archive,
            "sentinel" => Role::Sentinel,
            "governance_issuer" => Role::GovernanceIssuer,
            _ => return None,
        })
    }

    /// Instantiate the template.
    pub fn permissions(self, p: RoleParams<'_>) -> Result<Permissions, RoleError> {
        let single_token = |what: &str, v: &str| -> Result<(), RoleError> {
            validate_subject(v).map_err(|e| RoleError(format!("{what}: {e}")))?;
            if v.contains('.') {
                return Err(RoleError(format!("{what} must be a single token")));
            }
            Ok(())
        };
        single_token("network", p.network)?;
        single_token("node_id", p.node_id)?;
        if let Some(e) = p.epoch {
            single_token("epoch", e)?;
        }
        let n = p.network;
        let id = p.node_id;
        let e = p.epoch.unwrap_or("*");
        let inbox = format!("{}.>", inbox_prefix(id));
        // WP6: never writable by a PQC-credential role other than the governance issuer; every
        // destructive / enumerating JetStream API subject is denied to all of them.
        let js_deny =
            || -> Vec<String> { DESTRUCTIVE_JS_API.iter().map(|s| s.to_string()).collect() };
        let common_deny_pub = || {
            let mut d = vec![
                format!("erend.{n}.control.revocation"),
                format!("erend.{n}.control.security-advisory"),
                "$KV.>".to_string(),
                "$SYS.>".to_string(),
            ];
            d.extend(js_deny());
            d
        };
        Ok(match self {
            Role::FullValidator => {
                let mut publish_allow = vec![
                    format!("erend.{n}.{e}.gossip.*"),
                    format!("erend.{n}.peers.{id}.discovery"),
                    format!("erend.{n}.control.quorum.reply.*.{id}"),
                    format!("erend.{n}.control.quorum.request.*"),
                ];
                publish_allow.extend(read_publish_grants(n, &JsStream::READ, &KvBucket::ALL));
                Permissions {
                    publish_allow,
                    publish_deny: common_deny_pub(),
                    subscribe_allow: vec![
                        format!("erend.{n}.{e}.gossip.>"),
                        format!("erend.{n}.peers.*.discovery"),
                        format!("erend.{n}.control.>"),
                        inbox,
                    ],
                    subscribe_deny: vec!["$SYS.>".to_string()],
                    max_response_count: None,
                }
            }
            Role::LightClient => {
                let mut publish_allow = vec![format!("erend.{n}.peers.{id}.discovery")];
                publish_allow.extend(read_publish_grants(
                    n,
                    &[JsStream::Blocks, JsStream::Consensus],
                    &[KvBucket::Registry, KvBucket::Revocation],
                ));
                let mut d = common_deny_pub();
                d.push(format!("erend.{n}.{e}.gossip.>"));
                Permissions {
                    publish_allow,
                    publish_deny: d,
                    subscribe_allow: vec![
                        format!("erend.{n}.{e}.gossip.block-proposal"),
                        format!("erend.{n}.{e}.gossip.finality-vote"),
                        inbox,
                    ],
                    subscribe_deny: vec!["$SYS.>".to_string()],
                    max_response_count: None,
                }
            }
            Role::Archive => Permissions {
                // read-only: JetStream reads only, nothing under `erend.` and no KV writes
                publish_allow: read_publish_grants(n, &JsStream::READ, &KvBucket::ALL),
                publish_deny: {
                    let mut d = vec![
                        "erend.>".to_string(),
                        "$KV.>".to_string(),
                        "$SYS.>".to_string(),
                    ];
                    d.extend(js_deny());
                    d
                },
                subscribe_allow: vec![format!("erend.{n}.>"), inbox],
                subscribe_deny: vec!["$SYS.>".to_string()],
                max_response_count: None,
            },
            Role::Sentinel => {
                let mut publish_allow = vec![
                    format!("erend.{n}.control.revocation"),
                    format!("erend.{n}.control.security-advisory"),
                ];
                publish_allow.extend(read_publish_grants(n, &[JsStream::Control], &KvBucket::ALL));
                let mut d = vec![
                    format!("erend.{n}.{e}.gossip.>"),
                    "$KV.>".to_string(),
                    "$SYS.>".to_string(),
                ];
                d.extend(js_deny());
                Permissions {
                    publish_allow,
                    publish_deny: d,
                    subscribe_allow: vec![
                        format!("erend.{n}.peers.*.discovery"),
                        format!("erend.{n}.control.>"),
                        inbox,
                    ],
                    subscribe_deny: vec!["$SYS.>".to_string()],
                    max_response_count: None,
                }
            }
            Role::GovernanceIssuer => {
                // The ONLY role that can write KV (`$KV.{bucket}.>`); no gossip/control subjects.
                let mut publish_allow = kv_write_grants(n, &KvBucket::ALL);
                publish_allow.extend(read_publish_grants(n, &[], &KvBucket::ALL));
                let mut d = vec!["erend.>".to_string(), "$SYS.>".to_string()];
                d.extend(js_deny());
                Permissions {
                    publish_allow,
                    publish_deny: d,
                    subscribe_allow: vec![inbox],
                    subscribe_deny: vec!["erend.>".to_string(), "$SYS.>".to_string()],
                    max_response_count: None,
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p() -> RoleParams<'static> {
        RoleParams {
            network: "testnet",
            node_id: "n1",
            epoch: None,
        }
    }

    #[test]
    fn all_templates_are_valid_patterns() {
        for r in Role::ALL {
            let perms = r.permissions(p()).unwrap();
            perms
                .validate()
                .unwrap_or_else(|e| panic!("{}: {e}", r.name()));
            assert_eq!(Role::from_name(r.name()), Some(r));
        }
    }

    #[test]
    fn rejects_multi_token_or_wildcard_parameters() {
        for bad in ["a.b", "*", ">", "", "a b"] {
            let mut q = p();
            q.network = bad;
            assert!(Role::FullValidator.permissions(q).is_err(), "{bad:?}");
            let mut q = p();
            q.node_id = bad;
            assert!(Role::FullValidator.permissions(q).is_err(), "{bad:?}");
            let mut q = p();
            q.epoch = Some(bad);
            assert!(Role::FullValidator.permissions(q).is_err(), "{bad:?}");
        }
    }
}
