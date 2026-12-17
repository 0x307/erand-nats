//! WP6: names of the JetStream streams / KV buckets and the `$JS.API.*` / `$KV.*` grants the role
//! templates derive from them (spec §18). Pure strings — no I/O.
//!
//! * One stream set **per network** (not per epoch): a stream name cannot carry a partial
//!   wildcard, and a 900 s credential outlives an epoch, so the epoch stays in the *subject*
//!   (`erend.{n}.*.gossip.…`) and in the signed frame.
//! * Readers use **direct get** (`$JS.API.DIRECT.GET.{stream}`) plus a client-side checkpoint:
//!   no server-side consumer state and no consumer-create right on gossip streams.
//! * KV watch uses an *ordered ephemeral push consumer*: `CONSUMER.CREATE` is granted **only** on
//!   the `KV_{bucket}` streams, never on gossip streams.
//! * All destructive / enumerating JetStream API subjects are in [`DESTRUCTIVE_JS_API`] and are
//!   denied to every PQC-credential role (stream lifecycle is an infrastructure-operator function,
//!   done with an operator account configured in nats-server, not with a validator credential —
//!   doc 08 §8.2).

/// JetStream streams (`AETHEL_{network}_{SUFFIX}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JsStream {
    /// `gossip.tx` — **disabled by default** (architecture §7.1: transactions are core NATS only).
    Tx,
    /// `gossip.block-proposal`.
    Blocks,
    /// `gossip.finality-vote`.
    Consensus,
    /// `gossip.state-sync`.
    StateSync,
    /// `control.revocation` + `control.security-advisory`.
    Control,
}

impl JsStream {
    pub const ALL: [JsStream; 5] = [
        JsStream::Tx,
        JsStream::Blocks,
        JsStream::Consensus,
        JsStream::StateSync,
        JsStream::Control,
    ];

    /// The streams roles may read by default (`Tx` is core-NATS only unless an operator enables
    /// it, and keeping its grants out keeps the credential small: it is ~10 KB already).
    pub const READ: [JsStream; 4] = [
        JsStream::Blocks,
        JsStream::Consensus,
        JsStream::StateSync,
        JsStream::Control,
    ];

    pub fn suffix(self) -> &'static str {
        match self {
            JsStream::Tx => "TX",
            JsStream::Blocks => "BLOCKS",
            JsStream::Consensus => "CONSENSUS",
            JsStream::StateSync => "SYNC",
            JsStream::Control => "CONTROL",
        }
    }

    /// Stream name for `network`.
    pub fn name(self, network: &str) -> String {
        format!("AETHEL_{network}_{}", self.suffix())
    }

    /// Subjects captured by the stream (epoch = `*`).
    pub fn subjects(self, network: &str) -> Vec<String> {
        let g = |k: &str| format!("erend.{network}.*.gossip.{k}");
        match self {
            JsStream::Tx => vec![g("tx")],
            JsStream::Blocks => vec![g("block-proposal")],
            JsStream::Consensus => vec![g("finality-vote")],
            JsStream::StateSync => vec![g("state-sync")],
            JsStream::Control => vec![
                format!("erend.{network}.control.revocation"),
                format!("erend.{network}.control.security-advisory"),
            ],
        }
    }

    /// The stream whose subjects include `subject`, if any.
    pub fn for_subject(network: &str, subject: &str) -> Option<JsStream> {
        JsStream::ALL.into_iter().find(|s| {
            s.subjects(network)
                .iter()
                .any(|p| crate::acl::subject::subject_matches(p, subject))
        })
    }
}

/// JetStream KV buckets (`AETHEL_{network}_{SUFFIX}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KvBucket {
    /// Credential history (`{node_id}.{digest}` → signed credential).
    Registry,
    /// The signed revocation list (key `list`).
    Revocation,
    /// Latest credential announcement per node (`{node_id}`).
    Announce,
    /// Sentinel pins (`{sentinel_node_id}`).
    Pins,
}

impl KvBucket {
    pub const ALL: [KvBucket; 4] = [
        KvBucket::Registry,
        KvBucket::Revocation,
        KvBucket::Announce,
        KvBucket::Pins,
    ];

    pub fn suffix(self) -> &'static str {
        match self {
            KvBucket::Registry => "REGISTRY",
            KvBucket::Revocation => "REVOCATION",
            KvBucket::Announce => "ANNOUNCE",
            KvBucket::Pins => "PINS",
        }
    }

    /// Bucket name for `network`.
    pub fn name(self, network: &str) -> String {
        format!("AETHEL_{network}_{}", self.suffix())
    }

    /// The JetStream stream backing the bucket (`KV_{bucket}`).
    pub fn stream_name(self, network: &str) -> String {
        format!("KV_{}", self.name(network))
    }
}

/// Destructive / enumerating `$JS.API.*` subjects: **denied to every PQC-credential role**.
pub const DESTRUCTIVE_JS_API: [&str; 14] = [
    "$JS.API.STREAM.CREATE.>",
    "$JS.API.STREAM.UPDATE.>",
    "$JS.API.STREAM.DELETE.>",
    "$JS.API.STREAM.PURGE.>",
    "$JS.API.STREAM.MSG.DELETE.>",
    "$JS.API.STREAM.SNAPSHOT.>",
    "$JS.API.STREAM.RESTORE.>",
    "$JS.API.STREAM.PEER.REMOVE.>",
    "$JS.API.STREAM.LEADER.STEPDOWN.>",
    "$JS.API.STREAM.NAMES",
    "$JS.API.STREAM.LIST",
    "$JS.API.CONSUMER.DELETE.>",
    "$JS.API.ACCOUNT.PURGE.>",
    "$JS.API.META.LEADER.STEPDOWN",
];

/// Reply-inbox prefix a JetStream-capable node must use (`ConnectOptions::custom_inbox_prefix`).
pub fn inbox_prefix(node_id: &str) -> String {
    format!("_INBOX.{node_id}")
}

/// Publish grants of a **reader**: stream info + direct get for `streams`; for `buckets` also the
/// ephemeral ordered-consumer rights KV watch needs and the flow-control reply subjects.
pub fn read_publish_grants(
    network: &str,
    streams: &[JsStream],
    buckets: &[KvBucket],
) -> Vec<String> {
    let mut v = Vec::new();
    for s in streams {
        let n = s.name(network);
        // `next_by_subject` direct get is addressed to `DIRECT.GET.{stream}` (request body
        // carries the subject), so no `.>` variant is needed on gossip streams.
        v.push(format!("$JS.API.STREAM.INFO.{n}"));
        v.push(format!("$JS.API.DIRECT.GET.{n}"));
    }
    for b in buckets {
        let k = b.stream_name(network);
        v.push(format!("$JS.API.STREAM.INFO.{k}"));
        v.push(format!("$JS.API.DIRECT.GET.{k}"));
        v.push(format!("$JS.API.DIRECT.GET.{k}.>"));
        v.push(format!("$JS.API.CONSUMER.CREATE.{k}"));
        v.push(format!("$JS.API.CONSUMER.CREATE.{k}.>"));
        v.push(format!("$JS.FC.{k}.>"));
    }
    v
}

/// Publish grants of a KV **writer** (governance issuer only): `$KV.{bucket}.>`.
pub fn kv_write_grants(network: &str, buckets: &[KvBucket]) -> Vec<String> {
    buckets
        .iter()
        .map(|b| format!("$KV.{}.>", b.name(network)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl::subject::validate_subject;

    #[test]
    fn names_and_grants_are_valid_subjects() {
        for s in JsStream::ALL {
            assert!(s.name("testnet").starts_with("AETHEL_testnet_"));
            for p in s.subjects("testnet") {
                assert!(crate::acl::subject::validate_pattern(&p).is_ok(), "{p}");
            }
        }
        for g in read_publish_grants("testnet", &JsStream::ALL, &KvBucket::ALL)
            .into_iter()
            .chain(kv_write_grants("testnet", &KvBucket::ALL))
            .chain(DESTRUCTIVE_JS_API.iter().map(|s| s.to_string()))
        {
            assert!(crate::acl::subject::validate_pattern(&g).is_ok(), "{g}");
        }
        assert!(validate_subject(&inbox_prefix("n1")).is_ok());
    }

    #[test]
    fn subject_to_stream_mapping() {
        assert_eq!(
            JsStream::for_subject("n", "erend.n.7.gossip.block-proposal"),
            Some(JsStream::Blocks)
        );
        assert_eq!(
            JsStream::for_subject("n", "erend.n.control.revocation"),
            Some(JsStream::Control)
        );
        assert_eq!(
            JsStream::for_subject("n", "erend.n.peers.a.discovery"),
            None
        );
        assert_eq!(JsStream::for_subject("n", "erend.other.7.gossip.tx"), None);
    }
}
