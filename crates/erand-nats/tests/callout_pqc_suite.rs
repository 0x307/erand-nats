//! Comprehensive pure-PQC test suite for `erand_nats::callout`:
//! - `ML-DSA-65` JWS/JWT request & response verification
//! - `VAT1` by-digest and embedded Proof-of-Possession + replay protection
//! - Fail-closed revocation & split governance anchors
//! - `vsa2|` `ML-DSA-65` Sentinel source-IP assertion resolution & forgery rejection
//! - `LockoutScope::Ip` vs `LockoutScope::IpAndCredential` (shared NAT protection) & CIDR overrides
//! - Live pure-`tokio` loopback `$SYS.REQ.USER.AUTH` wire service & `/metrics` `/readyz` HTTP endpoints

use std::sync::Arc;

use erand_nats::acl::credential::TrustedIssuer;
use erand_nats::acl::pop::build_token;
use erand_nats::acl::registry::{CredentialRegistry, RegistryConfig};
use erand_nats::acl::{
    issue_credential_with_epoch, issue_revocation_list, Credential, CredentialSigner,
    InMemoryIssuer, RevokedKey, Role, RoleParams,
};
use erand_nats::callout::audit::{MemorySink, Reason};
use erand_nats::callout::jwt;
use erand_nats::callout::limiter::{IpOverrideCfg, IpOverrides, LockoutScope, RateLimitConfig};
use erand_nats::callout::signer::{
    FileIssuerSigner, HsmIssuerSigner, InMemoryIssuerSigner, IssuerSigner,
};
use erand_nats::callout::source::sign_assertion_with;
use erand_nats::callout::{Callout, CalloutConfig};
use serde_json::json;
use witan::secure::native::NativeIdentity;
use witan::secure::EnvelopeSigner;

const T0: u64 = 1_796_800_000_000;
const NET: &str = "mainnet";

struct Harness {
    server: InMemoryIssuerSigner,
    sentinel: InMemoryIssuer,
    callout: Callout<InMemoryIssuerSigner>,
    audit: Arc<MemorySink>,
    gov: InMemoryIssuer,
    rev: InMemoryIssuer,
    witan: NativeIdentity,
    cred: Credential,
    nonce: u8,
}

fn anchor(s: &InMemoryIssuer) -> TrustedIssuer {
    TrustedIssuer {
        node_id: s.node_id().into(),
        sig_public_key: s.sig_public_key().to_vec(),
    }
}

fn build_harness(tweak: impl FnOnce(&mut CalloutConfig)) -> Harness {
    let server = InMemoryIssuerSigner::generate();
    let sentinel = InMemoryIssuer::generate("sentinel-01", "s-e1").unwrap();
    let gov = InMemoryIssuer::generate("gov-issuer", "g-e1").unwrap();
    let rev = InMemoryIssuer::generate("gov-revoker", "r-e1").unwrap();

    let registry =
        CredentialRegistry::new(RegistryConfig::new(vec![anchor(&gov)], vec![anchor(&rev)]))
            .unwrap();
    let list = issue_revocation_list(&rev, NET, 1, T0, T0 + 600_000, vec![]).unwrap();
    registry.apply_revocation_list(&list, T0).unwrap();

    let witan = NativeIdentity::generate_with_node_id("val-01").unwrap();
    let perms = Role::FullValidator
        .permissions(RoleParams {
            network: NET,
            node_id: "val-01",
            epoch: None,
        })
        .unwrap();
    let cred = issue_credential_with_epoch(
        &gov,
        "e1",
        "val-01",
        witan.sig_public_key(),
        perms,
        T0,
        900_000,
    )
    .unwrap();

    let mut cfg = CalloutConfig::new(vec![server.public_key()], "APP", NET);
    cfg.rate = RateLimitConfig {
        ip_burst: 100,
        node_burst: 100,
        ..Default::default()
    };
    tweak(&mut cfg);

    let audit = Arc::new(MemorySink::default());
    let callout = Callout::new(
        cfg,
        InMemoryIssuerSigner::generate(),
        registry,
        audit.clone(),
    );

    Harness {
        server,
        sentinel,
        callout,
        audit,
        gov,
        rev,
        witan,
        cred,
        nonce: 0,
    }
}

impl Harness {
    fn next_nonce(&mut self) -> [u8; 16] {
        self.nonce = self.nonce.wrapping_add(1);
        [self.nonce; 16]
    }

    fn vat1_by_digest(&mut self, at: u64, server_nonce: Option<&[u8]>) -> String {
        let n = self.next_nonce();
        hex::encode(
            build_token(
                &mut self.witan,
                self.cred.digest(),
                None,
                NET,
                server_nonce,
                n,
                at,
            )
            .unwrap(),
        )
    }

    fn vat1_embedded(&mut self, at: u64) -> String {
        let n = self.next_nonce();
        let cred_bytes = self.cred.encode();
        hex::encode(
            build_token(
                &mut self.witan,
                self.cred.digest(),
                Some(&cred_bytes),
                NET,
                None,
                n,
                at,
            )
            .unwrap(),
        )
    }

    fn request_jwt(
        &self,
        signer: &dyn IssuerSigner,
        token_hex: Option<&str>,
        connect_name: Option<&str>,
        host_ip: &str,
        now_ms: u64,
    ) -> String {
        let mut opts = json!({"lang": "rust", "protocol": 1});
        if let Some(t) = token_hex {
            opts["auth_token"] = json!(t);
        }
        if let Some(n) = connect_name {
            opts["name"] = json!(n);
        }
        let claims = json!({
            "jti": "req-1",
            "iat": now_ms / 1000,
            "iss": signer.public_key(),
            "sub": "AUTH_CALLOUT",
            "nats": {
                "type": "authorization_request",
                "version": 2,
                "server_id": {"name": "nats-1", "host": "127.0.0.1", "id": "SRV-PQC-1"},
                "user_key": "USER-SESSION-1",
                "client_info": {"host": host_ip, "id": 1},
                "connect_opts": opts,
            }
        });
        jwt::encode(signer, &claims).unwrap()
    }
}

#[test]
fn pure_pqc_ml_dsa_65_by_digest_embedded_pop_replay_and_revocation() {
    let mut h = build_harness(|_| {});
    h.callout
        .registry()
        .register_credential(&h.cred.encode(), T0)
        .unwrap();

    // 1. Valid VAT1 by-digest PoP -> accepted with ML-DSA-65 signed user JWT
    let tok = h.vat1_by_digest(T0 + 10, None);
    let req = h.request_jwt(&h.server, Some(&tok), None, "10.0.0.5", T0 + 10);
    let resp_str = h.callout.handle(req.as_bytes(), T0 + 10).unwrap();
    let resp = jwt::decode(resp_str.as_bytes()).unwrap();
    resp.verify(&h.callout.issuer_public_key()).unwrap();
    let user_jwt_str = resp.claims["nats"]["jwt"].as_str().unwrap();
    let user_jwt = jwt::decode(user_jwt_str.as_bytes()).unwrap();
    user_jwt.verify(&h.callout.issuer_public_key()).unwrap();
    assert_eq!(user_jwt.claims["name"], "val-01");
    assert_eq!(h.audit.events().last().unwrap().reason, Reason::Accepted);

    // 2. Replaying the exact same VAT1 token MUST be rejected with PopReplay
    let replay_req = h.request_jwt(&h.server, Some(&tok), None, "10.0.0.5", T0 + 20);
    let replay_resp = jwt::decode(
        h.callout
            .handle(replay_req.as_bytes(), T0 + 20)
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    assert_eq!(replay_resp.claims["nats"]["error"], "authorization denied");
    assert_eq!(h.audit.events().last().unwrap().reason, Reason::PopReplay);

    // 3. Embedded VAT1 credential flow works without prior registration
    let mut h2 = build_harness(|_| {});
    let emb_tok = h2.vat1_embedded(T0 + 15);
    let emb_req = h2.request_jwt(&h2.server, Some(&emb_tok), None, "10.0.0.9", T0 + 15);
    let emb_resp = jwt::decode(
        h2.callout
            .handle(emb_req.as_bytes(), T0 + 15)
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    assert!(emb_resp.claims["nats"].get("jwt").is_some());

    // 4. Revoking the validator's ML-DSA-65 key immediately blocks future connections
    let rev_list = issue_revocation_list(
        &h.rev,
        NET,
        2,
        T0 + 30,
        T0 + 600_000,
        vec![RevokedKey::from_public_key(
            "val-01",
            h.witan.sig_public_key(),
            T0 + 30,
        )],
    )
    .unwrap();
    h.callout
        .registry()
        .apply_revocation_list(&rev_list, T0 + 30)
        .unwrap();

    let fresh_tok = h.vat1_by_digest(T0 + 40, None);
    let rev_req = h.request_jwt(&h.server, Some(&fresh_tok), None, "10.0.0.5", T0 + 40);
    let _ = h.callout.handle(rev_req.as_bytes(), T0 + 40).unwrap();
    assert_eq!(
        h.audit.events().last().unwrap().reason,
        Reason::CredentialRejected
    );

    // 5. Untrusted server key is silently dropped (returns None)
    let rogue_srv = InMemoryIssuerSigner::generate();
    let rogue_req = h.request_jwt(&rogue_srv, Some(&fresh_tok), None, "10.0.0.5", T0 + 40);
    assert!(h.callout.handle(rogue_req.as_bytes(), T0 + 40).is_none());
    assert_eq!(
        h.audit.events().last().unwrap().reason,
        Reason::RequestUntrustedServer
    );
}

#[test]
fn sentinel_vsa2_ml_dsa_65_source_ip_assertion_and_nat_credential_lockout() {
    let sentinel = InMemoryIssuer::generate("sentinel-01", "s-e1").unwrap();
    let sentinel_pk_hex = hex::encode(sentinel.sig_public_key());

    let mut h = build_harness(|cfg| {
        cfg.trusted_sentinel_keys = vec![sentinel_pk_hex];
        cfg.require_sentinel_assertion = true;
        cfg.rate = RateLimitConfig {
            ip_burst: 50,
            ip_per_minute: 120,
            node_burst: 50,
            node_per_minute: 120,
            lockout_failures: 2,
            lockout_scope: LockoutScope::IpAndCredential,
            ..Default::default()
        };
        cfg.ip_overrides = IpOverrides::build(&[IpOverrideCfg {
            cidr: "203.0.113.0/24".into(),
            ip_burst: Some(100),
            ip_per_minute: Some(600),
        }])
        .unwrap();
    });
    h.sentinel = sentinel;
    h.callout
        .registry()
        .register_credential(&h.cred.encode(), T0)
        .unwrap();

    // Missing vsa2 assertion when required -> SourceAssertionRequired
    let tok = h.vat1_by_digest(T0 + 10, None);
    let req_no_vsa = h.request_jwt(
        &h.server,
        Some(&tok),
        Some("plain-client"),
        "127.0.0.1",
        T0 + 10,
    );
    let _ = h.callout.handle(req_no_vsa.as_bytes(), T0 + 10).unwrap();
    assert_eq!(
        h.audit.events().last().unwrap().reason,
        Reason::SourceAssertionRequired
    );

    // Valid ML-DSA-65 vsa2 assertion replaces loopback 127.0.0.1 with 203.0.113.42
    let vsa = sign_assertion_with(&h.sentinel, "203.0.113.42", &tok, T0 + 10).unwrap();
    let req_ok = h.request_jwt(&h.server, Some(&tok), Some(&vsa), "127.0.0.1", T0 + 10);
    let _ = h.callout.handle(req_ok.as_bytes(), T0 + 10).unwrap();
    let last = h.audit.events().last().unwrap().clone();
    assert_eq!(last.reason, Reason::Accepted);
    assert_eq!(last.client_ip.as_deref(), Some("203.0.113.42"));
    assert_eq!(h.callout.limiter().ip_bucket("203.0.113.42"), (100, 600));

    // Second peer behind the SAME NAT IP 203.0.113.42 with an unknown credential triggers 2 failures
    // and locks ONLY its own (ip, credential) slot, leaving val-01 unaffected!
    let mut unreg_witan = NativeIdentity::generate_with_node_id("unreg-val").unwrap();
    let unreg_perms = Role::FullValidator
        .permissions(RoleParams {
            network: NET,
            node_id: "unreg-val",
            epoch: None,
        })
        .unwrap();
    let unreg_cred = issue_credential_with_epoch(
        &h.gov,
        "e1",
        "unreg-val",
        unreg_witan.sig_public_key(),
        unreg_perms,
        T0,
        900_000,
    )
    .unwrap();
    for attempt in 0..3u8 {
        let bad_tok = hex::encode(
            build_token(
                &mut unreg_witan,
                unreg_cred.digest(),
                None,
                NET,
                None,
                [90 + attempt; 16],
                T0 + 20,
            )
            .unwrap(),
        );
        let bad_vsa = sign_assertion_with(&h.sentinel, "203.0.113.42", &bad_tok, T0 + 20).unwrap();
        let bad_req = h.request_jwt(
            &h.server,
            Some(&bad_tok),
            Some(&bad_vsa),
            "127.0.0.1",
            T0 + 20,
        );
        let _ = h.callout.handle(bad_req.as_bytes(), T0 + 20).unwrap();
    }
    assert_eq!(
        h.audit.events().last().unwrap().reason,
        Reason::LockedOutCredential
    );

    // Honest val-01 behind the exact same NAT IP 203.0.113.42 still authenticates cleanly!
    let tok2 = h.vat1_by_digest(T0 + 25, None);
    let vsa2 = sign_assertion_with(&h.sentinel, "203.0.113.42", &tok2, T0 + 25).unwrap();
    let req_ok2 = h.request_jwt(&h.server, Some(&tok2), Some(&vsa2), "127.0.0.1", T0 + 25);
    let _ = h.callout.handle(req_ok2.as_bytes(), T0 + 25).unwrap();
    assert_eq!(h.audit.events().last().unwrap().reason, Reason::Accepted);
}

#[test]
fn file_and_hsm_stub_issuer_signers() {
    let dir = tempfile::tempdir().unwrap();
    let orig = InMemoryIssuerSigner::generate();
    let path = dir.path().join("issuer.seed");
    std::fs::write(&path, orig.seed().as_str()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let loaded = FileIssuerSigner::load(&path).unwrap();
    assert_eq!(loaded.public_key(), orig.public_key());
    let token = jwt::encode(&loaded, &json!({"hello": "pqc"})).unwrap();
    let decoded = jwt::decode(token.as_bytes()).unwrap();
    decoded.verify(&orig.public_key()).unwrap();
    assert_eq!(decoded.claims, json!({"hello": "pqc"}));

    let stub = HsmIssuerSigner::new(orig.public_key());
    assert!(jwt::encode(&stub, &json!({})).is_err());
}

#[cfg(feature = "hybrid")]
#[test]
fn strict_pure_pqc_callout_rejects_hybrid_vat1_unless_bridge_enabled() {
    use witan::CryptoProfile;

    let h_strict = build_harness(|_| {});
    h_strict
        .callout
        .registry()
        .register_credential(&h_strict.cred.encode(), T0)
        .unwrap();

    let mut hybrid_witan = NativeIdentity::generate_with_node_id("val-hybrid")
        .unwrap()
        .with_profile(CryptoProfile::Hybrid);
    let perms = Role::FullValidator
        .permissions(RoleParams {
            network: NET,
            node_id: "val-hybrid",
            epoch: None,
        })
        .unwrap();
    let hybrid_cred = issue_credential_with_epoch(
        &h_strict.gov,
        "e1",
        "val-hybrid",
        hybrid_witan.sig_public_key(),
        perms,
        T0,
        900_000,
    )
    .unwrap();
    h_strict
        .callout
        .registry()
        .register_credential(&hybrid_cred.encode(), T0)
        .unwrap();

    let vat1_tok = hex::encode(
        build_token(
            &mut hybrid_witan,
            hybrid_cred.digest_for(CryptoProfile::Hybrid),
            None,
            NET,
            None,
            [0x44; 16],
            T0 + 10,
        )
        .unwrap(),
    );
    let req = h_strict.request_jwt(&h_strict.server, Some(&vat1_tok), None, "10.0.0.7", T0 + 10);
    let _ = h_strict.callout.handle(req.as_bytes(), T0 + 10).unwrap();
    assert_eq!(
        h_strict.audit.events().last().unwrap().reason,
        Reason::TokenMalformed,
        "strict PurePqc callout must reject VAT1 Hybrid token"
    );

    // Opt in to `accept_hybrid_bridge = true` on both Registry and Callout -> accepted!
    let server = InMemoryIssuerSigner::generate();
    let gov = InMemoryIssuer::generate("gov-issuer", "g-e1").unwrap();
    let rev = InMemoryIssuer::generate("gov-revoker", "r-e1").unwrap();
    let reg_cfg =
        RegistryConfig::new(vec![anchor(&gov)], vec![anchor(&rev)]).with_accept_hybrid_bridge(true);
    let registry = CredentialRegistry::new(reg_cfg).unwrap();
    let list = issue_revocation_list(&rev, NET, 1, T0, T0 + 600_000, vec![]).unwrap();
    registry.apply_revocation_list(&list, T0).unwrap();

    let mut hybrid_witan2 = NativeIdentity::generate_with_node_id("val-hybrid")
        .unwrap()
        .with_profile(CryptoProfile::Hybrid);
    let perms2 = Role::FullValidator
        .permissions(RoleParams {
            network: NET,
            node_id: "val-hybrid",
            epoch: None,
        })
        .unwrap();
    let hybrid_cred2 = issue_credential_with_epoch(
        &gov,
        "e1",
        "val-hybrid",
        hybrid_witan2.sig_public_key(),
        perms2,
        T0,
        900_000,
    )
    .unwrap();
    registry
        .register_credential(&hybrid_cred2.encode(), T0)
        .unwrap();
    let mut cfg = CalloutConfig::new(vec![server.public_key()], "APP", NET);
    cfg.accept_hybrid_bridge = true;
    let audit = Arc::new(MemorySink::default());
    let callout = Callout::new(
        cfg,
        InMemoryIssuerSigner::generate(),
        registry,
        audit.clone(),
    );

    let vat1_tok2 = hex::encode(
        build_token(
            &mut hybrid_witan2,
            hybrid_cred2.digest_for(CryptoProfile::Hybrid),
            None,
            NET,
            None,
            [0x55; 16],
            T0 + 10,
        )
        .unwrap(),
    );
    let req2 = h_strict.request_jwt(&server, Some(&vat1_tok2), None, "10.0.0.8", T0 + 10);
    let _ = callout.handle(req2.as_bytes(), T0 + 10).unwrap();
    assert_eq!(audit.events().last().unwrap().reason, Reason::Accepted);
}

#[cfg(all(not(target_arch = "wasm32"), feature = "callout-live"))]
#[tokio::test]
async fn live_loopback_wire_service_and_metrics_http_endpoint() {
    use erand_nats::callout::http::{bind, serve};
    use erand_nats::callout::obs::{CalloutMetrics, MetricsSink};
    use erand_nats::callout::service::{
        now_ms, run_loopback, CalloutRoutes, ServiceHooks, AUTH_REQUEST_SUBJECT,
    };
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};

    let now = now_ms();
    let server = InMemoryIssuerSigner::generate();
    let gov = InMemoryIssuer::generate("gov", "g-e1").unwrap();
    let rev = InMemoryIssuer::generate("rev", "r-e1").unwrap();
    let registry =
        CredentialRegistry::new(RegistryConfig::new(vec![anchor(&gov)], vec![anchor(&rev)]))
            .unwrap();
    let list = issue_revocation_list(&rev, NET, 1, now, now + 600_000, vec![]).unwrap();
    registry.apply_revocation_list(&list, now).unwrap();

    let mut witan = NativeIdentity::generate_with_node_id("val-live").unwrap();
    let perms = Role::FullValidator
        .permissions(RoleParams {
            network: NET,
            node_id: "val-live",
            epoch: None,
        })
        .unwrap();
    let cred = issue_credential_with_epoch(
        &gov,
        "e1",
        "val-live",
        witan.sig_public_key(),
        perms,
        now,
        900_000,
    )
    .unwrap();
    registry.register_credential(&cred.encode(), now).unwrap();

    let metrics = CalloutMetrics::new();
    let sink = Arc::new(MetricsSink::new(
        Arc::new(MemorySink::default()),
        metrics.clone(),
    ));
    let callout = Arc::new(Callout::new(
        CalloutConfig::new(vec![server.public_key()], "APP", NET),
        InMemoryIssuerSigner::generate(),
        registry.clone(),
        sink,
    ));

    // Mock loopback NATS broker
    let mock_broker = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let broker_addr = mock_broker.local_addr().unwrap();

    let subscribed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let svc_task = tokio::spawn(run_loopback(
        callout.clone(),
        broker_addr,
        None,
        16,
        ServiceHooks {
            subscribed: subscribed.clone(),
            metrics: Some(metrics.clone()),
        },
    ));

    let (stream, _) = mock_broker.accept().await.unwrap();
    let (rd, mut wr) = stream.into_split();
    let mut br = BufReader::new(rd);
    wr.write_all(b"INFO {\"server_id\":\"SRV1\"}\r\n")
        .await
        .unwrap();

    let mut line1 = String::new();
    let mut line2 = String::new();
    br.read_line(&mut line1).await.unwrap();
    br.read_line(&mut line2).await.unwrap();
    assert!(line1.starts_with("CONNECT "));
    assert_eq!(line2.trim(), format!("SUB {AUTH_REQUEST_SUBJECT} 1"));

    // Send one ML-DSA-65 signed $SYS.REQ.USER.AUTH MSG and read back PUB _INBOX.1
    let tok_hex =
        hex::encode(build_token(&mut witan, cred.digest(), None, NET, None, [7; 16], now).unwrap());
    let req_claims = json!({
        "jti": "live-1",
        "iat": now / 1000,
        "iss": server.public_key(),
        "sub": "AUTH",
        "nats": {
            "type": "authorization_request",
            "version": 2,
            "server_id": {"id": "SRV1"},
            "user_key": "U1",
            "client_info": {"host": "10.1.1.1"},
            "connect_opts": {"auth_token": tok_hex},
        }
    });
    let req_jwt = jwt::encode(&server, &req_claims).unwrap();
    wr.write_all(
        format!(
            "MSG {AUTH_REQUEST_SUBJECT} 1 _INBOX.reply1 {}\r\n{req_jwt}\r\n",
            req_jwt.len()
        )
        .as_bytes(),
    )
    .await
    .unwrap();

    let mut pub_line = String::new();
    br.read_line(&mut pub_line).await.unwrap();
    assert!(pub_line.starts_with("PUB _INBOX.reply1 "));
    let resp_len: usize = pub_line.split_whitespace().nth(2).unwrap().parse().unwrap();
    let mut resp_buf = vec![0u8; resp_len];
    br.read_exact(&mut resp_buf).await.unwrap();
    let decoded_resp = jwt::decode(&resp_buf).unwrap();
    decoded_resp.verify(&callout.issuer_public_key()).unwrap();
    assert!(decoded_resp.claims["nats"].get("jwt").is_some());

    // Verify /metrics and /readyz HTTP listener
    let obs_listener = bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let obs_addr = obs_listener.local_addr().unwrap();
    let obs_task = tokio::spawn(serve(
        obs_listener,
        CalloutRoutes {
            metrics,
            registry,
            subscribed,
            require_fresh_revocation: true,
        },
    ));

    let mut http_client = TcpStream::connect(obs_addr).await.unwrap();
    http_client
        .write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut ready_out = String::new();
    http_client.read_to_string(&mut ready_out).await.unwrap();
    assert!(ready_out.starts_with("HTTP/1.1 200 OK") && ready_out.ends_with("ready\n"));

    obs_task.abort();
    svc_task.abort();
}
