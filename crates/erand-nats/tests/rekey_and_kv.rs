use erand_nats::{client_connect_bootstrap, KvBucket, SentinelKey, TunnelLimits};
use pqc_kem::fips203::MlKem768Keypair;
use rand::rngs::OsRng;

#[test]
fn live_tunnel_rekey_in_place_resets_frame_budget_and_rotates_transcript() {
    let sentinel = SentinelKey::generate().unwrap();
    let limits = TunnelLimits {
        max_record_plaintext: 4096,
        max_frames_per_direction: 2,
    };

    let (bootstrap, mut cli) =
        client_connect_bootstrap(&sentinel.kem_public_key().bytes, None, limits).unwrap();
    let mut srv = sentinel
        .accept_static_bootstrap_raw(&bootstrap, limits)
        .unwrap();
    let initial_binding = *cli.transcript_binding().unwrap();
    assert_eq!(initial_binding, *srv.transcript_binding().unwrap());

    // Exhaust the 2-frame directional budget!
    for i in 0..2 {
        let frame = cli.seal_record(format!("msg-{i}").as_bytes()).unwrap();
        let pt = srv.open_record(&frame).unwrap();
        assert_eq!(pt, format!("msg-{i}").as_bytes());
    }
    assert!(cli.seal_record(b"overflow").is_err());

    // Perform live, connection-preserving ML-KEM-768 rekey without dropping the tunnel!
    let rekey_kp = MlKem768Keypair::generate(&mut OsRng).unwrap();
    let (ct, ss_cli) = MlKem768Keypair::encapsulate(&mut OsRng, &rekey_kp.public_key()).unwrap();
    let ss_srv = rekey_kp.decapsulate(&ct).unwrap();
    let ss_cli_arr: [u8; 32] = ss_cli.as_bytes().try_into().unwrap();
    let ss_srv_arr: [u8; 32] = ss_srv.as_bytes().try_into().unwrap();

    cli.rekey_in_place(&ss_cli_arr, &ct.bytes, 1, true).unwrap();
    srv.rekey_in_place(&ss_srv_arr, &ct.bytes, 1, false)
        .unwrap();

    assert_ne!(*cli.transcript_binding().unwrap(), initial_binding);
    assert_eq!(cli.transcript_binding(), srv.transcript_binding());
    assert_eq!(cli.tx_frames(), 0);
    assert_eq!(srv.rx_frames(), 0);

    // Traffic continues seamlessly on the rekeyed session!
    let frame_after = cli.seal_record(b"post-rekey-payload").unwrap();
    assert_eq!(
        srv.open_record(&frame_after).unwrap(),
        b"post-rekey-payload"
    );
}

#[test]
fn durable_kv_bucket_persists_entries_and_revisions_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.kv.json");

    {
        let mut kv = KvBucket::open(&path).unwrap();
        assert_eq!(kv.revision(), 0);
        let r1 = kv.put("beacon/alice", b"descriptor-v1".to_vec()).unwrap();
        let r2 = kv.put("beacon/bob", b"descriptor-v2".to_vec()).unwrap();
        assert_eq!(r1, 1);
        assert_eq!(r2, 2);
        assert!(kv.delete("beacon/alice").unwrap());
        assert_eq!(kv.revision(), 3);
    }

    let reopened = KvBucket::open(&path).unwrap();
    assert_eq!(reopened.revision(), 3);
    assert!(reopened.get("beacon/alice").is_none());
    let bob = reopened.get("beacon/bob").unwrap();
    assert_eq!(bob.value, b"descriptor-v2");
    assert_eq!(bob.revision, 2);
    assert_eq!(reopened.keys(), vec!["beacon/bob".to_string()]);
}
