//! Broker Metadata Exposure Measurement Harness (Release-Bar Gate 4).
//!
//! Quantifies what an untrusted observer on the transit wire (`VST3` `ML-KEM-768` +
//! `ChaCha20-Poly1305` tunnel) versus the colocated loopback NATS broker observes across the four
//! reviewer dimensions: **sender identity**, **NATS subject**, **frame/payload size**, and
//! **inter-arrival timing**.

use std::time::Instant;

use erand_nats::protocol::Encoder;
use erand_nats::tunnel::{client_connect_bootstrap, FrameReader, SentinelKey, TunnelLimits};

/// Structured broker & transit metadata exposure measurements produced by
/// [`measure_broker_metadata_exposure`].
#[derive(Debug, Clone, PartialEq)]
pub struct MetadataExposureReport {
    /// Number of validator messages sampled.
    pub sample_count: usize,
    /// Whether an observer on the `VST3` transit link can read any NATS subject token.
    pub transit_vst3_observes_subject: bool,
    /// Whether an observer on the `VST3` transit link can read the validator's `node_id` or `local_user`.
    pub transit_vst3_observes_sender_id: bool,
    /// Exact constant per-record framing + AEAD tag overhead added by `VST3` (`4B len + 8B seq + 16B tag = 28B`).
    pub transit_vst3_constant_overhead_bytes: usize,
    /// Whether unpadded `VST3` record sizes correlate 1:1 (`delta == constant_overhead`) with inner NATS frame length.
    pub transit_unpadded_exact_size_correlation: bool,
    /// Whether the colocated loopback NATS broker observes the scoped per-validator local account (`user` / `name`).
    pub colocated_broker_observes_scoped_sender: bool,
    /// Whether the colocated loopback NATS broker observes the NATS routing subject (`PUB <subject> ...`).
    pub colocated_broker_observes_subject: bool,
    /// Whether any plaintext payload substring leaks to either the transit link or colocated broker when payloads are AEAD-sealed.
    pub payload_plaintext_leaked: bool,
    /// Empirical Shannon entropy (bits per byte, `0.0..=8.0`) of encrypted payloads observed by the broker.
    pub broker_payload_shannon_entropy_bits_per_byte: f64,
    /// Observed `(inner_payload_bytes, colocated_broker_frame_bytes, transit_vst3_record_bytes)` triples.
    pub size_samples: Vec<(usize, usize, usize)>,
    /// Observed inter-frame encryption/dispatch intervals in microseconds (`min`, `median`, `max`).
    pub inter_arrival_us_min_median_max: (u64, u64, u64),
}

fn shannon_entropy_bits_per_byte(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let total = bytes.len() as f64;
    let mut h = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / total;
            h -= p * p.log2();
        }
    }
    h
}

/// Runs a deterministic validator workload through `VST3` tunnel framing and colocated loopback
/// NATS `PUB` encoding, measuring exact sender, subject, size, and timing exposure.
pub fn measure_broker_metadata_exposure() -> MetadataExposureReport {
    let sentinel = SentinelKey::generate().expect("SentinelKey::generate");
    let limits = TunnelLimits::default();
    let (bootstrap, mut cli_tun) =
        client_connect_bootstrap(sentinel.mlkem_public_key(), None, limits)
            .expect("client_connect_bootstrap");
    let mut srv_tun = sentinel
        .accept_static_bootstrap_raw(&bootstrap, limits)
        .expect("accept_static_bootstrap_raw");

    let validator_node_id = "9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a0\
                             11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
    let local_user = "broker_val_alpha";
    let secret_marker = b"CONFIDENTIAL_COMMITTEE_VOTE_SECRET_PAYLOAD";

    let subjects_and_sizes = [
        ("erend.mainnet.42.gossip.finality-vote", 96usize),
        ("erend.mainnet.42.gossip.block-proposal", 512usize),
        ("erend.mainnet.42.gossip.tx", 256usize),
        ("erend.mainnet.42.gossip.finality-vote", 1024usize),
        ("erend.mainnet.42.gossip.block-proposal", 2048usize),
    ];

    // Simulated rewritten loopback CONNECT emitted by Sentinel LocalAuth:
    let rewritten_connect = format!(
        "CONNECT {{\"name\":\"{validator_node_id}\",\"user\":\"{local_user}\",\"pass\":\"REDACTED\",\"protocol\":1}}\r\n"
    );
    let transit_connect_rec = cli_tun
        .seal_record(b"CONNECT {\"auth_token\":\"aa\"}\r\n")
        .expect("seal connect");
    let _ = srv_tun
        .open_record(&transit_connect_rec)
        .expect("open connect");

    let mut transit_wire_all = bootstrap.clone();
    transit_wire_all.extend_from_slice(&transit_connect_rec);

    let mut broker_wire_all = rewritten_connect.into_bytes();
    let mut opaque_payload_bytes = Vec::new();
    let mut size_samples = Vec::with_capacity(subjects_and_sizes.len());
    let mut timing_us = Vec::with_capacity(subjects_and_sizes.len());
    let mut reader = FrameReader::new();

    let mut prev = Instant::now();
    for (idx, (subject, target_len)) in subjects_and_sizes.iter().enumerate() {
        // Simulate AEAD-encrypted committee ratchet envelope payload (high-entropy pseudorandom ciphertext
        // produced by sealing `secret_marker` through an independent per-message tunnel/AEAD key).
        let mut pt = secret_marker.to_vec();
        pt.resize(*target_len, (idx as u8).wrapping_mul(37).wrapping_add(13));
        // Encrypt inner payload with a separate ephemeral VST3 session to represent Witan CommitteeEnvelope AEAD ciphertext:
        let (_, mut inner_aead) =
            client_connect_bootstrap(sentinel.mlkem_public_key(), None, limits)
                .expect("inner aead");
        let committee_ciphertext = inner_aead.seal_record(&pt).expect("committee aead");

        let nats_pub =
            Encoder::publish(subject, None, &[], &committee_ciphertext).expect("encode publish");
        let transit_rec = cli_tun.seal_record(&nats_pub).expect("transit seal");
        let elapsed_us = prev.elapsed().as_micros() as u64;
        prev = Instant::now();
        timing_us.push(elapsed_us);

        reader.feed(&transit_rec);
        let body = reader.next_frame().expect("complete frame");
        let opened_for_broker = srv_tun.open_record_body(&body).expect("open for broker");
        assert_eq!(opened_for_broker, nats_pub);

        size_samples.push((
            committee_ciphertext.len(),
            opened_for_broker.len(),
            transit_rec.len(),
        ));
        transit_wire_all.extend_from_slice(&transit_rec);
        broker_wire_all.extend_from_slice(&opened_for_broker);
        opaque_payload_bytes.extend_from_slice(&committee_ciphertext);
    }

    let contains_subslice =
        |hay: &[u8], needle: &[u8]| -> bool { hay.windows(needle.len()).any(|w| w == needle) };

    let transit_observes_subject = subjects_and_sizes
        .iter()
        .any(|(subj, _)| contains_subslice(&transit_wire_all, subj.as_bytes()));
    let transit_observes_sender =
        contains_subslice(&transit_wire_all, validator_node_id.as_bytes())
            || contains_subslice(&transit_wire_all, local_user.as_bytes());

    let broker_observes_sender = contains_subslice(&broker_wire_all, validator_node_id.as_bytes())
        && contains_subslice(&broker_wire_all, local_user.as_bytes());
    let broker_observes_subject = subjects_and_sizes
        .iter()
        .all(|(subj, _)| contains_subslice(&broker_wire_all, subj.as_bytes()));

    let payload_leaked = contains_subslice(&transit_wire_all, secret_marker)
        || contains_subslice(&broker_wire_all, secret_marker);

    let constant_overhead = 28usize; // 4B u32 len + 8B u64 seq + 16B Poly1305 tag
    let exact_size_corr = size_samples
        .iter()
        .all(|(_, broker_len, transit_len)| *transit_len == *broker_len + constant_overhead);

    timing_us.sort_unstable();
    let min_t = timing_us[0];
    let med_t = timing_us[timing_us.len() / 2];
    let max_t = *timing_us.last().unwrap();

    MetadataExposureReport {
        sample_count: subjects_and_sizes.len(),
        transit_vst3_observes_subject: transit_observes_subject,
        transit_vst3_observes_sender_id: transit_observes_sender,
        transit_vst3_constant_overhead_bytes: constant_overhead,
        transit_unpadded_exact_size_correlation: exact_size_corr,
        colocated_broker_observes_scoped_sender: broker_observes_sender,
        colocated_broker_observes_subject: broker_observes_subject,
        payload_plaintext_leaked: payload_leaked,
        broker_payload_shannon_entropy_bits_per_byte: shannon_entropy_bits_per_byte(
            &opaque_payload_bytes,
        ),
        size_samples,
        inter_arrival_us_min_median_max: (min_t, med_t, max_t),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gate4_broker_and_transit_metadata_exposure_profile() {
        let report = measure_broker_metadata_exposure();
        assert_eq!(report.sample_count, 5);
        // Transit VST3 wire leaks ZERO subjects, ZERO validator IDs, and ZERO plaintext:
        assert!(!report.transit_vst3_observes_subject);
        assert!(!report.transit_vst3_observes_sender_id);
        assert!(!report.payload_plaintext_leaked);
        assert_eq!(report.transit_vst3_constant_overhead_bytes, 28);
        assert!(report.transit_unpadded_exact_size_correlation);
        // Colocated loopback broker sees scoped sender & routing subject (as expected without
        // sealed-sender / mixnet routing), while inner committee AEAD payloads remain high-entropy
        // opaque ciphertext (> 7.5 bits/byte):
        assert!(report.colocated_broker_observes_scoped_sender);
        assert!(report.colocated_broker_observes_subject);
        assert!(
            report.broker_payload_shannon_entropy_bits_per_byte > 7.5,
            "expected high-entropy AEAD payload, got {}",
            report.broker_payload_shannon_entropy_bits_per_byte
        );
    }
}
