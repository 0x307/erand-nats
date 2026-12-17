//! Subject matcher: model-based property tests and malformed-subject rejection tests.

use erand_nats::acl::subject::{
    pattern_covers, patterns_overlap, subject_matches, validate_pattern, validate_subject,
};
use proptest::prelude::*;

fn model(p: &[&str], s: &[&str]) -> bool {
    match (p.split_first(), s.split_first()) {
        (None, None) => true,
        (Some((&">", rest)), Some(_)) => rest.is_empty(),
        (Some((&"*", pr)), Some((_, sr))) => model(pr, sr),
        (Some((l, pr)), Some((t, sr))) => l == t && model(pr, sr),
        _ => false,
    }
}

fn lit() -> impl Strategy<Value = &'static str> {
    prop::sample::select(vec!["a", "b", "c"])
}

fn pattern() -> impl Strategy<Value = Vec<&'static str>> {
    (
        prop::collection::vec(prop::sample::select(vec!["a", "b", "c", "*"]), 0..4),
        any::<bool>(),
    )
        .prop_map(|(mut v, gt)| {
            if gt || v.is_empty() {
                v.push(">");
            }
            v
        })
}

fn subject() -> impl Strategy<Value = Vec<&'static str>> {
    prop::collection::vec(lit(), 1..6)
}

fn universe() -> Vec<Vec<&'static str>> {
    let mut all: Vec<Vec<&'static str>> = Vec::new();
    let mut layer: Vec<Vec<&'static str>> = vec![vec![]];
    for _ in 0..5 {
        let mut next = Vec::new();
        for s in &layer {
            for t in ["a", "b", "c"] {
                let mut n = s.clone();
                n.push(t);
                next.push(n);
            }
        }
        all.extend(next.iter().cloned());
        layer = next;
    }
    all
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn valid_inputs_agree_with_model(p in pattern(), s in subject()) {
        let ps = p.join(".");
        let ss = s.join(".");
        let want = model(&p, &s);
        prop_assert_eq!(subject_matches(&ps, &ss), want, "{} vs {}", ps, ss);
    }

    #[test]
    fn covers_is_exact_subset(p in pattern(), q in pattern()) {
        let (ps, qs) = (p.join("."), q.join("."));
        let brute = universe().iter().all(|s| !model(&q, s) || model(&p, s));
        prop_assert_eq!(pattern_covers(&ps, &qs), brute, "{} covers {}", ps, qs);
    }

    #[test]
    fn overlap_is_exact_intersection(a in pattern(), b in pattern()) {
        let (as_, bs) = (a.join("."), b.join("."));
        let brute = universe().iter().any(|s| model(&a, s) && model(&b, s));
        prop_assert_eq!(patterns_overlap(&as_, &bs), brute, "{} ∩ {}", as_, bs);
    }

    #[test]
    fn arbitrary_strings_never_panic_and_matches_imply_validity(p in ".{0,40}", s in ".{0,40}") {
        if subject_matches(&p, &s) {
            prop_assert!(validate_pattern(&p).is_ok());
            prop_assert!(validate_subject(&s).is_ok());
            prop_assert!(!s.contains(".."));
            prop_assert!(!s.starts_with('.') && !s.ends_with('.'));
        }
        let _ = pattern_covers(&p, &s);
        let _ = patterns_overlap(&p, &s);
    }
}

#[test]
fn gt_matches_one_or_more_tokens_only() {
    assert!(!subject_matches("a.>", "a"));
    assert!(!subject_matches("a.b.>", "a.b"));
    assert!(subject_matches("a.>", "a.b.c"));
    assert!(!subject_matches("a.>.b", "a.x.b"));
}

#[test]
fn empty_tokens_whitespace_and_published_wildcards_are_rejected() {
    let cases = [
        ("a.*", "a."),
        ("a.>", "a."),
        ("*", ""),
        ("", ""),
        ("a.*.b", "a..b"),
        ("*.*", "."),
        ("a.*", "a. b"),
        ("a.*", "a.*"),
        ("a.>", "a.>"),
        ("erend.n.*.gossip.tx", "erend.n..gossip.tx"),
    ];
    for (p, s) in cases {
        assert!(!subject_matches(p, s), "must reject ({p:?}, {s:?})");
    }
}
