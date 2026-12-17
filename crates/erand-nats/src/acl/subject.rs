//! NATS subject / pattern validation and matching with strict, fail-closed semantics.
//!
//! This module is **authoritative** for every ACL decision in this workspace. It is compared
//! against `erand_nats::subject_matches` in `tests/matcher_vs_erand.rs`; where the two differ
//! (empty tokens, wildcard characters in a published subject, whitespace) ours is stricter and
//! the difference is recorded as an upstream finding (spec §15.6).
//!
//! Rules
//! * A subject is `token ("." token)*`; **every token is non-empty** (no leading, trailing or
//!   doubled dots; the empty string is not a subject).
//! * Tokens are printable ASCII (`0x21..=0x7E`) without `.`; this excludes spaces, control
//!   characters and non-ASCII (homoglyph) input.
//! * `*` is a wildcard only as a *whole* token and matches exactly one token. `>` is a
//!   wildcard only as the *whole final* token and matches **one or more** tokens. A `*`/`>`
//!   inside a longer token (e.g. `a*`) is rejected instead of being treated as a literal.
//! * A concrete subject (something that is published to, or an ACL query for a publish) must not
//!   contain wildcard tokens. A *subscription request* may be a pattern; it is permitted only if
//!   every subject it can match is allowed (see [`pattern_covers`]) and it does not overlap a
//!   deny entry (see [`patterns_overlap`]).
//! * Maximum 256 bytes and 32 tokens.

use core::fmt;

/// Maximum subject / pattern length in bytes (same bound as SecureFrame strings).
pub const MAX_SUBJECT_BYTES: usize = 256;
/// Maximum number of tokens.
pub const MAX_TOKENS: usize = 32;

/// Why a subject or pattern is invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubjectError {
    /// Zero-length subject.
    Empty,
    /// More than [`MAX_SUBJECT_BYTES`].
    TooLong,
    /// More than [`MAX_TOKENS`] tokens.
    TooManyTokens,
    /// A token is empty (`a..b`, `.a`, `a.`).
    EmptyToken,
    /// Whitespace, control or non-ASCII character.
    InvalidChar,
    /// `*`/`>` embedded in a longer token, or `>` not in the final position.
    MisplacedWildcard,
    /// A wildcard token where a concrete subject is required.
    WildcardInSubject,
}

impl fmt::Display for SubjectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "empty subject",
            Self::TooLong => "subject too long",
            Self::TooManyTokens => "too many tokens",
            Self::EmptyToken => "empty token",
            Self::InvalidChar => "invalid character",
            Self::MisplacedWildcard => "misplaced wildcard",
            Self::WildcardInSubject => "wildcard in concrete subject",
        })
    }
}

impl std::error::Error for SubjectError {}

fn tokenize(s: &str) -> Result<Vec<&str>, SubjectError> {
    if s.is_empty() {
        return Err(SubjectError::Empty);
    }
    if s.len() > MAX_SUBJECT_BYTES {
        return Err(SubjectError::TooLong);
    }
    let toks: Vec<&str> = s.split('.').collect();
    if toks.len() > MAX_TOKENS {
        return Err(SubjectError::TooManyTokens);
    }
    for t in &toks {
        if t.is_empty() {
            return Err(SubjectError::EmptyToken);
        }
        if !t.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err(SubjectError::InvalidChar);
        }
        if t.len() > 1 && (t.contains('*') || t.contains('>')) {
            return Err(SubjectError::MisplacedWildcard);
        }
    }
    Ok(toks)
}

fn pattern_tokens(p: &str) -> Result<Vec<&str>, SubjectError> {
    let toks = tokenize(p)?;
    if let Some(i) = toks.iter().position(|t| *t == ">") {
        if i != toks.len() - 1 {
            return Err(SubjectError::MisplacedWildcard);
        }
    }
    Ok(toks)
}

fn subject_tokens(s: &str) -> Result<Vec<&str>, SubjectError> {
    let toks = tokenize(s)?;
    if toks.iter().any(|t| *t == "*" || *t == ">") {
        return Err(SubjectError::WildcardInSubject);
    }
    Ok(toks)
}

/// Validate a concrete subject (no wildcards).
pub fn validate_subject(s: &str) -> Result<(), SubjectError> {
    subject_tokens(s).map(|_| ())
}

/// Validate a pattern (`*` / trailing `>` allowed).
pub fn validate_pattern(p: &str) -> Result<(), SubjectError> {
    pattern_tokens(p).map(|_| ())
}

/// `true` iff `pattern` is a valid pattern, `subject` a valid concrete subject and the pattern
/// matches the subject with NATS semantics. Any invalid input yields `false` (fail closed).
pub fn subject_matches(pattern: &str, subject: &str) -> bool {
    match (pattern_tokens(pattern), subject_tokens(subject)) {
        (Ok(p), Ok(s)) => matches_tokens(&p, &s),
        _ => false,
    }
}

fn matches_tokens(p: &[&str], s: &[&str]) -> bool {
    let mut si = 0;
    for (pi, pt) in p.iter().enumerate() {
        match *pt {
            ">" => return pi == p.len() - 1 && si < s.len(),
            "*" => {
                if si >= s.len() {
                    return false;
                }
                si += 1;
            }
            lit => {
                if si >= s.len() || s[si] != lit {
                    return false;
                }
                si += 1;
            }
        }
    }
    si == s.len()
}

/// `true` iff **every** subject matched by `requested` is matched by `allow`
/// (`requested ⊆ allow`). Both are patterns; invalid input yields `false`.
///
/// `erend.n.>` covers `erend.n.x.>` and `erend.n.*` but `erend.n.*` does not cover
/// `erend.n.>` (the latter also matches multi-token subjects).
pub fn pattern_covers(allow: &str, requested: &str) -> bool {
    match (pattern_tokens(allow), pattern_tokens(requested)) {
        (Ok(a), Ok(r)) => covers(&a, &r),
        _ => false,
    }
}

fn covers(a: &[&str], r: &[&str]) -> bool {
    match (a.split_first(), r.split_first()) {
        (None, None) => true,
        (None, Some(_)) | (Some(_), None) => false,
        (Some((&">", _)), Some(_)) => true,
        (Some((&"*", ar)), Some((rt, rr))) => *rt != ">" && covers(ar, rr),
        (Some((lit, ar)), Some((rt, rr))) => lit == rt && covers(ar, rr),
    }
}

/// `true` iff at least one concrete subject is matched by both patterns. Invalid input yields
/// `true` (the conservative answer for deny-list checks).
pub fn patterns_overlap(a: &str, b: &str) -> bool {
    match (pattern_tokens(a), pattern_tokens(b)) {
        (Ok(a), Ok(b)) => overlap(&a, &b),
        _ => true,
    }
}

fn overlap(a: &[&str], b: &[&str]) -> bool {
    match (a.split_first(), b.split_first()) {
        (None, None) => true,
        (None, Some(_)) | (Some(_), None) => false,
        (Some((&">", _)), Some(_)) | (Some(_), Some((&">", _))) => true,
        (Some((&"*", ar)), Some((_, br))) | (Some((_, ar)), Some((&"*", br))) => overlap(ar, br),
        (Some((x, ar)), Some((y, br))) => x == y && overlap(ar, br),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_matching() {
        assert!(subject_matches(
            "erend.net.*.gossip.tx",
            "erend.net.7.gossip.tx"
        ));
        assert!(!subject_matches(
            "erend.net.*.gossip.tx",
            "erend.net.7.8.gossip.tx"
        ));
        assert!(subject_matches("erend.net.>", "erend.net.a"));
        assert!(subject_matches("erend.net.>", "erend.net.a.b.c"));
        assert!(!subject_matches("erend.net.>", "erend.net"));
        assert!(!subject_matches("erend.>", "erend"));
        assert!(subject_matches(">", "a"));
        assert!(subject_matches("a.b", "a.b"));
        assert!(!subject_matches("a.b", "a.b.c"));
        assert!(!subject_matches("a.b.c", "a.b"));
    }

    #[test]
    fn empty_tokens_are_rejected() {
        for bad in ["", ".", "a.", ".a", "a..b", "a.b."] {
            assert!(validate_subject(bad).is_err(), "{bad:?}");
            assert!(validate_pattern(bad).is_err(), "{bad:?}");
            assert!(!subject_matches("a.*", bad));
            assert!(!subject_matches("a.>", bad));
            assert!(!subject_matches(bad, "a.b"));
        }
        assert_eq!(validate_subject("a..b"), Err(SubjectError::EmptyToken));
        assert_eq!(validate_subject(""), Err(SubjectError::Empty));
    }

    #[test]
    fn gt_only_in_final_position() {
        assert_eq!(
            validate_pattern("a.>.b"),
            Err(SubjectError::MisplacedWildcard)
        );
        assert_eq!(
            validate_pattern(">.a"),
            Err(SubjectError::MisplacedWildcard)
        );
        assert!(!subject_matches("a.>.b", "a.x.b"));
        assert!(validate_pattern("a.*.>").is_ok());
    }

    #[test]
    fn embedded_wildcards_and_whitespace_rejected() {
        assert_eq!(
            validate_pattern("a.b*"),
            Err(SubjectError::MisplacedWildcard)
        );
        assert_eq!(
            validate_pattern("a.>b"),
            Err(SubjectError::MisplacedWildcard)
        );
        assert_eq!(validate_subject("a. b"), Err(SubjectError::InvalidChar));
        assert_eq!(validate_subject("a.b\n"), Err(SubjectError::InvalidChar));
        assert_eq!(validate_subject("a.é"), Err(SubjectError::InvalidChar));
        assert_eq!(
            validate_subject("a.*"),
            Err(SubjectError::WildcardInSubject)
        );
        assert_eq!(
            validate_subject("a.>"),
            Err(SubjectError::WildcardInSubject)
        );
        assert!(!subject_matches("a.*", "a.*"));
    }

    #[test]
    fn size_limits() {
        let long = format!("a.{}", "b".repeat(MAX_SUBJECT_BYTES));
        assert_eq!(validate_subject(&long), Err(SubjectError::TooLong));
        let many = vec!["a"; MAX_TOKENS + 1].join(".");
        assert_eq!(validate_subject(&many), Err(SubjectError::TooManyTokens));
        let ok = vec!["a"; MAX_TOKENS].join(".");
        assert!(validate_subject(&ok).is_ok());
    }

    #[test]
    fn covers_and_overlap() {
        assert!(pattern_covers("erend.n.>", "erend.n.x.>"));
        assert!(pattern_covers("erend.n.>", "erend.n.*"));
        assert!(pattern_covers("erend.n.>", "erend.n.a"));
        assert!(!pattern_covers("erend.n.*", "erend.n.>"));
        assert!(!pattern_covers("erend.n.a", "erend.n.*"));
        assert!(pattern_covers("erend.n.*", "erend.n.a"));
        assert!(!pattern_covers("erend.n.*", "erend.n.a.b"));
        assert!(pattern_covers("a.b", "a.b"));
        assert!(!pattern_covers("a.b.>", "a.b"));
        assert!(!pattern_covers("a..b", "a.b"));

        assert!(patterns_overlap("a.>", "a.b.*"));
        assert!(patterns_overlap("a.*", "*.b"));
        assert!(!patterns_overlap("a.*", "b.*"));
        assert!(!patterns_overlap("a.b", "a.b.c"));
        assert!(patterns_overlap("a.>", "a.b"));
        assert!(!patterns_overlap("a.>", "a"));
        // invalid input is conservatively an overlap
        assert!(patterns_overlap("a..b", "x"));
    }
}
