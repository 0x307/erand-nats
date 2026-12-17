//! Strict, canonical little-endian codec shared by credentials, revocation lists and PoP.
//!
//! The byte layout is bincode 1.x "fixint" (what `erand-nats 0.1.1` signs over): `u8` raw,
//! `u32`/`u64` little-endian, strings and byte vectors `u64` length + bytes, `Vec<T>` `u64`
//! count + items, `Option<T>` one tag byte (`0`/`1`) + value. Unlike `bincode::deserialize` this
//! decoder bounds every length by a per-field limit *and* the remaining input before it
//! allocates, validates UTF-8, rejects invalid `Option` tags and trailing bytes, so
//! `encode ∘ decode = id` on every accepted input (the encoding is injective).

use crate::acl::error::CodecError;

pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub(crate) fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        if n > self.remaining() {
            return Err(CodecError::Truncated);
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, CodecError> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn u32(&mut self) -> Result<u32, CodecError> {
        let b: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| CodecError::Truncated)?;
        Ok(u32::from_le_bytes(b))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, CodecError> {
        let b: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| CodecError::Truncated)?;
        Ok(u64::from_le_bytes(b))
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], CodecError> {
        self.take(N)?.try_into().map_err(|_| CodecError::Truncated)
    }

    /// Length prefix bounded by `max` and by the remaining input.
    pub(crate) fn len(&mut self, max: usize) -> Result<usize, CodecError> {
        let n = self.u64()?;
        if n > max as u64 || n > self.remaining() as u64 {
            return Err(CodecError::LengthExceeded);
        }
        Ok(n as usize)
    }

    /// Element count bounded by `max` (each element needs ≥ 8 bytes for its own prefix, which
    /// bounds the count by the remaining input without allocating).
    pub(crate) fn count(&mut self, max: usize) -> Result<usize, CodecError> {
        let n = self.u64()?;
        if n > max as u64 || n.saturating_mul(8) > self.remaining() as u64 {
            return Err(CodecError::LengthExceeded);
        }
        Ok(n as usize)
    }

    pub(crate) fn bytes(&mut self, max: usize) -> Result<Vec<u8>, CodecError> {
        let n = self.len(max)?;
        Ok(self.take(n)?.to_vec())
    }

    pub(crate) fn string(&mut self, max: usize) -> Result<String, CodecError> {
        let n = self.len(max)?;
        let b = self.take(n)?;
        String::from_utf8(b.to_vec()).map_err(|_| CodecError::InvalidUtf8)
    }

    pub(crate) fn finish(self) -> Result<(), CodecError> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(CodecError::TrailingBytes)
        }
    }
}

pub(crate) fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

pub(crate) fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_u64(out, b.len() as u64);
    out.extend_from_slice(b);
}

pub(crate) fn put_str(out: &mut Vec<u8>, s: &str) {
    put_bytes(out, s.as_bytes());
}

pub(crate) fn put_str_list(out: &mut Vec<u8>, l: &[String]) {
    put_u64(out, l.len() as u64);
    for s in l {
        put_str(out, s);
    }
}
