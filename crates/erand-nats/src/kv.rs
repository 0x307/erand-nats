//! Crash-safe, `sync_data()`-flushed local persistent Key-Value store (`KvBucket`)
//! for JetStream-style KV state in native `erand-nats` hosts.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};

/// A single versioned KV entry stored in [`KvBucket`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvEntry {
    pub key: String,
    pub value: Vec<u8>,
    pub revision: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct KvSnapshot {
    revision: u64,
    entries: BTreeMap<String, KvEntry>,
}

/// Durable, atomically persisted KV bucket backed by `sync_data()` + atomic rename.
pub struct KvBucket {
    path: PathBuf,
    snapshot: KvSnapshot,
}

impl KvBucket {
    /// Open or create a durable KV bucket file at `path`.
    pub fn open(path: impl Into<PathBuf>) -> CoreResult<Self> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| CoreError::InvalidInput(format!("kv create_dir_all: {e}")))?;
            }
        }
        let snapshot = if path.exists() {
            let bytes =
                fs::read(&path).map_err(|e| CoreError::InvalidInput(format!("kv read: {e}")))?;
            serde_json::from_slice(&bytes)
                .map_err(|e| CoreError::InvalidInput(format!("kv decode: {e}")))?
        } else {
            KvSnapshot::default()
        };
        Ok(Self { path, snapshot })
    }

    fn flush(&self) -> CoreResult<()> {
        let encoded = serde_json::to_vec(&self.snapshot)
            .map_err(|e| CoreError::InvalidInput(format!("kv encode: {e}")))?;
        let tmp = self.path.with_extension("kv.tmp");
        {
            let mut f = File::create(&tmp)
                .map_err(|e| CoreError::InvalidInput(format!("kv create tmp: {e}")))?;
            f.write_all(&encoded)
                .map_err(|e| CoreError::InvalidInput(format!("kv write tmp: {e}")))?;
            f.sync_data()
                .map_err(|e| CoreError::InvalidInput(format!("kv sync_data: {e}")))?;
        }
        fs::rename(&tmp, &self.path)
            .map_err(|e| CoreError::InvalidInput(format!("kv atomic rename: {e}")))?;
        Ok(())
    }

    /// Put `key -> value`, incrementing monotonic bucket revision and flushing durably to disk.
    pub fn put(&mut self, key: impl Into<String>, value: Vec<u8>) -> CoreResult<u64> {
        let key = key.into();
        if key.is_empty() {
            return Err(CoreError::InvalidInput("kv key cannot be empty".into()));
        }
        let next_rev = self.snapshot.revision.saturating_add(1);
        self.snapshot.revision = next_rev;
        self.snapshot.entries.insert(
            key.clone(),
            KvEntry {
                key,
                value,
                revision: next_rev,
            },
        );
        self.flush()?;
        Ok(next_rev)
    }

    /// Get the latest entry for `key`.
    pub fn get(&self, key: &str) -> Option<&KvEntry> {
        self.snapshot.entries.get(key)
    }

    /// Delete `key` if present, advancing monotonic revision and flushing durably.
    pub fn delete(&mut self, key: &str) -> CoreResult<bool> {
        if self.snapshot.entries.remove(key).is_some() {
            self.snapshot.revision = self.snapshot.revision.saturating_add(1);
            self.flush()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Current monotonic bucket revision.
    pub fn revision(&self) -> u64 {
        self.snapshot.revision
    }

    /// List all stored keys in canonical sorted order.
    pub fn keys(&self) -> Vec<String> {
        self.snapshot.entries.keys().cloned().collect()
    }

    /// Path of the underlying durable KV file.
    pub fn path(&self) -> &Path {
        &self.path
    }
}
