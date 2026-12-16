use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

pub type Hash32 = [u8; 32];
pub type SnapshotId = [u8; 16];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Arch {
    Aarch64,
    X86_64,
}

impl Arch {
    pub fn host() -> Self {
        #[cfg(target_arch = "aarch64")]
        {
            Arch::Aarch64
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            Arch::X86_64
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Arch::Aarch64 => "aarch64",
            Arch::X86_64 => "x86_64",
        }
    }

    pub fn oci_arch(self) -> &'static str {
        match self {
            Arch::Aarch64 => "arm64",
            Arch::X86_64 => "amd64",
        }
    }

    pub fn musl_target(self) -> &'static str {
        match self {
            Arch::Aarch64 => "aarch64-unknown-linux-musl",
            Arch::X86_64 => "x86_64-unknown-linux-musl",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "aarch64" | "arm64" => Ok(Arch::Aarch64),
            "x86_64" | "amd64" => Ok(Arch::X86_64),
            _ => Err(Error::InvalidPolicy(format!("unsupported arch '{s}'"))),
        }
    }
}

/// Guest-root-relative normalized path (no leading `/`, no `..`, no NUL).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalPath(String);

impl CanonicalPath {
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.contains('\0') {
            return Err(Error::InvalidPath("contains NUL byte".into()));
        }
        let mut parts = Vec::new();
        for seg in raw.split('/') {
            match seg {
                "" | "." => continue,
                ".." => return Err(Error::InvalidPath(format!("path traversal in '{raw}'"))),
                s => parts.push(s),
            }
        }
        if parts.is_empty() {
            return Err(Error::InvalidPath(format!("empty path '{raw}'")));
        }
        Ok(Self(parts.join("/")))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn guest_abs(&self) -> String {
        format!("/{}", self.0)
    }

    pub fn depth(&self) -> usize {
        self.0.bytes().filter(|&b| b == b'/').count()
    }

    pub fn strip_prefix(&self, prefix: Option<&CanonicalPath>) -> Option<&str> {
        match prefix {
            None => Some(&self.0),
            Some(p) => {
                if self.0 == p.0 {
                    Some("")
                } else {
                    self.0
                        .strip_prefix(&p.0)
                        .and_then(|rest| rest.strip_prefix('/'))
                }
            }
        }
    }
}

impl fmt::Display for CanonicalPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated immutable OCI digest (`sha256:<64 lowercase hex chars>`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OciDigest(String);

impl OciDigest {
    pub fn parse(raw: &str) -> Result<Self> {
        let Some(hex) = raw.strip_prefix("sha256:") else {
            return Err(Error::InvalidDigest(raw.to_string()));
        };
        if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(Error::InvalidDigest(raw.to_string()));
        }
        Ok(Self(raw.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn hex(&self) -> &str {
        &self.0["sha256:".len()..]
    }
}

impl fmt::Display for OciDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated environment variable name for a declared secret (never holds a secret value).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SecretName(String);

impl SecretName {
    pub fn parse(raw: &str) -> Result<Self> {
        let mut bytes = raw.bytes();
        let Some(first) = bytes.next() else {
            return Err(Error::InvalidSecretName(raw.to_string()));
        };
        if !(first.is_ascii_alphabetic() || first == b'_') {
            return Err(Error::InvalidSecretName(raw.to_string()));
        }
        if !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(Error::InvalidSecretName(raw.to_string()));
        }
        Ok(Self(raw.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SecretName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Ephemeral host-only secret value. Never implements Serialize or Display; Debug always redacts.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretValue(String);

impl SecretValue {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Chunk-boundary-safe streaming secret scrubber (defense-in-depth on host output streams).
pub struct StreamingScrubber {
    pairs: Vec<(Vec<u8>, Vec<u8>)>,
    max_len: usize,
    pending: Vec<u8>,
    redactions: usize,
}

impl StreamingScrubber {
    pub fn new(secrets: &BTreeMap<SecretName, SecretValue>) -> Self {
        let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = secrets
            .iter()
            .filter_map(|(k, v)| {
                let needle = v.expose().as_bytes();
                if needle.len() >= 4 {
                    Some((
                        needle.to_vec(),
                        format!("[REDACTED:{}]", k.as_str()).into_bytes(),
                    ))
                } else {
                    None
                }
            })
            .collect();
        pairs.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        let max_len = pairs.iter().map(|(n, _)| n.len()).max().unwrap_or(0);
        Self {
            pairs,
            max_len,
            pending: Vec::new(),
            redactions: 0,
        }
    }

    pub fn redactions(&self) -> usize {
        self.redactions
    }

    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        if chunk.is_empty() {
            return Vec::new();
        }
        if self.max_len == 0 {
            return chunk.to_vec();
        }
        self.pending.extend_from_slice(chunk);
        self.drain(false)
    }

    pub fn finish(&mut self) -> Vec<u8> {
        if self.pending.is_empty() {
            return Vec::new();
        }
        if self.max_len == 0 {
            return std::mem::take(&mut self.pending);
        }
        self.drain(true)
    }

    fn drain(&mut self, flush_all: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.pending.len());
        let mut i = 0usize;
        while i < self.pending.len() {
            if !flush_all && i + self.max_len > self.pending.len() {
                break;
            }
            let mut matched = None;
            for (needle, repl) in &self.pairs {
                if self.pending[i..].starts_with(needle) {
                    matched = Some((needle.len(), repl.as_slice()));
                    break;
                }
            }
            if let Some((nlen, repl)) = matched {
                out.extend_from_slice(repl);
                self.redactions += 1;
                i += nlen;
            } else {
                out.push(self.pending[i]);
                i += 1;
            }
        }
        if i > 0 {
            self.pending.drain(..i);
        }
        out
    }
}

pub fn scrub_secrets(input: &[u8], secrets: &BTreeMap<SecretName, SecretValue>) -> Vec<u8> {
    scrub_secrets_counted(input, secrets).0
}

pub fn scrub_secrets_counted(
    input: &[u8],
    secrets: &BTreeMap<SecretName, SecretValue>,
) -> (Vec<u8>, usize) {
    if input.is_empty() || secrets.is_empty() {
        return (input.to_vec(), 0);
    }
    let mut scrubber = StreamingScrubber::new(secrets);
    let mut out = scrubber.push(input);
    out.extend_from_slice(&scrubber.finish());
    (out, scrubber.redactions())
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode_exact<const N: usize>(s: &str) -> Result<[u8; N]> {
    if s.len() != N * 2 {
        return Err(Error::CorruptArchive(format!(
            "expected {} hex chars, got {}",
            N * 2,
            s.len()
        )));
    }
    let mut out = [0u8; N];
    let bytes = s.as_bytes();
    for i in 0..N {
        let hi = from_hex_nibble(bytes[i * 2])?;
        let lo = from_hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn from_hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(Error::CorruptArchive(format!("invalid hex byte: {b:#x}"))),
    }
}
