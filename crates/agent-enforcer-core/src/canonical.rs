//! Canonical JSON and hashing.
//!
//! `serde_json`'s default map is a `BTreeMap`, so serializing a `Value` emits
//! object keys in sorted order. We additionally strip insignificant whitespace
//! by using `to_vec`. The result is stable for the same value and is the only
//! input to digests and signatures.

use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::ids::Digest;

pub fn canonical_json(value: &Value) -> Vec<u8> {
    // Default serde_json serializer: compact, keys sorted by BTreeMap.
    serde_json::to_vec(value).expect("JSON value is always serializable")
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn sha256_digest(bytes: &[u8]) -> Digest {
    Digest(format!("sha256:{}", sha256_hex(bytes)))
}

pub fn canonical_digest(value: &Value) -> Digest {
    sha256_digest(&canonical_json(value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn key_order_does_not_matter() {
        let a = json!({"b": 1, "a": {"d": 2, "c": 3}});
        let b = json!({"a": {"c": 3, "d": 2}, "b": 1});
        assert_eq!(canonical_json(&a), canonical_json(&b));
    }

    #[test]
    fn value_changes_change_digest() {
        let a = json!({"a": 1});
        let b = json!({"a": 2});
        assert_ne!(canonical_digest(&a), canonical_digest(&b));
    }
}
