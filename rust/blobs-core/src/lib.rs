//! Blob commitment core: the canonical digests, byte-for-byte equal to
//! `BlobLib` in Solidity and `js/index.mjs`.
//!
//! `no_std` + `alloc`, guest-safe: this is what a zkVM guest (e.g. the
//! availability proof of PR-3) links to compute the same ids the chain computes.
#![no_std]
extern crate alloc;

use sha2::{Digest as Sha2Digest, Sha256};
use sha3::{Digest as Sha3Digest, Keccak256};

/// `keccak256("mythdao.commit.v1")`.
pub const COMMITMENT_DOMAIN: [u8; 32] = [
    0x15, 0x8f, 0xc4, 0x86, 0xf5, 0xa8, 0x7e, 0xda, 0xe5, 0x93, 0xef, 0xf8, 0x9c, 0x00, 0xfe, 0xbd,
    0x58, 0x9b, 0xd4, 0xf5, 0x83, 0xff, 0x65, 0xdd, 0x48, 0xec, 0x6e, 0xbf, 0x60, 0x54, 0x62, 0x6b,
];

/// `keccak256("mythdao.blob.binding.v1")`.
pub const AVAILABILITY_DOMAIN: [u8; 32] = [
    0xf0, 0x07, 0x54, 0x5b, 0x9e, 0xfc, 0xac, 0x52, 0xd4, 0x38, 0x11, 0xbe, 0xee, 0x23, 0xb6, 0xfd,
    0xf9, 0xbb, 0x73, 0x36, 0xc7, 0x4e, 0x1e, 0x72, 0xc9, 0x32, 0x6c, 0xf9, 0x5b, 0x9d, 0x49, 0xa3,
];

/// EIP-4844 field elements per blob.
pub const FIELD_ELEMENTS_PER_BLOB: usize = 4096;
/// EIP-4844 bytes per field element.
pub const BYTES_PER_FIELD_ELEMENT: usize = 32;
/// EIP-4844 blob size in bytes.
pub const BYTES_PER_BLOB: usize = FIELD_ELEMENTS_PER_BLOB * BYTES_PER_FIELD_ELEMENT;
/// Blob availability horizon in blocks (~18 days: 4096 epochs * 32 slots).
pub const BLOB_DA_HORIZON_BLOCKS: u64 = 4096 * 32;
/// Version byte of a KZG versioned hash.
pub const VERSIONED_HASH_VERSION_KZG: u8 = 0x01;

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(data);
    h.finalize().into()
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// `keccak256("mythdao.scheme." ++ name ++ ".v" ++ version)`.
///
/// Returns the 32-byte id an `IDataCommitment` exposes; the caller's scheme
/// name/version must match the Solidity `BlobLib.schemeDomain`.
pub fn scheme_domain(name: &str, version: u8) -> [u8; 32] {
    use alloc::string::ToString;
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::with_capacity(20 + name.len() + 4);
    buf.extend_from_slice(b"mythdao.scheme.");
    buf.extend_from_slice(name.as_bytes());
    buf.extend_from_slice(b".v");
    buf.extend_from_slice(version.to_string().as_bytes());
    keccak256(&buf)
}

/// `keccak256(abi.encode(COMMITMENT_DOMAIN, schemeId, commitment))`.
///
/// `abi.encode` of three `bytes32` is their concatenation (96 bytes).
pub fn commitment_id(scheme_id: &[u8; 32], commitment: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 96];
    buf[..32].copy_from_slice(&COMMITMENT_DOMAIN);
    buf[32..64].copy_from_slice(scheme_id);
    buf[64..].copy_from_slice(commitment);
    keccak256(&buf)
}

/// `keccak256(abi.encode(AVAILABILITY_DOMAIN, schemeId, commitment, vh))`.
pub fn availability_statement(
    scheme_id: &[u8; 32],
    commitment: &[u8; 32],
    blob_versioned_hash: &[u8; 32],
) -> [u8; 32] {
    let mut buf = [0u8; 128];
    buf[..32].copy_from_slice(&AVAILABILITY_DOMAIN);
    buf[32..64].copy_from_slice(scheme_id);
    buf[64..96].copy_from_slice(commitment);
    buf[96..].copy_from_slice(blob_versioned_hash);
    keccak256(&buf)
}

/// `0x01 || sha256(kzg_commitment)[1:]` — the EIP-4844 versioned hash.
///
/// `kzg_commitment` is the 48-byte compressed G1 point.
pub fn versioned_hash(kzg_commitment: &[u8]) -> Option<[u8; 32]> {
    if kzg_commitment.len() != 48 {
        return None;
    }
    let d = sha256(kzg_commitment);
    let mut out = [0u8; 32];
    out[0] = VERSIONED_HASH_VERSION_KZG;
    out[1..].copy_from_slice(&d[1..]);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8; 32]) -> alloc::string::String {
        use alloc::format;
        let mut s = alloc::string::String::new();
        for x in b {
            s.push_str(&format!("{:02x}", x));
        }
        s
    }

    #[test]
    fn pinned_vector_matches_solidity_and_js() {
        assert_eq!(
            hex(&COMMITMENT_DOMAIN),
            "158fc486f5a87edae593eff89c00febd589bd4f583ff65dd48ec6ebf6054626b"
        );
        assert_eq!(
            hex(&AVAILABILITY_DOMAIN),
            "f007545b9efcac52d43811beee23b6fdf9bb7336c74e1e72c9326cf95b9d49a3"
        );

        let scheme_id = scheme_domain("test", 1);
        assert_eq!(
            hex(&scheme_id),
            "da6196460f52a76de36f009aae8cdacab842775ae795275e83bbe15d42eef615"
        );

        let mut commitment = [0u8; 32];
        commitment[31] = 0xaa;
        assert_eq!(
            hex(&commitment_id(&scheme_id, &commitment)),
            "95d8949b37bfb38a661829ab602c475b3b45f08bd1cb7a12a8429a0f46abc8c2"
        );

        let mut vh = [0u8; 32];
        vh[31] = 0xbb;
        assert_eq!(
            hex(&availability_statement(&scheme_id, &commitment, &vh)),
            "c719b512f5231e9a055275e091ae2e8076a226b20859713ffad831cfc7713541"
        );
    }

    /// Cross-repo invariant with prawna's `prawna-blob` crate: the same
    /// 4096-epoch * 32-slot horizon on both sides.
    #[test]
    fn da_horizon_matches_prawna() {
        assert_eq!(BLOB_DA_HORIZON_BLOCKS, 131_072);
        assert_eq!(BLOB_DA_HORIZON_BLOCKS, 4096 * 32);
    }

    #[test]
    fn versioned_hash_is_version_byte_plus_sha256() {
        let mut c = [0u8; 48];
        c[0] = 0xc0;
        let vh = versioned_hash(&c).unwrap();
        assert_eq!(vh[0], 0x01);
        let d = sha256(&c);
        assert_eq!(&vh[1..], &d[1..]);
        assert!(versioned_hash(&[0u8; 47]).is_none());
    }
}
