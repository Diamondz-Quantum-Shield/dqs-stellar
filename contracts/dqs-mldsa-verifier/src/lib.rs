#![no_std]
//! Diamondz Quantum Shield (DQS) on Stellar: an ML-DSA-44 (FIPS 204) verifier for OpenZeppelin smart accounts.
//!
//! An OpenZeppelin smart account (stellar-accounts v0.8.0) hands each `Signer::External(verifier, key_data)` to its
//! verifier contract with the 32-byte digest it signs (`sha256(AuthDigestPreimage.to_xdr())`). Put this verifier's
//! signer in the same context rule as the account's existing signer (a passkey or an Ed25519 key) and every action
//! needs both: a normal signature and a post-quantum one. The check is Stellar's own host function from Protocol 30
//! (CAP-87), so it costs ordinary contract fees.
//!
//! Formats:
//! - `key_data` = `sha256(public_key)`, 32 bytes. OpenZeppelin caps key data at 256 bytes and an ML-DSA-44 public key
//!   is 1,312, so the account stores the key's hash and every signature carries the key.
//! - `sig_data` = `public_key (1,312 bytes) || signature (2,420 bytes)`.
//! - The signature is over the 32-byte digest with the context string [`CONTEXT`]. The context keeps a DQS signature
//!   for Stellar from being valid anywhere else, including DQS on EVM chains, where the same ML-DSA-44 key can sign.
//!
//! The contract is stateless and has no admin and no upgrade function, so its behavior can't change under the
//! accounts that rely on it.

use soroban_sdk::{contract, contracterror, contractimpl, panic_with_error, Bytes, BytesN, Env, Vec};

/// ML-DSA-44 public key length (FIPS 204).
pub const PUBLIC_KEY_LEN: u32 = 1312;
/// ML-DSA-44 signature length (FIPS 204).
pub const SIGNATURE_LEN: u32 = 2420;
/// Domain separation for DQS signatures on Stellar.
pub const CONTEXT: &[u8] = b"dqs/stellar/v1";

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum DqsError {
    /// The digest isn't 32 bytes.
    BadDigest = 1,
    /// `sig_data` isn't a 1,312-byte public key followed by a 2,420-byte signature.
    BadSigData = 2,
}

#[contract]
pub struct DqsMlDsaVerifier;

#[contractimpl]
impl DqsMlDsaVerifier {
    /// `true` when `sig_data` carries the public key whose SHA-256 is `key_data` and a valid ML-DSA-44 signature by
    /// it over `hash` with the DQS context. `false` when the public key isn't the one the account registered; panics
    /// on malformed input or an invalid signature (the host function panics), which fails the authorization.
    pub fn verify(e: Env, hash: Bytes, key_data: BytesN<32>, sig_data: Bytes) -> bool {
        if hash.len() != 32 {
            panic_with_error!(&e, DqsError::BadDigest);
        }
        if sig_data.len() != PUBLIC_KEY_LEN + SIGNATURE_LEN {
            panic_with_error!(&e, DqsError::BadSigData);
        }
        let pk = sig_data.slice(0..PUBLIC_KEY_LEN);
        if e.crypto().sha256(&pk).to_bytes() != key_data {
            return false;
        }
        let pk: BytesN<1312> = pk.try_into().unwrap_or_else(|_| panic_with_error!(&e, DqsError::BadSigData));
        let sig: BytesN<2420> = sig_data
            .slice(PUBLIC_KEY_LEN..)
            .try_into()
            .unwrap_or_else(|_| panic_with_error!(&e, DqsError::BadSigData));
        e.crypto().ml_dsa_44_verify(&pk, &hash, &sig, &Bytes::from_slice(&e, CONTEXT));
        true
    }

    /// The form the account compares signers by: the key hash itself.
    pub fn canonicalize_key(_e: Env, key_data: BytesN<32>) -> Bytes {
        key_data.into()
    }

    pub fn batch_canonicalize_key(e: Env, key_data: Vec<BytesN<32>>) -> Vec<Bytes> {
        let mut out = Vec::new(&e);
        for k in key_data.iter() {
            out.push_back(k.into());
        }
        out
    }
}

#[cfg(test)]
mod test;
