# Diamondz Quantum Shield on Stellar

**A post-quantum signer for OpenZeppelin smart accounts on Stellar, using the same ML-DSA-44 key that guards DQS accounts on EVM chains.**

Stellar's Protocol 30 (CAP-87, on mainnet since November 23, 2026) lets contracts verify ML-DSA signatures. OpenZeppelin smart accounts already take pluggable signers through verifier contracts. This repository is that verifier for DQS: put its signer in the same rule as the account's existing signer (a passkey or an Ed25519 key), and every action needs both a normal signature and a post-quantum one. The account's code doesn't change.

It's the Stellar side of [Diamondz Quantum Shield](https://github.com/Diamondz-Quantum-Shield/dqs-validator), which protects Safe and Kernel smart accounts on EVM chains with a hybrid one-time ECDSA + ML-DSA-44 signature. One ML-DSA-44 key can sign for both: each chain signs under its own domain, so a signature for one is never valid on the other.

Testnet only. Not audited.

## How it works

| | |
|---|---|
| Contract | `contracts/dqs-mldsa-verifier`: `verify(hash, key_data, sig_data)`, `canonicalize_key`, `batch_canonicalize_key` (OpenZeppelin stellar-accounts v0.8.0 verifier interface) |
| Signer on the account | `Signer::External(verifier, sha256(public_key))`. OpenZeppelin caps key data at 256 bytes and an ML-DSA-44 public key is 1,312, so the account stores the key's hash |
| Signature data | `public_key (1,312 bytes) ‖ signature (2,420 bytes)` |
| What is signed | the 32-byte digest OpenZeppelin accounts give External signers, `sha256(AuthDigestPreimage.to_xdr())` (the account, the chosen rule ids and the network's signature payload) |
| Context string | `dqs/stellar/v1` (FIPS 204 domain separation) |
| Check | `env.crypto().ml_dsa_44_verify`, the Protocol 30 host function |

The verifier is stateless, with no admin and no upgrade function, so its behavior can't change under the accounts that rely on it. A wrong public key returns `false`; a malformed or invalid signature panics, which fails the authorization either way.

## On Stellar testnet

| | |
|---|---|
| DQS ML-DSA-44 verifier | [`CDMKH63BD5OBLT2LBX5VTQWKS73QNLP6YY6DOTS54TI52LZ3RKGRMTIP`](https://stellar.expert/explorer/testnet/contract/CDMKH63BD5OBLT2LBX5VTQWKS73QNLP6YY6DOTS54TI52LZ3RKGRMTIP) |
| OpenZeppelin Ed25519 verifier (v0.8.0 example, built from source) | [`CA57Q6FULO24WDAZKLWC46WNRW5TKL26MC4773YL2WWDRTOURCUPK7RN`](https://stellar.expert/explorer/testnet/contract/CA57Q6FULO24WDAZKLWC46WNRW5TKL26MC4773YL2WWDRTOURCUPK7RN) |
| Smart account: OpenZeppelin stellar-accounts v0.8.0, the build Smart Account Kit deploys (`c514d35e…`) | [`CD3WADYSEUV2GL3F6K7GFZK5UPRI2DBOIDHULJKZJZC5F2OQHLU5BXW7`](https://stellar.expert/explorer/testnet/contract/CD3WADYSEUV2GL3F6K7GFZK5UPRI2DBOIDHULJKZJZC5F2OQHLU5BXW7) |

The account's only rule needs an Ed25519 signature and a DQS signature. `tools/live-testnet.mjs` tried each combination with the signed authorization entry in simulation ("enforce" mode, which runs the account's `__check_auth`), then sent the accepted one:

| Authorization | Result |
|---|---|
| Ed25519 signature only | refused |
| ML-DSA-44 signature only | refused |
| Ed25519 + another ML-DSA-44 key | refused |
| Ed25519 + ML-DSA-44 without the DQS context | refused |
| Ed25519 + ML-DSA-44 (both) | accepted (4,952,070 CPU instructions) |

The accepted pair moved 1 XLM out of the account: [`c8989832b800e9dfd931fe972e06e0040db8546f23bf0bd39d0183dc72de30fa`](https://stellar.expert/explorer/testnet/tx/c8989832b800e9dfd931fe972e06e0040db8546f23bf0bd39d0183dc72de30fa) (balance 5 → 4 XLM). All IDs and results: [`deployments/testnet.json`](deployments/testnet.json).

The ML-DSA-44 key is the one the DQS testnet accounts on Arbitrum Sepolia use (`tools/mldsa.mjs` in dqs-validator derives it from the same seed).

## Tests

`cargo test` runs the verifier inside the real OpenZeppelin account: the `c514d35e…` WASM fetched from testnet (`wasm/oz-smart-account-v0.8.0.wasm`) and OpenZeppelin's v0.8.0 Ed25519 verifier (`wasm/oz-ed25519-verifier-v0.8.0.wasm`), with authorization entries built the way a client builds them.

- both signatures authorize (about 4.0M CPU instructions for the whole call)
- either signature alone is refused
- another ML-DSA-44 key is refused
- one changed signature byte is refused
- a signature without the DQS context is refused
- an ML-DSA-44 signature made for another authorization (another nonce) is refused, with a valid Ed25519 signature beside it

## Run it

```bash
cargo test                          # 7 tests
stellar contract build              # target/wasm32v1-none/release/dqs_mldsa_verifier.wasm
cd tools && npm install && cd ..
# testnet keys in the environment: DQS_PQ_SEED (32-byte hex), DQS_STELLAR_SOURCE_SECRET, DQS_STELLAR_ED_SECRET
node tools/live-testnet.mjs         # simulate the five authorizations
node tools/live-testnet.mjs --send  # deploy (first run) and send the accepted transfer
```

Needs soroban-sdk 30 and Stellar CLI 30 or later (the ML-DSA host functions arrived with Protocol 30).

## Limits, stated plainly

- **Not audited.** Neither this verifier nor the ML-DSA libraries used to sign (`@noble/post-quantum`, RustCrypto `ml-dsa`) have been audited for this use.
- **Only the account's own authorization is post-quantum.** The transaction's source account and fee payer still sign with Ed25519 (Stellar plans post-quantum signers for `G…` accounts in Q1 2027).
- **The protection holds only if every rule that can act needs the DQS signer.** Any rule that still accepts the old signer alone is a way around it, and a rule must remain that can manage the account (see OpenZeppelin's caveats on losing the last administrative rule).
- **Size.** Each DQS authorization carries 3,732 bytes of key and signature.
- The guardian lockdown and one-time key rotation of DQS on EVM aren't part of this verifier.

## License

MIT. `wasm/` holds OpenZeppelin's code (MIT): the stellar-accounts v0.8.0 smart account build and the v0.8.0 Ed25519 verifier example.
