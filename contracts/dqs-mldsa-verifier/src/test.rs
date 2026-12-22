//! The DQS verifier inside the real OpenZeppelin smart account: the stellar-accounts v0.8.0 account build that Smart
//! Account Kit deploys (`c514d35e…`, fetched from testnet into wasm/) and OpenZeppelin's v0.8.0 Ed25519 verifier,
//! with one context rule that needs both an Ed25519 and an ML-DSA-44 signature. Authorization entries are built the
//! way a client builds them (OpenZeppelin's `auth_entries` test is the reference).

extern crate std;

use ed25519_dalek::{Signer as _, SigningKey as EdKey};
use ml_dsa::{MlDsa44, SigningKey as PqKey};
use soroban_sdk::{
    contract, contractimpl, map,
    testutils::Ledger,
    vec,
    xdr::{
        Hash as XdrHash, HashIdPreimage, HashIdPreimageSorobanAuthorization, InvokeContractArgs, Limits, ScVal,
        SorobanAddressCredentials, SorobanAuthorizationEntry, SorobanAuthorizedFunction,
        SorobanAuthorizedInvocation, SorobanCredentials, VecM, WriteXdr,
    },
    Address, Bytes, BytesN, Env, IntoVal, Map, TryFromVal, Val,
};

use crate::{DqsMlDsaVerifier, CONTEXT};

mod account {
    soroban_sdk::contractimport!(file = "../../wasm/oz-smart-account-v0.8.0.wasm");
}
mod ed25519_verifier {
    soroban_sdk::contractimport!(file = "../../wasm/oz-ed25519-verifier-v0.8.0.wasm");
}
use account::{AuthDigestPreimage, AuthPayload, Signer};

const NONCE: i64 = 7;
const EXPIRATION_LEDGER: u32 = 1_000;

#[contract]
pub struct Probe;

#[contractimpl]
impl Probe {
    pub fn ping(_e: Env, caller: Address) {
        caller.require_auth();
    }
}

struct Keys {
    ed: EdKey,
    pq: PqKey<MlDsa44>,
}

fn keys(seed: u8) -> Keys {
    Keys { ed: EdKey::from_bytes(&[seed; 32]), pq: PqKey::<MlDsa44>::from_seed(&[seed.wrapping_add(1); 32].into()) }
}

fn pq_public(k: &PqKey<MlDsa44>) -> std::vec::Vec<u8> {
    k.expanded_key().verifying_key().encode().to_vec()
}

struct Fixture {
    e: Env,
    account: Address,
    probe: Address,
    ed_signer: Signer,
    pq_signer: Signer,
    k: Keys,
}

fn setup() -> Fixture {
    let e = Env::default();
    e.ledger().set_sequence_number(10);
    let k = keys(3);
    let ed_verifier = e.register(ed25519_verifier::WASM, ());
    let dqs = e.register(DqsMlDsaVerifier, ());
    let ed_signer = Signer::External(ed_verifier, Bytes::from_array(&e, k.ed.verifying_key().as_bytes()));
    let pk_hash = e.crypto().sha256(&Bytes::from_slice(&e, &pq_public(&k.pq))).to_bytes();
    let pq_signer = Signer::External(dqs, pk_hash.into());
    // The constructor makes the Default rule (id 0) from these signers. A rule with no policies needs all of them.
    let account = e.register(account::WASM, (vec![&e, ed_signer.clone(), pq_signer.clone()], Map::<Address, Val>::new(&e)));
    let probe = e.register(Probe, ());
    Fixture { e, account, probe, ed_signer, pq_signer, k }
}

fn to_scval<T: IntoVal<Env, Val>>(e: &Env, v: T) -> ScVal {
    ScVal::try_from_val(e, &v.into_val(e)).unwrap()
}

impl Fixture {
    fn invocation(&self) -> SorobanAuthorizedInvocation {
        SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: (&self.probe).into(),
                function_name: "ping".try_into().unwrap(),
                args: std::vec![to_scval(&self.e, self.account.clone())].try_into().unwrap(),
            }),
            sub_invocations: VecM::default(),
        }
    }
    fn signature_payload(&self, nonce: i64) -> BytesN<32> {
        let preimage = HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
            network_id: XdrHash(self.e.ledger().get().network_id),
            nonce,
            signature_expiration_ledger: EXPIRATION_LEDGER,
            invocation: self.invocation(),
        });
        let xdr = preimage.to_xdr(Limits::none()).unwrap();
        self.e.crypto().sha256(&Bytes::from_slice(&self.e, &xdr)).to_bytes()
    }
    /// What every External signer signs, from the account's own `auth_digest` view.
    fn digest(&self, nonce: i64) -> [u8; 32] {
        let pre = AuthDigestPreimage {
            account: self.account.clone(),
            context_rule_ids: vec![&self.e, 0u32],
            signature_payload: self.signature_payload(nonce),
        };
        account::Client::new(&self.e, &self.account).auth_digest(&pre).to_array()
    }
    fn ed_sig(&self, digest: &[u8; 32]) -> Bytes {
        Bytes::from_array(&self.e, &self.k.ed.sign(digest).to_bytes())
    }
    fn pq_sig_with(&self, key: &PqKey<MlDsa44>, digest: &[u8; 32], ctx: &[u8]) -> Bytes {
        let sig = key.expanded_key().sign_deterministic(digest, ctx).unwrap();
        let mut b = pq_public(key);
        b.extend_from_slice(&sig.encode());
        Bytes::from_slice(&self.e, &b)
    }
    fn pq_sig(&self, digest: &[u8; 32]) -> Bytes {
        self.pq_sig_with(&self.k.pq, digest, CONTEXT)
    }
    fn authorize(&self, signers: Map<Signer, Bytes>) {
        let payload = AuthPayload { signers, context_rule_ids: vec![&self.e, 0u32] };
        self.e.set_auths(&[SorobanAuthorizationEntry {
            credentials: SorobanCredentials::Address(SorobanAddressCredentials {
                address: (&self.account).into(),
                nonce: NONCE,
                signature_expiration_ledger: EXPIRATION_LEDGER,
                signature: to_scval(&self.e, payload),
            }),
            root_invocation: self.invocation(),
        }]);
    }
    fn ping(&self) -> bool {
        ProbeClient::new(&self.e, &self.probe).try_ping(&self.account).is_ok()
    }
}

#[test]
fn both_signatures_authorize() {
    let f = setup();
    let d = f.digest(NONCE);
    f.authorize(map![&f.e, (f.ed_signer.clone(), f.ed_sig(&d)), (f.pq_signer.clone(), f.pq_sig(&d))]);
    f.e.cost_estimate().budget().reset_default();
    assert!(f.ping());
    std::println!("check_auth with Ed25519 + ML-DSA-44: {} CPU instructions", f.e.cost_estimate().budget().cpu_instruction_cost());
}

#[test]
fn the_normal_signature_alone_is_refused() {
    let f = setup();
    let d = f.digest(NONCE);
    f.authorize(map![&f.e, (f.ed_signer.clone(), f.ed_sig(&d))]);
    assert!(!f.ping());
}

#[test]
fn the_post_quantum_signature_alone_is_refused() {
    let f = setup();
    let d = f.digest(NONCE);
    f.authorize(map![&f.e, (f.pq_signer.clone(), f.pq_sig(&d))]);
    assert!(!f.ping());
}

#[test]
fn another_ml_dsa_key_is_refused() {
    let f = setup();
    let d = f.digest(NONCE);
    let other = keys(9).pq;
    f.authorize(map![&f.e, (f.ed_signer.clone(), f.ed_sig(&d)), (f.pq_signer.clone(), f.pq_sig_with(&other, &d, CONTEXT))]);
    assert!(!f.ping());
}

#[test]
fn a_changed_signature_byte_is_refused() {
    let f = setup();
    let d = f.digest(NONCE);
    let good = f.pq_sig(&d);
    let mut raw = std::vec![0u8; good.len() as usize];
    good.copy_into_slice(&mut raw);
    let last = raw.len() - 100;
    raw[last] ^= 1;
    f.authorize(map![&f.e, (f.ed_signer.clone(), f.ed_sig(&d)), (f.pq_signer.clone(), Bytes::from_slice(&f.e, &raw))]);
    assert!(!f.ping());
}

#[test]
fn a_signature_without_the_dqs_context_is_refused() {
    let f = setup();
    let d = f.digest(NONCE);
    f.authorize(map![&f.e, (f.ed_signer.clone(), f.ed_sig(&d)), (f.pq_signer.clone(), f.pq_sig_with(&f.k.pq, &d, b""))]);
    assert!(!f.ping());
}

#[test]
fn an_ml_dsa_signature_for_another_authorization_is_refused() {
    let f = setup();
    let d = f.digest(NONCE);
    let other = f.digest(NONCE + 1); // a different nonce: what an old DQS signature would carry
    // The Ed25519 half is valid for this authorization, so only the DQS verifier can refuse it.
    f.authorize(map![&f.e, (f.ed_signer.clone(), f.ed_sig(&d)), (f.pq_signer.clone(), f.pq_sig(&other))]);
    assert!(!f.ping());
}
