// Live run on Stellar testnet: an OpenZeppelin smart account (stellar-accounts v0.8.0, the build Smart Account Kit
// deploys) whose only rule needs an Ed25519 signature AND a DQS ML-DSA-44 signature, spending 1 XLM.
//
//   node tools/live-testnet.mjs            # deploy (once), then check the refusals and the accepted pair by simulation
//   node tools/live-testnet.mjs --send     # ... and send the two-signature transfer
//
// Refusals are checked by simulating with the signed authorization entry ("enforce" auth mode), which runs the
// account's __check_auth, so nothing is spent on them. Testnet only.
// Keys (testnet only), read from the environment, never printed:
//   DQS_PQ_SEED               32-byte ML-DSA-44 seed: the same key DQS uses on Arbitrum Sepolia
//   DQS_STELLAR_SOURCE_SECRET fee payer (S…), friendbot-funded
//   DQS_STELLAR_ED_SECRET     the smart account's Ed25519 signer (S…)
import { readFileSync, writeFileSync, existsSync, mkdirSync, unlinkSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import { Address, Contract, Keypair, Networks, Operation, TransactionBuilder, hash, nativeToScVal, rpc, scValToNative, xdr } from "@stellar/stellar-sdk";

const RPC = process.env.STELLAR_RPC_URL || "https://soroban-testnet.stellar.org";
const PASSPHRASE = Networks.TESTNET;
const ROOT = new URL("..", import.meta.url).pathname;
const OUT = ROOT + "deployments/testnet.json";
const ACCOUNT_WASM_HASH = "c514d35ea67eaea9bfc1fb3327854c0c06111bc1ddebd4fe217c504c1004b9e1"; // stellar-accounts v0.8.0
const CONTEXT = new TextEncoder().encode("dqs/stellar/v1");
const SEND = process.argv.includes("--send");

for (const k of ["DQS_PQ_SEED", "DQS_STELLAR_SOURCE_SECRET", "DQS_STELLAR_ED_SECRET"]) if (!process.env[k]) throw new Error(`missing ${k}`);
const server = new rpc.Server(RPC);
const net = await server.getNetwork();
if (net.passphrase !== PASSPHRASE) throw new Error("not Stellar testnet: refusing");

const src = Keypair.fromSecret(process.env.DQS_STELLAR_SOURCE_SECRET);
const ed = Keypair.fromSecret(process.env.DQS_STELLAR_ED_SECRET);
const seed = Uint8Array.from(Buffer.from(process.env.DQS_PQ_SEED.replace(/^0x/, ""), "hex"));
if (seed.length !== 32) throw new Error("DQS_PQ_SEED must be 32 bytes");
const pq = ml_dsa44.keygen(seed);
const pqHash = Buffer.from(hash(Buffer.from(pq.publicKey)));
const log = (...a) => console.log(...a);

// ---------- deploy (once): via the Stellar CLI, which reads the source key from the environment ----------
const cli = (args) => {
  try {
    return execFileSync("stellar", [...args.slice(0, args[1] === "id" ? 3 : 2), "--network", "testnet", ...args.slice(args[1] === "id" ? 3 : 2)], { env: { PATH: process.env.PATH, HOME: process.env.HOME, STELLAR_ACCOUNT: process.env.DQS_STELLAR_SOURCE_SECRET }, stdio: ["ignore", "pipe", "pipe"] }).toString().trim().split("\n").pop();
  } catch (e) {
    throw new Error(`stellar ${args.slice(0, 2).join(" ")} failed:\n${(e.stderr || "").toString().replace(/S[A-Z2-7]{55}/g, "S…").slice(0, 1500)}`);
  }
};
// Contracts already deployed by an interrupted run are reused.
const PART = ROOT + "deployments/.partial.json";
const part = existsSync(PART) ? JSON.parse(readFileSync(PART, "utf8")) : {};
const once = (k, f) => { if (!part[k]) { part[k] = f(); mkdirSync(ROOT + "deployments", { recursive: true }); writeFileSync(PART, JSON.stringify(part)); } return part[k]; };
let dep = existsSync(OUT) ? JSON.parse(readFileSync(OUT, "utf8")) : null;
if (!dep) {
  if (!SEND) { log("Nothing deployed yet. Run with --send to deploy and send."); process.exit(0); }
  await fetch(`https://friendbot.stellar.org/?addr=${src.publicKey()}`).catch(() => {});
  const dqs = once("dqs", () => cli(["contract", "deploy", "--wasm", ROOT + "target/wasm32v1-none/release/dqs_mldsa_verifier.wasm"]));
  const edv = once("edv", () => cli(["contract", "deploy", "--wasm", ROOT + "wasm/oz-ed25519-verifier-v0.8.0.wasm"]));
  const signers = JSON.stringify([{ External: [edv, Buffer.from(ed.rawPublicKey()).toString("hex")] }, { External: [dqs, Buffer.from(pqHash).toString("hex")] }]);
  const account = once("account", () => cli(["contract", "deploy", "--wasm-hash", ACCOUNT_WASM_HASH, "--", "--signers", signers, "--policies", "{}"]));
  const native = cli(["contract", "id", "asset", "--asset", "native"]);
  cli(["contract", "invoke", "--id", native, "--", "transfer", "--from", src.publicKey(), "--to", account, "--amount", "50000000"]); // 5 XLM
  dep = { network: "testnet", deployedAt: new Date().toISOString(), explorer: "https://stellar.expert/explorer/testnet", dqsVerifier: dqs, ed25519Verifier: edv, account, accountWasmHash: ACCOUNT_WASM_HASH, nativeAsset: native, edSigner: ed.publicKey(), mlDsaPublicKeySha256: Buffer.from(pqHash).toString("hex"), context: "dqs/stellar/v1", attempts: {} };
  mkdirSync(ROOT + "deployments", { recursive: true });
  writeFileSync(OUT, JSON.stringify(dep, null, 2));
  log("deployed: verifier", dqs, "· ed25519 verifier", edv, "· account", account);
}

// A deployment record made with other keys (e.g. the committed one) is never reused or overwritten.
if (dep.edSigner !== ed.publicKey() || dep.mlDsaPublicKeySha256 !== Buffer.from(pqHash).toString("hex")) {
  log(`${OUT} belongs to other keys. Move it aside to deploy your own account.`);
  process.exit(1);
}
if (existsSync(PART)) unlinkSync(PART);

// ---------- the authorization ----------
const scSym = (s) => xdr.ScVal.scvSymbol(s);
const entry = (k, v) => new xdr.ScMapEntry({ key: scSym(k), val: v });
const signer = (verifier, keyData) => xdr.ScVal.scvVec([scSym("External"), Address.fromString(verifier).toScVal(), xdr.ScVal.scvBytes(Buffer.from(keyData))]);
const edSigner = signer(dep.ed25519Verifier, ed.rawPublicKey());
const pqSigner = signer(dep.dqsVerifier, pqHash);

async function spendTx(signers) {
  const acct = await server.getAccount(src.publicKey());
  const op = new Contract(dep.nativeAsset).call("transfer", Address.fromString(dep.account).toScVal(), Address.fromString(src.publicKey()).toScVal(), nativeToScVal(10_000_000n, { type: "i128" }));
  let tx = new TransactionBuilder(acct, { fee: "1000000", networkPassphrase: PASSPHRASE }).addOperation(op).setTimeout(120).build();
  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) throw new Error("simulation failed: " + sim.error);
  const authList = sim.result.auth;
  // stellar-sdk 17 (js-xdr 5): struct fields and union arms are properties.
  // Simulation returns ADDRESS_V2 credentials (CAP-71), whose signed payload also binds the account address.
  const credsOf = (a) => a.credentials.address ?? a.credentials.addressV2;
  const auth = authList.find((a) => credsOf(a) && Address.fromScAddress(credsOf(a).address).toString() === dep.account);
  if (!auth) throw new Error("no authorization entry for the smart account");
  const creds = credsOf(auth);
  const exp = (await server.getLatestLedger()).sequence + 100;
  creds.signatureExpirationLedger = exp;
  const networkId = hash(Buffer.from(PASSPHRASE));
  const hashPreimage = auth.credentials.type === "sorobanCredentialsAddress"
    ? xdr.HashIdPreimage.envelopeTypeSorobanAuthorization(new xdr.HashIdPreimageSorobanAuthorization({ networkId, nonce: creds.nonce, signatureExpirationLedger: exp, invocation: auth.rootInvocation }))
    : xdr.HashIdPreimage.envelopeTypeSorobanAuthorizationWithAddress(new xdr.HashIdPreimageSorobanAuthorizationWithAddress({ networkId, nonce: creds.nonce, invocation: auth.rootInvocation, address: creds.address, signatureExpirationLedger: exp }));
  const sigPayload = hash(hashPreimage.toXDR());
  const preimage = xdr.ScVal.scvMap([entry("account", Address.fromString(dep.account).toScVal()), entry("context_rule_ids", xdr.ScVal.scvVec([xdr.ScVal.scvU32(0)])), entry("signature_payload", xdr.ScVal.scvBytes(sigPayload))]);
  const digest = hash(preimage.toXDR());
  // The account's own view must agree with the local digest before anything is signed.
  const view = await server.simulateTransaction(new TransactionBuilder(acct, { fee: "100", networkPassphrase: PASSPHRASE }).addOperation(new Contract(dep.account).call("auth_digest", preimage)).setTimeout(60).build());
  if (rpc.Api.isSimulationError(view) || Buffer.compare(Buffer.from(scValToNative(view.result.retval)), digest) !== 0) throw new Error("auth_digest mismatch");
  const sigs = signers(digest);
  // The host requires map keys in order; both keys are External signers, so they sort by verifier contract id.
  // Both are vec[Symbol "External", contract address, bytes]: their XDR differs first at the contract id, so byte
  // order of the encodings is the host's order.
  const signerMap = xdr.ScVal.scvMap(sigs.sort((a, b) => Buffer.compare(Buffer.from(a[0].toXDR()), Buffer.from(b[0].toXDR()))).map(([k, v]) => new xdr.ScMapEntry({ key: k, val: xdr.ScVal.scvBytes(Buffer.from(v)) })));
  creds.signature = (xdr.ScVal.scvMap([entry("context_rule_ids", xdr.ScVal.scvVec([xdr.ScVal.scvU32(0)])), entry("signers", signerMap)]));
  const fresh = await server.getAccount(src.publicKey());
  tx = new TransactionBuilder(fresh, { fee: "1000000", networkPassphrase: PASSPHRASE })
    .addOperation(Operation.invokeHostFunction({ func: tx.operations[0].func, auth: [auth] })).setTimeout(120).build();
  const enforced = await server.simulateTransaction(tx, undefined, "enforce");
  return { tx, enforced, digest };
}

const edSig = (d) => ed.sign(Buffer.from(d));
const pqSig = (d, key = pq, ctx = CONTEXT) => Buffer.concat([Buffer.from(key.publicKey), Buffer.from(ml_dsa44.sign(Uint8Array.from(d), key.secretKey, { context: ctx }))]);
const other = ml_dsa44.keygen(Uint8Array.from(hash(Buffer.concat([Buffer.from(seed), Buffer.from("other")]))));
const attempts = [
  ["Ed25519 signature only", (d) => [[edSigner, edSig(d)]]],
  ["ML-DSA-44 signature only", (d) => [[pqSigner, pqSig(d)]]],
  ["Ed25519 + another ML-DSA-44 key", (d) => [[edSigner, edSig(d)], [pqSigner, pqSig(d, other)]]],
  ["Ed25519 + ML-DSA-44 without the DQS context", (d) => [[edSigner, edSig(d)], [pqSigner, pqSig(d, pq, new Uint8Array())]]],
  ["Ed25519 + ML-DSA-44 (both)", (d) => [[edSigner, edSig(d)], [pqSigner, pqSig(d)]]],
];
log("account   ", dep.account);
log("verifier  ", dep.dqsVerifier, "(DQS ML-DSA-44)");
let accepted = null;
for (const [label, make] of attempts) {
  const r = await spendTx(make);
  const ok = !rpc.Api.isSimulationError(r.enforced);
  const field = (o, k) => (typeof o[k] === "function" ? o[k]() : o[k]);
  const cpu = ok ? Number(field(field(r.enforced.transactionData.build(), "resources"), "instructions")) : null;
  const why = ok ? "" : (String(r.enforced.error).match(/Error\([A-Za-z]+, #?[A-Za-z0-9]+\)/g) || [String(r.enforced.error).slice(0, 80)]).slice(0, 2).join(" ");
  log(`${ok ? "ACCEPTED" : "REFUSED "}  ${label}${ok ? `  (${cpu.toLocaleString("en-US")} CPU instructions)` : `  [${why}]`}`);
  dep.attempts[label] = ok ? { result: "accepted in simulation", cpuInstructions: cpu } : { result: "refused in simulation", error: why };
  if (label.endsWith("(both)")) accepted = ok ? r : null;
}
if (SEND && accepted) {
  const before = (await server.getLatestLedger()).sequence;
  const r = await spendTx(attempts.at(-1)[1]); // fresh nonce and expiry
  const tx = rpc.assembleTransaction(r.tx, r.enforced).build();
  tx.sign(src);
  const sent = await server.sendTransaction(tx);
  if (sent.status === "ERROR") throw new Error("send failed: " + JSON.stringify(sent.errorResult));
  let res;
  for (let i = 0; i < 30; i++) { res = await server.getTransaction(sent.hash); if (res.status !== "NOT_FOUND") break; await new Promise((s) => setTimeout(s, 2000)); }
  log(`sent 1 XLM from the account with both signatures: ${sent.hash} ${res.status}`);
  dep.transfer = { hash: sent.hash, status: res.status, ledger: res.ledger ?? null, fromLedger: before };
}
writeFileSync(OUT, JSON.stringify(dep, null, 2));
