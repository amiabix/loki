// Integration exercise for a wasm-pack build made with --features fixtures.
const assert = require('node:assert/strict');
const crypto = require(process.env.LOKI_CRYPTO_PKG || './pkg/loki_crypto.js');
const bytes = value => Uint8Array.from(value);
const packet = (member, value) => ({ member, bytes: bytes(value) });

async function main() {
if (process.env.LOKI_THREADS) await crypto.initThreadPool(Number(process.env.LOKI_THREADS));
assert.equal(crypto.apiVersion(), 1);
assert.equal(crypto.zip2005Version(), 'zip2005-use-qsk-2026.8.0');
const vectorAk = Buffer.from('c605c0eb00d6bb40b6d058a7308f85883a9b589feb7c4d07265951d415fb1e34', 'hex');
const vectorFvk = crypto.deriveFvk(vectorAk, new Uint8Array(32).fill(42));
assert.equal(Buffer.from(vectorFvk).toString('hex'),
  'c605c0eb00d6bb40b6d058a7308f85883a9b589feb7c4d07265951d415fb1e34' +
  '18c5cd0dcf61488eec0ce2981deaa3343f36606137da78739171664d4dde5e37' +
  'cff6fe36aff82c5c4b70b1d325d3c78992551f611495a7b2fc7ba30cb42a3006');
const sealed = crypto.createProfile('test passphrase');
const profile = crypto.unlock(bytes(sealed), 'test passphrase');
assert.equal(profile.publicKey().length, 32);
assert.throws(() => crypto.unlock(bytes(sealed), 'wrong passphrase'));
profile.free();

const passphrase = 'member test passphrase';
const first = [1, 2, 3].map(member => crypto.dkgPart1(member, 2, 3, passphrase));
assert.ok(first[0].sealedState instanceof Uint8Array);
assert.ok(first[0].package instanceof Uint8Array);
const round1 = first.map((state, i) => packet(i + 1, state.package));
assert.throws(() => crypto.dkgPart2(bytes(first[0].sealedState), passphrase, round1.slice(1)));
const second = first.map(state => crypto.dkgPart2(bytes(state.sealedState), passphrase, round1));
const third = second.map((state, i) => crypto.dkgPart3(
  bytes(state.sealedState), passphrase,
  second.flatMap((peer, j) => j === i ? [] : [packet(j + 1, peer.outgoing.find(p => p.member === i + 1).bytes)]),
));
assert.deepEqual(bytes(third[0].groupAk), bytes(third[1].groupAk));
assert.deepEqual(bytes(third[1].groupAk), bytes(third[2].groupAk));
assert.ok(third[0].sealedShare instanceof Uint8Array);
const openedShare = crypto.unsealShare(bytes(third[0].sealedShare), passphrase);
assert.deepEqual(crypto.unsealShare(crypto.sealShare(openedShare, passphrase), passphrase), openedShare);
assert.throws(() => crypto.unsealShare(bytes(third[0].sealedShare), 'wrong passphrase'));
console.log('dkg_2_of_3=true');

const fvk = crypto.deriveFvk(bytes(third[0].groupAk), new Uint8Array(32).fill(7));
assert.equal(fvk.length, 96);
const recipient = crypto.externalAddress(bytes(fvk));
assert.equal(recipient.length, 43);
console.log('zip2005_fvk_vector=true');

const commitments = [0, 1].map(i => crypto.commit(bytes(third[i].sealedShare), passphrase));
const signingCommitments = commitments.map((value, i) => packet(i + 1, value.commitments));
const alpha = crypto.createRandomizer(bytes(third[0].publicPackage), signingCommitments);
assert.equal(alpha.length, 32);

const fixture = crypto.testFixture(bytes(fvk));
const found = crypto.trialDecrypt([fixture.action], bytes(fvk));
assert.equal(found.length, 1);
assert.equal(found[0].valueZat, 200000);
assert.ok(found[0].recipient instanceof Uint8Array);
assert.throws(() => crypto.trialDecrypt([{ ...fixture.action, encCiphertext: new Uint8Array(51) }], bytes(fvk)));
console.log('ironwood_trial_decrypt=true');

const candidate = crypto.buildCandidate({
  network: 'regtest', fvk: bytes(fvk), notes: [{ note: found[0], alpha: bytes(alpha) }],
  recipient: bytes(recipient), amountZat: 100000, memo: 'WASM payment',
  targetHeight: 2, expiryHeight: 8064,
});
assert.ok(candidate.length > 0);
assert.throws(() => crypto.buildCandidate({
  network: 'regtest', fvk: bytes(fvk), notes: [{ note: found[0], alpha: bytes(alpha) }],
  recipient: bytes(recipient), amountZat: 0, memo: '', targetHeight: 2, expiryHeight: 8064,
}));
const sighash = crypto.candidateSighash(candidate);
const signingPackage = crypto.makeSigningPackage(signingCommitments, sighash);
const shares = [0, 1].map(i => packet(i + 1, crypto.sign(
  bytes(third[i].sealedShare), passphrase, bytes(commitments[i].sealedNonces), signingPackage, alpha,
)));
const signature = crypto.aggregate(signingPackage, alpha, bytes(third[0].publicPackage), shares);
assert.equal(signature.length, 64);
console.log('frost_2_of_3_sign_aggregate=true');
const index = crypto.spendIndex(candidate, bytes(found[0].nullifier));
const signed = crypto.applySignature(candidate, index, signature);
fixture.witness.spendIndex = index;
assert.throws(() => crypto.prove(signed, new Uint8Array(32), bytes(fixture.anchor), [fixture.witness]));
if (process.env.WRITE_PROOF_FIXTURE) require('node:fs').writeFileSync(process.env.WRITE_PROOF_FIXTURE,
  JSON.stringify({ signedPczt: [...signed], sighash: [...sighash], anchor: [...fixture.anchor],
    witness: { ...fixture.witness, siblings: fixture.witness.siblings.map(value => [...value]) } }));
const start = performance.now();
const raw = crypto.prove(signed, sighash, bytes(fixture.anchor), [fixture.witness]);
const elapsed = Math.round(performance.now() - start);
assert.ok(raw.length > 0);
console.log(`full_build_candidate_prove_raw_tx_bytes=${raw.length}`);
console.log(`full_prove_ms=${elapsed}`);
}

main().catch(error => { console.error(error); process.exitCode = 1; });
