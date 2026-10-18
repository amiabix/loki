const assert = require('node:assert/strict');
const wasm = require('./pkg/loki_wasm_spike.js');

assert.equal(wasm.frost_sign_2_of_3(), true);
console.log('frost_2_of_3=true');

const ak = Buffer.from('c605c0eb00d6bb40b6d058a7308f85883a9b589feb7c4d07265951d415fb1e34', 'hex');
const fvk = wasm.derive_zip2005_fvk(ak, new Uint8Array(32).fill(42));
assert.equal(Buffer.from(fvk).toString('hex'),
  'c605c0eb00d6bb40b6d058a7308f85883a9b589feb7c4d07265951d415fb1e34' +
  '18c5cd0dcf61488eec0ce2981deaa3343f36606137da78739171664d4dde5e37' +
  'cff6fe36aff82c5c4b70b1d325d3c78992551f611495a7b2fc7ba30cb42a3006');
console.log('zip2005_fvk_vector=true');

assert.equal(wasm.trial_decrypt_one_action(), true);
console.log('ironwood_trial_decrypt=true');

const wallStart = Date.now();
const proofMs = wasm.build_and_prove_one_action_ms();
assert.ok(Number.isFinite(proofMs) && proofMs > 0);
console.log(`ironwood_one_action_proof_ms=${proofMs}`);
console.log(`candidate_key_build_and_proof_wall_ms=${Date.now() - wallStart}`);
