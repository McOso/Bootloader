// Build signed type-0x06 transactions for check-frame-1271.py. No RPC, private wallet or broadcast.
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const {
  Interface, Wallet, ZeroHash, concat, dataLength, encodeRlp, hexlify, keccak256, toBeArray, toBeHex, zeroPadValue
} = require("ethers");
const { liftDelegationProofs } = require("../src/examples/delegation-proofs.cjs");
const { transport1271 } = require("../src/examples/vectors.json");

const secp = toBeHex(0x81a1, 20);
const sphincs = toBeHex(0x81a3, 20);

// The redeemer signs only after the full proof list and the cropped manager call are known.
const sender = new Wallet(toBeHex(0xb0b, 32)); // OTHER_KEY in test/helpers/AccountSetup.sol
const n = value => hexlify(toBeArray(value));
const header = (mode, flags, target, gas, state = 0) =>
  [n(mode), n(flags), target, [n(gas), n(state)], "0x"];

function transaction(chainId, manager, calldata, extra) {
  const senderProof = {
    verifier: secp, key: zeroPadValue(sender.address, 32), message: ZeroHash, proof: new Uint8Array(65)
  };
  const proofs = [senderProof, ...extra];
  function encode(signing) {
    const frames = proofs.map(({ verifier, key, message, proof }) => {
      const claim = concat([key, message]);
      return [...header(3, 0, verifier, verifier === secp ? 3100 : 21300),
        signing ? [claim, n(dataLength(proof))] : concat([claim, proof])];
    });
    frames.push([...header(1, 3, "0x", 10000), "0x"]);
    frames.push([...header(2, 0, manager, 1000000, 500000), calldata]);
    const fees = [n(2n * 10n ** 18n), n(10n ** 9n)];
    return concat(["0x06", encodeRlp([n(chainId), [], n(0), sender.address, frames, fees, []])]);
  }
  const { r, s, yParity } = sender.signingKey.sign(keccak256(encode(true)));
  senderProof.proof = concat([toBeHex(yParity, 1), r, s]);
  return encode(false);
}

// A claim can be referenced more than once in one transaction. This only tests encoding, not the call limit.
function twice(data) {
  const abi = new Interface(["function redeemDelegations(bytes[],bytes32[],bytes[])"]);
  const args = abi.decodeFunctionData("redeemDelegations", data);
  return abi.encodeFunctionData("redeemDelegations", args.map(list => [...list, ...list]));
}

function fixture(logs, hybrid) {
  const fields = {};
  const code = [], slots = [], signers = [];
  for (const line of logs) {
    const [field, a, b, c] = line.split(" ");
    if (field === "code") code.push([a, Number(b), c]);
    else if (field === "slot") slots.push([a, b]);
    else if (field === "signer") signers.push({ verifier: a, key: b });
    else fields[field] = a;
  }
  const { chainId, manager, proxy, marker, module: route, authorityHash, data } = fields;
  const wallet = { address: proxy, module: route, signers, authorityHash };
  const request = { chainId, manager, data, accounts: [wallet] };
  const lifted = liftDelegationProofs(request);
  assert.deepEqual(lifted.proofs.map(p => p.verifier), hybrid ? [secp, sphincs] : [sphincs]);
  assert.deepEqual(lifted.proofs.map(p => dataLength(p.proof)), hybrid ? [65, 5682] : [5682]);
  assert.notEqual(lifted.proofs[0].message, ZeroHash);
  assert.equal(lifted.proofs[0].message, lifted.proofs.at(-1).message);
  assert.equal(lifted.proofs.at(-1).key, keccak256(signers.at(-1).key));
  assert(dataLength(lifted.data) < dataLength(data));
  assert.deepEqual(liftDelegationProofs({ ...request, data: twice(data) }),
    { data: twice(lifted.data), proofs: lifted.proofs });
  assert.deepEqual(liftDelegationProofs({ ...request, accounts: [{ ...wallet, module: transport1271 }] }),
    { data, proofs: [] });
  const unsupported = [...signers.slice(0, -1), { ...signers.at(-1), verifier: manager }];
  assert.deepEqual(liftDelegationProofs({ ...request, accounts: [{ ...wallet, signers: unsupported }] }),
    { data, proofs: [] });
  assert.throws(() => liftDelegationProofs({ ...request, data: lifted.data }), /Missing signer proof/);
  if (hybrid) assert.throws(() => liftDelegationProofs({ ...request, manager: proxy }), /Invalid secp256k1 proof/);

  return {
    code, slots, proxy, marker, sender: sender.address,
    inline: transaction(chainId, manager, data, []),
    claims: transaction(chainId, manager, lifted.data, lifted.proofs),
    missingLS: transaction(chainId, manager, lifted.data, lifted.proofs.slice(0, -1)),
    missingECDSA: hybrid ? transaction(chainId, manager, lifted.data, lifted.proofs.slice(1)) : undefined
  };
}

const result = execFileSync("forge", ["test", "--offline", "--match-contract", "^Transport1271FramesTest$",
  "--match-test", "DelegationClaims", "-vv", "--json"], {
  env: { ...process.env, BOOTLOADER_EXPORT_1271: "true" }
});
const [suite] = Object.values(JSON.parse(result));
console.log(JSON.stringify({
  leanSPHINCS: fixture(suite.test_results["testLeanSphincsDelegationClaims()"].decoded_logs, false),
  hybrid: fixture(suite.test_results["testHybridDelegationClaims()"].decoded_logs, true)
}));
