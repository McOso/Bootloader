// Off-chain only (ethers v6). Convert a signed MetaMask redemption before signing the sender transaction.
const {
  AbiCoder, Interface, TypedDataEncoder, concat, dataLength, dataSlice, getAddress,
  getBytes, hexlify, keccak256, recoverAddress, toBeHex, zeroPadValue
} = require("ethers");
const { ecdsa, sphincs, transport1271Frames } = require("./vectors.json");

const abi = AbiCoder.defaultAbiCoder();
const managerABI = new Interface(["function redeemDelegations(bytes[],bytes32[],bytes[])"]);
const chainType = "tuple(address delegate,address delegator,bytes32 authority," +
  "tuple(address enforcer,bytes terms,bytes args)[] caveats,uint256 salt,bytes signature)[]";
// As in MetaMask's EncoderLib, signature and caveat args are not part of the delegation hash.
const delegationTypes = {
  Delegation: [
    { name: "delegate", type: "address" }, { name: "delegator", type: "address" },
    { name: "authority", type: "bytes32" }, { name: "caveats", type: "Caveat[]" },
    { name: "salt", type: "uint256" }
  ],
  Caveat: [{ name: "enforcer", type: "address" }, { name: "terms", type: "bytes" }]
};
const signatureTypes = {
  AccountSignature: [
    { name: "state", type: "bytes32" }, { name: "caller", type: "address" }, { name: "hash", type: "bytes32" }
  ]
};

function messageDigest(chainId, manager, grant, state) {
  const domain = { name: "DelegationManager", version: "1", chainId, verifyingContract: manager };
  const hash = TypedDataEncoder.hash(domain, delegationTypes, grant);
  return TypedDataEncoder.hash(
    { name: "Bootloader", version: "1", chainId, verifyingContract: grant.delegator },
    signatureTypes, { state, caller: manager, hash }
  );
}

function splitProofs(signers, signature, message) {
  const bytes = getBytes(signature);
  let offset = 0;
  const proofs = signers.map(({ verifier, key }) => {
    if (offset + 2 > bytes.length) throw Error("Missing signer proof");
    const length = (bytes[offset] << 8) | bytes[offset + 1];
    offset += 2;
    if (!length || offset + length > bytes.length) throw Error("Missing signer proof");
    const raw = bytes.slice(offset, offset + length);
    offset += length;
    if (getAddress(verifier) === sphincs) {
      if (length !== 5646 || dataLength(key) !== 36 || BigInt(dataSlice(key, 18)) === 0n) {
        throw Error("Invalid leanSPHINCS encoding");
      }
      return { verifier: toBeHex(0x81a3, 20), key: keccak256(key), message, proof: concat([key, raw]) };
    }
    if (length !== 65 || ![27, 28].includes(raw[64]) || recoverAddress(message, hexlify(raw)) !== getAddress(key)) {
      throw Error("Invalid secp256k1 proof");
    }
    // The inline signature is r || s || v. The native proof is yParity || r || s.
    const proof = concat([toBeHex(raw[64] - 27, 1), raw.slice(0, 64)]);
    return { verifier: toBeHex(0x81a1, 20), key: zeroPadValue(key, 32), message, proof };
  });
  if (offset !== bytes.length) throw Error("Trailing signer proof data");
  return proofs;
}

// Each snapshot is { address, module: transportFor(0x1626ba7e), authorityHash, signers } at one block.
// Only the native profile in vectors.json is eligible. Keep all other grants entirely inline.
function liftDelegationProofs({ chainId, manager, data, accounts }) {
  const wallets = new Map(accounts.map(wallet => [getAddress(wallet.address), wallet]));
  const [contexts, modes, executions] = managerABI.decodeFunctionData("redeemDelegations", data);
  if (contexts.length !== modes.length || contexts.length !== executions.length) throw Error("Mismatched arrays");
  const proofs = new Map();
  const cropped = contexts.map(context => {
    const [chain] = abi.decode([chainType], context);
    const grants = chain.map(grant => {
      const wallet = wallets.get(grant.delegator);
      if (!wallet || getAddress(wallet.module) !== transport1271Frames || !wallet.signers.length ||
          wallet.signers.some(s => ![ecdsa, sphincs].includes(getAddress(s.verifier)))) return grant;

      // Even when the outer target is a forwarding wallet, the ERC-1271 caller is the manager.
      const message = messageDigest(chainId, manager, grant, wallet.authorityHash);
      for (const claim of splitProofs(wallet.signers, grant.signature, message)) {
        proofs.set(concat([claim.verifier, claim.key, message]), claim);
      }
      return { ...grant.toObject(), signature: "0x01" };
    });
    return abi.encode([chainType], [grants]);
  });
  return {
    data: proofs.size ? managerABI.encodeFunctionData("redeemDelegations", [cropped, modes, executions]) : data,
    proofs: [...proofs.values()]
  };
}

module.exports = { liftDelegationProofs };
