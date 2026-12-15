# /// script
# requires-python = ">=3.12,<3.13"
# dependencies = [
#   "ethereum-execution @ https://github.com/ethereum/execution-specs/archive/7577049e27dc1fb9bd1ea645e5df1cb584c72a50.tar.gz",
# ]
# ///
"""Replay the Foundry test's signed transactions with EIP-8141 opcodes and fee collection."""

import json
import os
import subprocess
from pathlib import Path

from ethereum.crypto import lean_sphincs
from ethereum.crypto.hash import keccak256
from ethereum.forks.bogota import blocks, fork, state_tracker, transactions, vm
from ethereum.forks.bogota.transactions.frame_transaction import (
    FrameMode,
    FrameStatus,
    compute_frame_signature_hash,
)
from ethereum.merkle_patricia_trie import trie_get
from ethereum.state import EMPTY_CODE_HASH, Account, Address
from ethereum.state_mpt import State, set_account, store_code
from ethereum_types.bytes import Bytes32
from ethereum_types.numeric import U64, U256, Uint

ZERO = Bytes32(bytes(32))
IMPLEMENTATION = Bytes32((int.from_bytes(keccak256(b"eip1967.proxy.implementation")) - 1).to_bytes(32))


def fixture():
    output = subprocess.check_output(
        ["forge", "test", "--offline", "--match-contract", "^LeanSphincsFramesTest$", "--json", "-vv"],
        cwd=Path(__file__).resolve().parents[1],
        env={**os.environ, "BOOTLOADER_EXPORT_LS_FRAMES": "true"},
    )
    [suite] = json.loads(output).values()
    test = suite["test_results"]["testCreateAndUseFramesAccountWithoutECDSA()"]
    state, contracts, txs = State(), {}, []
    for line in test["decoded_logs"]:
        match line.split():
            case ["code", address, nonce, code]:
                code_hash = store_code(state, bytes.fromhex(code[2:]))
                set_account(
                    state, Address.fromhex(address[2:]), Account(Uint(int(nonce)), U256(0), code_hash)
                )
            case ["marker" | "proof" | "implementation" as name, address]:
                contracts[name] = Address.fromhex(address[2:])
            case ["tx", raw]:
                tx = transactions.decode_transaction(bytes.fromhex(raw[2:]))
                assert isinstance(tx, transactions.FrameTransaction)
                txs.append(tx)
    first, second = txs
    return state, contracts, first, second


def main():
    state, contracts, first, second = fixture()
    proxy = first.sender
    assert second.sender == proxy and state.get_account_optional(proxy) is None
    set_account(state, proxy, Account(Uint(0), U256(5 * 10**18), EMPTY_CODE_HASH))
    env = vm.BlockEnvironment(
        chain_id=first.chain_id,
        state=state_tracker.BlockState(state),
        block_gas_limit=Uint(60_000_000),
        block_hashes=[],
        coinbase=Address(b"\x42" * 20),
        number=Uint(1),
        base_fee_per_gas=Uint(10**9),
        time=U256(1_800_000_000),
        prev_randao=ZERO,
        excess_blob_gas=U64(0),
        parent_beacon_block_root=ZERO,
        block_access_list_builder=vm.BlockAccessListBuilder(),
        slot_number=U64(1),
    )
    output = vm.BlockOutput()
    # The 64-byte claim is keccak256(publicKey) || zero (the transaction signing hash).
    public_key = first.frames[0].data[64 : 64 + lean_sphincs.PUBLIC_KEY_LENGTH]
    prefix = keccak256(public_key) + ZERO + public_key
    for i, tx in enumerate((first, second)):
        modes = [FrameMode.PROOF, FrameMode.VERIFY, FrameMode.SENDER]
        if i == 0:
            modes.insert(1, FrameMode.DEFAULT)
        assert [f.mode for f in tx.frames] == modes
        proof = tx.frames[0]
        assert proof.to == contracts["proof"]
        assert proof.data.startswith(prefix)
        # Cross-check the signature independently of the Yul proof contract executed below.
        message = compute_frame_signature_hash(tx) + bytes(4)
        assert lean_sphincs.verify(public_key, message, proof.data[len(prefix) :])

        before = state_tracker.get_account(state_tracker.TransactionState(env.state), proxy)
        fork.process_transaction(env, output, tx, Uint(i))
        receipt = blocks.decode_receipt(trie_get(output.receipts_trie, output.receipt_keys[-1]))
        assert receipt.payer == proxy
        assert len(receipt.frame_receipts) == len(modes)
        assert all(frame.status == FrameStatus.SUCCESS for frame in receipt.frame_receipts)
        after = state_tracker.TransactionState(env.state)
        wallet = state_tracker.get_account(after, proxy)
        assert wallet.balance < before.balance and wallet.nonce == i + 2
        assert state_tracker.get_storage(after, proxy, IMPLEMENTATION) == int.from_bytes(
            contracts["implementation"]
        )
        # Marker.hits and Marker.lastCaller.
        assert state_tracker.get_storage(after, contracts["marker"], ZERO) == i + 1
        assert state_tracker.get_storage(
            after, contracts["marker"], Bytes32((1).to_bytes(32))
        ) == int.from_bytes(proxy)
        validation = receipt.frame_receipts[:-1]
        execution = sum(int(f.gas_used.execution) for f in validation)
        state_gas = sum(int(f.gas_used.state) for f in validation)
        print(
            f"{'First use' if i == 0 else 'Follow-up'}: prefix gas {execution:,} execution, {state_gas:,} state"
        )
    print(f"Passed: 0x{proxy.hex()} deployed, paid and executed twice using leanSPHINCS only.")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without Python optimization so the replay checks are enabled.")
    main()
