# /// script
# requires-python = ">=3.12,<3.13"
# dependencies = [
#   "ethereum-execution @ https://github.com/ethereum/execution-specs/archive/7577049e27dc1fb9bd1ea645e5df1cb584c72a50.tar.gz",
# ]
# ///
"""Redeem the same signed grant inline and with native PROOF frames, using the real HASCLAIM opcode."""

import json
import subprocess
from pathlib import Path

from ethereum.forks.bogota import blocks, fork, state_tracker, transactions, vm
from ethereum.forks.bogota.transactions.frame_transaction import (
    FrameMode,
    FrameStatus,
    calculate_frame_transaction_intrinsic_cost,
)
from ethereum.merkle_patricia_trie import trie_get
from ethereum.state import EMPTY_CODE_HASH, Account, Address
from ethereum.state_mpt import State, set_account, set_storage, store_code
from ethereum_types.bytes import Bytes32
from ethereum_types.numeric import U64, U256, Uint

ZERO = Bytes32(bytes(32))


def address(value):
    return Address.fromhex(value[2:])


def snapshot(fixture):
    state = State()
    for target, nonce, code in fixture["code"]:
        code_hash = store_code(state, bytes.fromhex(code[2:]))
        set_account(state, address(target), Account(Uint(nonce), U256(0), code_hash))
    for slot, value in fixture["slots"]:
        set_storage(state, address(fixture["proxy"]), Bytes32.fromhex(slot[2:]), U256(int(value, 16)))
    for verifier in (0x81A1, 0x81A3):
        assert state.get_account_optional(Address(verifier.to_bytes(20))) is None
    set_account(state, address(fixture["sender"]), Account(Uint(0), U256(5 * 10**18), EMPTY_CODE_HASH))
    return state


def replay(state, fixture, case, success):
    # Each case starts from the same unused one-call permission and sender nonce.
    raw = bytes.fromhex(fixture[case][2:])
    tx = transactions.decode_transaction(raw)
    assert isinstance(tx, transactions.FrameTransaction) and tx.sender == address(fixture["sender"])
    assert tx.frames[-1].mode == FrameMode.SENDER
    env = vm.BlockEnvironment(
        chain_id=tx.chain_id,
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
    fork.process_transaction(env, output, tx, Uint(0))
    receipt = blocks.decode_receipt(trie_get(output.receipts_trie, output.receipt_keys[0]))
    assert receipt.payer == tx.sender
    assert len(receipt.frame_receipts) == len(tx.frames)
    *prefix, execution = receipt.frame_receipts
    assert all(frame.status == FrameStatus.SUCCESS for frame in prefix)
    assert execution.status == (FrameStatus.SUCCESS if success else FrameStatus.FAILURE), case
    after = state_tracker.TransactionState(env.state)
    marker = address(fixture["marker"])
    assert state_tracker.get_storage(after, marker, ZERO) == int(success)
    caller = state_tracker.get_storage(after, marker, Bytes32((1).to_bytes(32)))
    assert caller == (int(fixture["proxy"], 16) if success else 0)
    floor = int(calculate_frame_transaction_intrinsic_cost(tx).calldata_floor)
    state_used = sum(int(f.gas_used.state) for f in receipt.frame_receipts)
    billed = int(receipt.cumulative_gas_used)
    print(
        f"{case}: {execution.status.name}, manager calldata {len(tx.frames[-1].data):,} B, "
        f"transaction {len(raw):,} B, SENDER execution {int(execution.gas_used.execution):,} gas, "
        f"billed {billed:,} gas (calldata floor binding: {billed == floor + state_used})"
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without Python optimization to enable assertions.")
    root = Path(__file__).resolve().parents[1]
    fixtures = json.loads(subprocess.check_output(["node", "script/frame-1271-fixture.cjs"], cwd=root))
    for profile, fixture in fixtures.items():
        print(profile)
        state = snapshot(fixture)
        replay(state, fixture, "inline", True)
        replay(state, fixture, "claims", True)
        replay(state, fixture, "missingLS", False)
        if profile == "hybrid":
            replay(state, fixture, "missingECDSA", False)
