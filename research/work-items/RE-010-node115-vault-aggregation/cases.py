"""RE-010 test inputs for the existing static #115 instruction evaluators."""
from hashlib import sha256
from unittest.mock import patch

import vault_move_115 as move
import vault_withdraw_gate_115 as withdraw


vault, child, user, leader = (bytes([x]) * 20 for x in (0xaa, 0xdd, 0xcc, 0x11))
amounts = {vault: 600_000_000, child: 400_000_000}
date = (739_000, 100, 0)
cases = [
    ("ordinary", [child], 1_000_000_000, 0.1),
    ("distinct", [vault, child], 1_600_000_000, 0.0625),
    ("malformed_repeat", [child, child], 1_400_000_000, 100.0 / 1400.0),
    ("malformed_both", [vault, child, child], 2_000_000_000, 0.05),
]

# Both loaders check the digest. No native execution or instruction patches.
image = withdraw.load_image()
print("node115", sha256(image.blob).hexdigest())
for start, end in [(0x44ae810, 0x44af2e1), (0x44ab4a0, 0x44abfaf)]:
    assert image.exact_fde(start) == (start, end)
    print("FDE", hex(start), hex(end))
harness = withdraw.Harness(image)
binary = move.Image(image.blob)
layout, machine = move.Layout(binary), move.machine(binary)
print("case move_calls withdraw_calls settle_equity taken ratio_bits ratio")
for name, keys, total, ratio in cases:
    deposit = move.gen_case(0, layout)
    deposit.update(
        mode=2, addr=vault, key=user, leader=leader, pol=1, r9=1,
        amount=100_000_000, avail=1_000_000_000, bal=500_000_000,
        children=keys, set_h=0, set_root0=False, set_count=len(keys),
        entries={user: move.record(0.2, 0, 0, bytes(12))},
        kind="tree", map_h=0, aux=bytes([7]) * 12,
    )
    # Supply exactly the same 0x44a9430 responses to both evaluators.
    with patch.object(move, "value_of", lambda case, key: amounts[key]):
        got, _, _ = move.run_case(machine, layout, deposit)
    assert got["regs_ok"] and got["panic"] is None
    move_keys = [row[1] for row in got["calls"] if row[0] == "value"]
    settled, = [row[4] for row in got["calls"] if row[0] == "settle"]

    request = withdraw.good_case(
        tag=2, leader=vault, self_key=bytes([0xbb]) * 20, search=user,
        entries=[(user, withdraw.make_record(withdraw.bits64(0.25), date, bytes(28)))],
        fees=amounts, avail={user: 250_000_000}, locked=50_000_000,
        mode=1, mode2=1, min_left=500_000_000, amount=100_000_000,
        date_in=date, lock_bits=withdraw.bits64(0.0), set_keys=keys, set_len=len(keys),
    )
    result, log = withdraw.run_case(harness, request)
    withdraw_keys = [bytes.fromhex(row[1]) for row in log if row[0] == "fee"]
    assert move_keys == withdraw_keys == [vault, *keys]
    assert settled == total
    assert result == ("ok", 1, withdraw.bits64(0.2), 100_000_000, withdraw.bits64(ratio))
    print(name, *(bytes(k[0] for k in seq).hex() for seq in (move_keys, withdraw_keys)),
          settled, result[3], hex(result[4]), withdraw.f64(result[4]))
