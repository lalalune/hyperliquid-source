#!/usr/bin/env python3
"""Read-only #115 spotSend through fee selection, class transfer and settlement."""
import hashlib
import importlib.util
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "queues", HERE.parent / "RE-011-i3918-l1-to-evm-queues/emulate.py")
queues = importlib.util.module_from_spec(spec)
spec.loader.exec_module(queues)
controls = importlib.util.spec_from_file_location("fee_effects", HERE / "fee_effects.py")
effects = importlib.util.module_from_spec(controls)
controls.loader.exec_module(effects)
paid = queues.F
B, X = paid.B, paid.X
DEX = X.HEAP_BASE + 0x300000
ACCOUNT = DEX + 0x2000
TOTAL = 9_000_000
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def prepare(body, st):
    paid.put_state(body, st)
    mem = body.m.memory
    mem.write(paid.EXCH + 0x7C8, 8, DEX)
    mem.write(paid.EXCH + 0x7D0, 8, 1)
    mem.put_bytes(DEX, bytes(0x510))
    mem.write(DEX + 0x378, 8, paid.I64_MIN)
    mem.write(DEX + 0x4A8, 8, TOTAL)
    mem.write(DEX + 0x509, 1, 4)
    if st.get("vaults"):
        mem.write(B.VAULT_LEAF + 8 + 0xB7, 1, st["permission"])
    # Main PDI and collateral are both zero. Reads can use the singleton
    # fast path, but 0x447db40 needs a live hash table on withdrawal.
    users = st.get("accounts", [paid.S_])
    n = len(users)
    mem.put_bytes(ACCOUNT, bytes(0x800))
    for off, row, key, stride in [(0x60, ACCOUNT, 0x80, 0x98),
                                  (0xA8, ACCOUNT + 0x300, 0x58, 0x70)]:
        ctrl, mask = B.build_table(body, B.SPOT_HASH, B.SEEDS_USERS,
                                   users, DEX + 0x3000 + off * 8)
        mem.put_bytes(DEX + off, struct.pack("<9Q", n, row, n, ctrl, mask,
                                             mask - n, n, *B.SEEDS_USERS))
        for j, user in enumerate(users):
            at = row + stride * j
            value = st["reserve"]
            if off == 0x60:
                value = st["base"] if j == 0 else st["other"]
                mem.put_bytes(at, struct.pack("<4Q", 1, ACCOUNT + 0x500 + 64 * j, 0, 0))
            mem.write(at + 0x48, 8, value)
            mem.put_bytes(at + key, user)


def generate(image, patches=None):
    body = paid.make_body(image, patches)
    rows = ["token\tamount\tspot\tbase\treserve\tvault\tmark\tresult\tbalance\tnet"
            "\tsender\treceiver\tsender_record\treceiver_record\tfees"]
    for token, amount, spot in [("USDC", "1", 100_000_000), ("USDC", "1", 199_999_999),
                                ("USDC", "1", 200_000_000), ("PURR", "0", 0),
                                (B.ABC_NAME, "1", 0)]:
        for base, reserve in [(999_999, 0), (1_000_000, 0), (1_000_000, 1), (1_000_001, 1)]:
            for vault, mark in [(-1, 0), (-1, 1), (0, 1), (1, 1)]:
                st = dict(base=base, reserve=reserve, qts={0: 0, 2: 0},
                          users={paid.S_: {0: (spot, 0), 2: (150, 50)}, paid.K: {}},
                          records={paid.S_: mark}, fees={0: 7}, permission=vault,
                          vaults=[] if vault < 0 else [paid.S_])
                result, after = paid.run(body, st, token, amount, paid.N)
                if after is None:
                    raise ValueError(result)
                mem = body.m.memory
                row = [token, amount, spot, base, reserve, vault, mark, result,
                       mem.read(ACCOUNT + 0x48, 8), mem.read(DEX + 0x4A8, 8)]
                rows.append("\t".join(map(str, row + after.split("\t")[3:])))
    return "\n".join(rows) + "\n"


def queue_cases(image, patches=None):
    body = queues.make_body(image, patches)
    rows = ["base\tother\tpayer\tresult\tbalance\tother_after\tnet\tsender\tsystem"
            "\tpayer_rows\tfees\tremaining\tqueued"]
    for base, other in [(500, 499), (499, 500), (500, 500), (900, 500)]:
        for payer in [None, queues.U, queues.V]:
            st = dict(queues.STATES["hype_none_quote_poor"], accounts=[queues.U, queues.V],
                      base=base, other=other, reserve=0)
            case = queues.one(0, 400_000_000, st, payer=payer)
            result, after = queues.run(body, st, case)
            mem = body.m.memory
            row = [base, other, payer.hex() if payer else "-", result,
                   mem.read(ACCOUNT + 0x48, 8), mem.read(ACCOUNT + 0x98 + 0x48, 8),
                   mem.read(DEX + 0x4A8, 8), *after[2:5], after[6], after[7], after[1]]
            rows.append("\t".join(map(str, row)))
    return "\n".join(rows) + "\n"


def main():
    image = X.load_image()
    if hashlib.sha256(image.blob).hexdigest() != SHA:
        raise ValueError("wrong capture")
    body = X.decode_range(image, *image.exact_fde(0x2BFD360))
    calls = {row.va: row.target for row in body if row.op == "call"}
    for addr, target in [(0x2BFDEA2, 0x2BFC4E0), (0x2BFFF48, 0x2BFC4E0),
                         (0x2BFDF48, 0x2A82EA0), (0x2BFF869, 0x2A82EA0),
                         (0x2BFDFC7, 0x2BFBE20), (0x2BFF942, 0x2BFBE20)]:
        if calls.get(addr) != target:
            raise ValueError(f"unexpected call at {addr:#x}")
        image.exact_fde(target)
    if image.relative().get(0x64E5078) != 0x446BDD0:
        raise ValueError("unexpected withdrawal helper")
    original = B.put_state
    B.put_state = prepare
    try:
        rows = generate(image)
        if rows != (HERE / "cases.tsv").read_text():
            raise ValueError("different #115 observations")
        print(len(rows.splitlines()) - 1, "spot sends matched")
        extra = queue_cases(image)
        if extra != (HERE / "queue.tsv").read_text():
            raise ValueError("different #115 queue observations")
        print(len(extra.splitlines()) - 1, "queue requests matched")
        va = 0x2BFF858  # direction in R8D at the second class-transfer call
        if image.blob[image.offset(va)] != 1:
            raise ValueError("unexpected queue direction input")
        changed = queue_cases(image, {va: 0})
        count = effects.check(va, extra, changed, queues.V.hex(), B.ABC_NAME)
        print(f"{va:#x} matched {count} changed queue requests")
        for va, old, new in [(0x2BFCBF6, 0x72, 0x76), (0x2BFCBC7, 0x75, 0x74),
                             (0x2BFDF3C, 0x01, 0x00), (0x2BFC282, 0x00, 0x01)]:
            if image.blob[image.offset(va)] != old:
                raise ValueError(f"unexpected control input at {va:#x}")
            changed = generate(image, {va: new})
            count = effects.check(va, rows, changed, queues.V.hex(), B.ABC_NAME)
            print(f"{va:#x} matched {count} changed spot requests")
    finally:
        B.put_state = original


if __name__ == "__main__":
    main()
