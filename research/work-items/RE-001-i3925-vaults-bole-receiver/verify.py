"""Compare three #115 consumers of the same token maps without re-encoding the rows."""
from pathlib import Path
import hashlib
import importlib.util
import itertools
import json
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import bole_user_reply115 as b
import x86_115 as x

EXPECTED_OFFLINE_LOG_EXACT = ['4 selector and displacement mutations rejected', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', '144 callback runs, 288 share reads and 288 conversions', 'sha256 bb8bb63e542246eb993dbfafcc6212aa69707a71d5835f314dbdbcc93d98faf4', '0 unit tree tree tree [[100, 100], [200, 200]] [11, 100, 33, 200]', '0 fraction tree tree tree [[22, 23], [44, 43]] [11, 22, 33, 43]', '0 zero tree tree tree [[0, 0], [0, 0]] [11, 0, 33, 0]', '0 floor tree tree tree [[1, 1], [2, 0]] [11, 0, 33, 0]', '0 exact-max tree tree tree [[18446744073709551615, 18446744073709551615], [18446744073709551615, 18446744073709551615]] [11, 18446744073709551615, 33, 18446744073709551615]', "0 borrow-overflow tree tree tree [[18446744073709551615, 'error 3'], [1, 0]] [0, 0, 33, 0]", "0 supply-overflow tree tree tree [[1, 1], [18446744073709551615, 'error 3']] [11, 0, 0, 0]", "0 both-overflow tree tree tree [[18446744073709551615, 'error 3'], [18446744073709551615, 'error 3']] [0, 0, 0, 0]", '0 absent-leg tree tree tree [[0, 0], [0, 0]] error 241']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


spec = importlib.util.spec_from_file_location("vault_amount", HERE.parent /
                                             "RE-010-node115-vault-extra-term-vectors/verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARES = 0x3692f30
SCALE = 10**14
MAX = 2**64 - 1
FORMS = [("tree", 0, 3), ("ring", 5, 4)]
CASES = [
    ("unit", (100, 200), (SCALE, SCALE)),
    ("fraction", (22, 44), (SCALE + 3, SCALE - 1)),
    ("zero", (0, 0), (MAX, MAX)),
    ("floor", (1, 2), (SCALE - 1, 1)),
    ("exact-max", (MAX, MAX), (SCALE, SCALE)),
    ("borrow-overflow", (MAX, 1), (SCALE + 1, 1)),
    ("supply-overflow", (1, MAX), (1, SCALE + 1)),
    ("both-overflow", (MAX, MAX), (MAX, MAX)),
    ("absent-leg", (1, 2), (SCALE, SCALE)),
]


def require(ok, why):
    if not ok:
        raise ValueError(why)


def replay(image, patches=None):
    for start, size in [(v.BOLE, 649), (SHARES, 248), (b.ENTRY, 1964), (b.PAIRS, 485)]:
        require(image.exact_fde(start) == (start, start + size), hex(start))
    callback = b.Harness(image)
    conversion = v.Harness(image, patches)
    machine = conversion.machine
    machine.real = machine.real | {SHARES}
    records = []
    for key, store, users, tokens in itertools.product((0, 7), FORMS, FORMS, FORMS):
        for name, shares, indices in CASES:
            found = name != "absent-leg"
            case = b.Case(name, parse=("ok", key), store=store, users=users, umap=tokens,
                          keys=[1, key, 11], user_keys=[bytes(20), b.ADDR, bytes([255])*20],
                          umap_keys=[2, key, 12] if found else [2, 12],
                          value=(11, shares[0], 33, shares[1]), rec=indices)
            run = callback.run(case)
            require(b.judge(run, case) is None, name)
            layout, before, after, events, _, _ = run
            a = b.ALLOCS - b.HEAP_BASE
            reply = [int.from_bytes(after[i:i+32], "big") for i in range(a, a + 128, 32)]
            if not found:
                require(events[-1] == ("fmt_b", 0xf1, 0), "missing token error")
                reply = "error 241"
            address = layout.user_at[case.addr]
            row = []
            for lane, side in enumerate((1, 0)):
                conversion.prepare(False)
                machine.memory.put_bytes(b.HEAP_BASE, before)
                actual = machine.run(SHARES, {x.RDI: address, x.RSI: key, x.RDX: side})
                require(machine.memory.heap[:len(before)] == before, "shares mutated input")
                require(actual == (shares[lane] if found else 0), "leg selection")
                ptr = machine.run(v.BOLE, {x.RDI: b.OUT, x.RSI: address, x.RDX: key,
                                          x.RCX: side, x.R8: b.STORE_S + 0x58})
                require(ptr == b.OUT, "result pointer")
                out = machine.memory.bytes_at(b.OUT, 16)
                first = b.OUT - b.HEAP_BASE
                heap = machine.memory.heap[:len(before)]
                require(heap[:first] == before[:first] and heap[first+16:] == before[first+16:], "store write")
                q, rem = divmod(actual * indices[lane], SCALE)
                want = q + int(side and rem != 0)
                if want > MAX:
                    require(out[:2] == bytes([1, 3]), "conversion overflow")
                else:
                    require(out[0] == 0 and int.from_bytes(out[8:], "little") == want, "conversion")
                if found:
                    words = [11 + 22*lane, q] if q <= MAX else [0, 0]
                    require(reply[lane*2:lane*2+2] == words, "reply pair")
                row.append([actual, want if want <= MAX else "error 3"])
            records.append([key, name, store[0], users[0], tokens[0], row, reply])
    return records


if __name__ == "__main__":
    image = x.load_image(expected=SHA)
    rel = image.relative()
    require(rel[b.TABLE_SLOT] == b.ENTRY and rel[b.SLOT_USERS] == b.USERS, "callback or user lookup")
    start = image.offset(b.TABLE_SLOT - 24)
    require(image.blob[start:start+24] == (0x811).to_bytes(20, "big") + bytes(4), "callback address")
    start = image.offset(0x44a9671)
    args = bytes.fromhex("4983c658 4531ff 488d7c2420 4889de 31d2 31c9 4d89f0 e8")
    require(image.blob[start:start+len(args)] == args, "vault argument preparation")
    disp = image.offset(0x44a9688)
    require(0x44a968c + int.from_bytes(image.blob[disp:disp+4], "little", signed=True) == v.BOLE,
            "vault conversion call")
    rows = replay(image)
    for at, original, changed, reason in [
        (0x369300f, 1, 0, "leg selection"),
        (0x3694a30, 1, 0, "conversion"),
        (0x3694a3f, 0x58, 0x50, "conversion"),
        (0x3694b1b, 8, 0, "conversion"),
    ]:
        require(image.blob[image.offset(at)] == original, "control opcode")
        try:
            replay(image, {at: changed})
        except ValueError as exc:
            require(str(exc).startswith(reason), str(exc))
        else:
            raise ValueError(f"undetected mutation at {at:#x}")
    print("4 selector and displacement mutations rejected")
    print(SHA)
    print(len(rows), "callback runs,", 2*len(rows), "share reads and", 2*len(rows), "conversions")
    print("sha256", hashlib.sha256(json.dumps(rows, separators=(",", ":")).encode()).hexdigest())
    for row in rows[:len(CASES)]:
        print(*row)
