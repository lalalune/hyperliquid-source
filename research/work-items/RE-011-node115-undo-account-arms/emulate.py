#!/usr/bin/env python3
"""Execute the account arms of the node #115 journal undo dispatcher 0x5be3400
(jump table 0x942248, tags 0, 1, 3, 4, 5, 6, 7 and 11) with tools/x86_115.py
and write exact vectors for `src/node115-sstore-journaled`
(tests/emulated-undo-accounts.txt).

Real #115 code (interpreted from the authenticated ELF, never run natively):
0x5be3400 and its account lookup 0x5be2230. Stubbed: the panic entry
0x1680c10 (GOT 0x64df830; its Location is decoded) and the counted-reference
slow drop 0x5bde820 (GOT 0x64e4fa8; its argument must be the account's code
field). Memory: the hashbrown account-map images, hash and seed of
RE-011-node115-sstore-journaled-db/emulate.py, whose Env this script reuses;
every account byte outside the modeled fields is random, as are the record
bytes outside the arm's fields.

    python3 emulate.py           # write the vectors
    python3 emulate.py --check   # regenerate, compare, run code-byte controls
"""
import argparse
import hashlib
import importlib.util
import random
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = ROOT / "research/work-items/RE-011-node115-sstore-journaled-db/emulate.py"


def load_base():
    spec = importlib.util.spec_from_file_location("re11_journaled_db_emulate", BASE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


B = load_base()
X = B.X
TESTS = ROOT / "src/node115-sstore-journaled/tests"
FILE = "emulated-undo-accounts.txt"
FILES = (FILE,)
DISPATCH, LOOKUP, DROP_SLOW = 0x5BE3400, 0x5BE2230, 0x5BDE820
TAGS = (0, 1, 3, 4, 5, 6, 7, 11)
# account fields (offset from the value half, bucket +0x18; length)
FIELDS = {"balance": (0x28, 32), "hash": (0x48, 32), "nonce": (0x68, 8), "code": (0x70, 8), "status": (0x8C, 1)}
# fields each arm may write (plus "arc": the strong count of a released code reference)
WRITES = {0: {"status"}, 1: {"status", "balance"}, 3: {"balance"}, 4: {"balance"}, 5: {"nonce"},
          6: {"nonce"}, 7: {"status", "nonce"}, 11: {"hash", "code", "arc"}}
TRANSIENT = 0x7E0000F00   # rdx, the transient context only tag 10 reads


class Fail(Exception):
    pass


def require(condition, label):
    if not condition:
        raise Fail(label)


class Env(B.Env):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        require(image.relative().get(0x64E4FA8) == DROP_SLOW, "relocation 0x64e4fa8 -> 0x5bde820")
        self.m.slots[DROP_SLOW] = self.drop_slow
        self.released = []

    def drop_slow(self, m):
        self.released.append(m.regs[X.RDI])


def put_account(env, rng, table, address, status, balance, nonce, code_hash, count):
    raw = bytearray(rng.getrandbits(8) for _ in range(0xA8))
    raw[0:20] = address
    v = 0x18
    raw[v:v + 0x28] = struct.pack("<4Q", B.EMPTY_GROUP, 0, 0, 0) + B.S_STORAGE.to_bytes(8, "little")
    raw[v + 0x28:v + 0x48] = B.word_bytes(balance)
    raw[v + 0x48:v + 0x68] = code_hash
    raw[v + 0x68:v + 0x70] = nonce.to_bytes(8, "little")
    arc = 0
    if count:
        arc = env.arena.alloc(0x20)
        env.memory.put_bytes(arc, struct.pack("<QQ", count, 1) + bytes(rng.getrandbits(8) for _ in range(16)))
    raw[v + 0x70:v + 0x78] = arc.to_bytes(8, "little")
    raw[v + 0x8C] = status
    return table.insert(bytes(raw)) + 0x18, arc


def read_account(env, value, arc):
    r, b = env.memory.read, env.memory.bytes_at
    pointer = r(value + 0x70, 8)
    require(pointer in (0, arc), "code field holds the original reference or none")
    return {"status": r(value + 0x8C, 1), "balance": int.from_bytes(b(value + 0x28, 32), "little"),
            "nonce": r(value + 0x68, 8), "hash": b(value + 0x48, 32),
            "code": "-" if pointer == 0 else "%d" % r(arc, 8)}


def account_text(pools, address, a):
    return "%d %d %064x %d %s %s" % (B.index_of(pools["addresses"], address), a["status"], a["balance"], a["nonce"],
                                     hash_index(pools, a["hash"]), a["code"])


def hash_index(pools, raw):
    """Pool index, or x<hex> for a hash outside the pool (only patched code writes one)."""
    for i, h in enumerate(pools["hashes"]):
        if (h or B.KECCAK) == raw:
            return "%d" % i
    return "x" + raw.hex()


def record(rng, tag, first, second, byte, word, u64):
    raw = bytearray(rng.getrandbits(8) for _ in range(0x58))
    raw[0] = tag
    if tag == 1:
        raw[1], raw[2:22], raw[0x16:0x2A], raw[0x30:0x50] = byte, first, second, B.word_bytes(word)
        return bytes(raw)
    raw[1:21] = first
    if tag == 4:
        raw[0x15:0x29], raw[0x30:0x50] = second, B.word_bytes(word)
    elif tag == 3:
        raw[0x18:0x38] = B.word_bytes(word)
    elif tag == 5:
        raw[0x18:0x20] = u64.to_bytes(8, "little")
    elif tag == 7:
        raw[0x15] = byte
    return bytes(raw)


def run_cases(env, pools, count):
    rng = random.Random(0x5BE3400 + 0xACC)
    addresses = pools["addresses"][:B.BASE_ADDRESSES]
    lines, outcomes = [], {}
    for case in range(count):
        env.reset()
        env.released = []
        a = env.arena
        header = a.alloc(0x28)
        env.memory.write(header + 0x20, 8, B.S_ACCOUNTS)
        table = B.Table(env.memory, header, 0xA8, 20, B.hash_address, B.S_ACCOUNTS)
        chosen = rng.sample(addresses, rng.choice((0, 1, 2, 2, 3)))
        if not chosen and rng.random() < 0.5:
            table.empty_singleton()
        else:
            table.allocate(a, B.buckets_for(len(chosen) + rng.choice((0, 1, 3))))
        accounts = {}
        for address in chosen:
            accounts[address] = put_account(
                env, rng, table, address, rng.getrandbits(8), rng.choice(pools["words"]), rng.choice(pools["nonces"]),
                pools["hashes"][rng.randrange(len(pools["hashes"]))] or B.KECCAK, rng.choice((0, 0, 1, 1, 2, 3, 7)))
        if rng.random() < 0.2:
            table.tombstone(rng)
        tag = TAGS[case % len(TAGS)]
        first = rng.choice(chosen) if chosen and rng.random() < 0.85 else rng.choice(addresses)
        second = byte = word = u64 = None
        if tag in (1, 4):
            pick = rng.random()
            others = [x for x in chosen if x != first]
            second = first if pick < 0.25 else rng.choice(others) if others and pick < 0.85 else rng.choice(addresses)
            word = rng.choice(pools["words"])
            byte = rng.choice((0, 1, 2)) if tag == 1 else None
        elif tag == 3:
            word = rng.choice(pools["words"])
        elif tag == 5:
            u64 = rng.choice(pools["nonces"])
        elif tag == 7:
            byte = rng.choice((0, 1))
        flag = rng.choice((0, 1, 0x80))
        entry = a.alloc(0x58)
        env.memory.put_bytes(entry, record(rng, tag, first, second, byte, word, u64))
        before = {x: read_account(env, value, arc) for x, (value, arc) in accounts.items()}
        rows = sorted((at, raw[:20]) for at, raw in table.entries())
        snapshot = env.memory.bytes_at(X.HEAP_BASE, a.top - X.HEAP_BASE)
        try:
            env.m.run(DISPATCH, {X.RDI: entry, X.RSI: header, X.RDX: TRANSIENT, X.RCX: flag})
            outcome = "ok"
        except X.Panicked as p:
            outcome = "panic:%d:%d" % p.args[0]
        after_bytes = env.memory.bytes_at(X.HEAP_BASE, a.top - X.HEAP_BASE)
        changed = {X.HEAP_BASE + i for i in range(len(snapshot)) if snapshot[i] != after_bytes[i]}
        allowed = set()
        for value, arc in accounts.values():
            for name in WRITES[tag] & set(FIELDS):
                off, size = FIELDS[name]
                allowed.update(range(value + off, value + off + size))
            if "arc" in WRITES[tag] and arc:
                allowed.update(range(arc, arc + 8))
        require(changed <= allowed, "tag %d wrote outside its fields" % tag)
        require(sorted((at, raw[:20]) for at, raw in table.entries()) == rows, "the account map is unchanged")
        after = {x: read_account(env, value, arc) for x, (value, arc) in accounts.items()}
        released = []
        if tag == 11 and first in accounts and accounts[first][1]:
            value, arc = accounts[first]
            count_after = env.memory.read(arc, 8)
            require(count_after == int(before[first]["code"]) - 1, "one reference released")
            require(env.released == ([value + 0x70] if count_after == 0 else []), "slow drop of the last reference")
            released = ["released %d %d" % (count_after, len(env.released))]
        else:
            require(not env.released, "no slow drop")
        outcomes[(tag, outcome)] = outcomes.get((tag, outcome), 0) + 1
        lines.append("case %d %d %d %d %s %s %s %s" % (
            case, flag, tag, B.index_of(pools["addresses"], first),
            "-" if second is None else B.index_of(pools["addresses"], second), "-" if byte is None else byte,
            "-" if word is None else "%064x" % word, "-" if u64 is None else u64))
        lines += ["init " + account_text(pools, x, before[x]) for x in sorted(before)]
        lines.append("outcome " + outcome)
        lines += ["final " + account_text(pools, x, after[x]) for x in sorted(after)]
        lines += released
        lines.append("end")
        env.finish()
    return lines, outcomes


COUNTS = {"cases": 1600}


def build(patches=None, counts=COUNTS, image=None):
    env = Env(image or X.load_image(), patches)
    B.KECCAK = env.keccak_empty
    pools = B.pools()
    cases, outcomes = run_cases(env, pools, counts["cases"])
    head = ["# 0x5be3400 account undo arms: case n flag tag first second byte word u64 | init/final address status "
            "balance nonce hash code | outcome | released count-after slow-drops",
            "# generated by research/work-items/RE-011-node115-undo-account-arms/emulate.py from node #115",
            "# %s; executed #115 code, stubbed callees" % X.SHA256]
    head += ["address %d %s" % (i, x.hex()) for i, x in enumerate(pools["addresses"][:B.BASE_ADDRESSES])]
    head += ["hash %d %s" % (i, (h or B.KECCAK).hex()) for i, h in enumerate(pools["hashes"])]
    text = "\n".join(head + cases) + "\n"
    return {FILE: text}, {"outcomes": {"%d %s" % k: v for k, v in sorted(outcomes.items())}, "steps": env.m.steps,
                          "coverage": coverage(env)}


def coverage(env):
    import capstone
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out = {}
    for va in (DISPATCH, LOOKUP):
        start, end = env.image.exact_fde(va)
        rows = [r.address for r in decoder.disasm(env.image.blob[env.image.offset(start):env.image.offset(end)], start)]
        out["%#x" % va] = "%d/%d" % (len(env.m.seen.intersection(rows)), len(rows))
    return out


# Code-byte controls: each patch must change the vectors or fail a generator check.
CONTROLS = [
    ("tag 0 sets 0x20 instead of 0x10 (0x5be344c)", 0x5BE3452, "10", "20"),
    ("tag 11 hash high half from 0x4585b8 (0x5be347e)", 0x5BE3481, "2b5187fa", "335187fa"),
    ("tag 11 keeps the code reference (0x5be34b2 store -> nop)", 0x5BE34B2, "48c70300000000", "0f1f8000000000"),
    ("tag 4 from-account subtracts (0x5be3505 add -> sub)", 0x5BE3505, "4c017028", "4c297028"),
    ("tag 3 upper half stored low (0x5be360e +0x38 -> +0x28)", 0x5BE3612, "38", "28"),
    ("tag 7 keeps bit 0x80 (0x5be3646 xor 0x7f -> 0xff)", 0x5BE3649, "7f", "ff"),
    ("tag 7 nonce set to 1 (0x5be3651)", 0x5BE3655, "00000000", "01000000"),
    ("tag 1 mode 1 clears 0x42 (0x5be36b8)", 0x5BE36B9, "bf", "bd"),
    ("tag 5 previous nonce from +0x20 (0x5be36d0)", 0x5BE36D3, "18", "20"),
    ("tag 6 wraps below zero (0x5be371a cmp 1 -> cmp 0)", 0x5BE371D, "01", "00"),
    ("tag 1 never debits the target (0x5be39be je -> jmp)", 0x5BE39BE, "7424", "eb24"),
]
CONTROL_COUNTS = {"cases": 400}


def patched(image, label, va, old, new):
    old_b, new_b = bytes.fromhex(old), bytes.fromhex(new)
    require(image.blob[image.offset(va):image.offset(va) + len(old_b)] == old_b, "control anchor " + label)
    require(len(old_b) == len(new_b) and old_b != new_b, "control changes bytes in place " + label)
    return {va + i: b for i, b in enumerate(new_b)}


def build_control(image, control, counts=COUNTS):
    """Vectors of the patched code, or the generator check that rejected it."""
    try:
        return build(patched(image, *control), counts, image)[0], None
    except (Fail, B.Fail, X.Halt, X.EvidenceError, X.Panicked) as error:
        return None, "%s: %s" % (type(error).__name__, error)


def run_controls(counts):
    image = X.load_image()
    base = build(None, counts, image)[0]
    results = []
    for control in CONTROLS:
        texts, error = build_control(image, control, counts)
        changed = [error] if error else sorted(name for name in texts if texts[name] != base[name])
        require(changed, "code-byte control survived: " + control[0])
        results.append((control[0], changed))
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="compare with the committed vectors and run the controls")
    args = parser.parse_args()
    texts, stats = build()
    if args.check:
        for name, text in texts.items():
            require((TESTS / name).read_text() == text, name + " equals the regenerated emulation")
        for label, changed in run_controls(CONTROL_COUNTS):
            print("control rejected:", label, "->", ", ".join(changed))
        stats["controls_rejected"] = len(CONTROLS)
    else:
        for name, text in texts.items():
            (TESTS / name).write_text(text)
    for name, text in texts.items():
        stats[name] = {"lines": text.count("\n"), "sha256": hashlib.sha256(text.encode()).hexdigest()}
    for key in sorted(stats):
        print(key, stats[key])


if __name__ == "__main__":
    try:
        main()
    except (Fail, B.Fail) as error:
        print("emulate: " + str(error), file=sys.stderr)
        sys.exit(1)
