"""RE-010. User token lookup, leg conversion and the minimum-notional threshold."""
import argparse
from collections import Counter
from itertools import product
import json
from pathlib import Path
import random
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115"
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census"),
                str(HERE.parent / "RE-001-node115-foundation-utc-time")]
import x86_115 as x
from bole_user_reply115 import Layout
from byte_progress import digest, require
from census import ar_members, object_functions
from compare import object_operands

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
GUARD, SEARCH, ROUND, DIV = 0x36939f0, 0x455b7b0, 0x4217e60, 0x63efec0
FDE = {GUARD: 0x3693bc1, SEARCH: 0x455b8cc, ROUND: 0x4217f8b, DIV: 0x63eff7e}
S, MAX = 10**14, (1 << 64) - 1
MAP = x.HEAP_BASE
RESERVE, META, TOKENS = MAP + 0x100, MAP + 0x200, MAP + 0x400
SLOT_DIV, SLOT_PANIC = 0x64dfaf8, 0x64df830


def bytes_at(image, start, size):
    off = image.offset(start)
    return image.blob[off:off + size]


def build(image):
    lib = WORK / "build/release"
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
                    "--manifest-path", "src/exchange/Cargo.toml", "--target-dir", WORK / "build",
                    "-j", "3"], cwd=ROOT, check=True)
    library = lib / "libexchange.rlib"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", HERE / "compare.rs",
                    "--extern", f"exchange={library}", "-L", f"dependency={lib}/deps",
                    "-o", WORK / "leg-compare"], cwd=ROOT, check=True)
    found = {}
    for name, obj in ar_members(library.read_bytes()):
        if name.endswith(".o"):
            for symbols, body, _ in object_functions(obj):
                for symbol in symbols:
                    if "18check_min_notional17h" in symbol or "16binary_search_by17h" in symbol:
                        found[symbol] = (body, object_operands(obj, symbol))
    (body, ops), = [v for s, v in found.items() if "18check_min_notional17h" in s]
    search, = [s for _, _, _, s, _ in ops if "16binary_search_by17h" in s]
    code, rel = found[search]
    require(not rel and code == bytes_at(image, SEARCH, 284), "deque search changed")
    require(len(body) != FDE[GUARD] - GUARD, "reassess guard extent")
    return {"search": {"target": hex(SEARCH), "bytes": len(code), "raw_equal": True,
                       "body_sha256": digest(code)},
            "guard": {"start": hex(GUARD), "target_hex": bytes_at(image, GUARD, 465).hex(),
                      "target_bytes": 465, "rust_bytes": len(body), "rust_hex": body.hex(),
                      "status": "unmatched extent", "relocations": [
                          [off, kind, addend, label.split("17h")[0]] for off, kind, addend, label, _ in ops]}}


def anchors(image):
    rows = []
    for start, end in FDE.items():
        require(image.exact_fde(start) == (start, end), "FDE")
        code = x.decode_range(image, start, end)
        rows.append({"start": hex(start), "end": hex(end), "instructions": len(code),
                     "sha256": digest(bytes_at(image, start, end - start))})
    for at, dest in [(0x3693aaf, SEARCH), (0x3693b8e, ROUND)]:
        call = bytes_at(image, at, 5)
        require(call[0] == 0xe8 and at + 5 + struct.unpack_from("<i", call, 1)[0] == dest, "direct call")
    require(image.relative()[0x64e7840] == GUARD and image.relative()[SLOT_DIV] == DIV, "slots")
    for at in [0x2bb8c5c, 0x2bb9fed, 0x2c64228, 0x548f2ed, 0x55e0e2b, 0x55e3128]:
        call = bytes_at(image, at, 6)
        require(call[:2] == b'\xff\x15' and at + 6 + struct.unpack_from("<i", call, 2)[0] == 0x64e7840,
                "incoming guard call")
    return rows


class Positions(Layout):
    """Only materialize the token-to-four-word map and the two reader inputs."""
    def __init__(self, case):
        tree, n, head, key, _, a, b, ia, ib, price, low, high, count = case
        self.maps = {}
        self.next = MAP + 0x26000
        self.data = bytearray(0x30000)
        if tree:
            form = ("tree", 0, 0) if n <= 11 else ("tree", 1, 4 if n == 32 else 7) if n <= 88 else ("tree", 2, 5)
            if not n:
                form = ("empty",)
        else:
            form = ("ring", n, head)
        values = {2*i: (MAX-i, a if 2*i == key else i+1, i+7, b if 2*i == key else i+3)
                  for i in range(n)}
        self.build_map(MAP, form, values)
        require(self.next <= MAP + len(self.data) and TOKENS + count * 0x158 <= MAP + 0x26000, "fixture")
        self.put(RESERVE + 0x58, ia)
        self.put(RESERVE + 0x78, ib)
        self.put(RESERVE + 0x10, price)
        self.put(META + 0x20, TOKENS)
        self.put(META + 0x28, count)
        if key < count:
            self.put(TOKENS + key * 0x158 + 0x48, low, 1)
            self.put(TOKENS + key * 0x158 + 0x49, high, 1)


def machine_for(image, patches=None):
    machine = x.Machine(image, patches)
    machine.real = frozenset([SEARCH, ROUND, DIV])
    for slot in (SLOT_DIV, SLOT_PANIC):
        machine.memory.statics[slot] = image.relative()[slot]

    def report(m):
        location = m.regs[x.RDI]
        require(location in (0x6476a48, 0x64768d8), "unexpected panic")
        raise x.Panicked("power" if location == 0x6476a48 else "index")

    machine.slots[image.relative()[SLOT_PANIC]] = report
    return machine


def run(machine, case):
    data = Positions(case).data
    mem = machine.memory
    mem.reset(len(data))
    mem.put_bytes(MAP, data)
    try:
        value = machine.run(GUARD, {x.RDI: MAP, x.RSI: case[3], x.RDX: case[4], x.RCX: RESERVE, x.R8: META})
        result = str(value & 255)
    except x.Panicked as exc:
        result = str(exc)
    except x.Halt as exc:
        require(str(exc) == "division by zero at 0x63eff6f", "interpreter halt: " + str(exc))
        result = "divide"
    require(mem.heap[:len(data)] == data, "read changed user or reserve state")
    return result


def edges():
    for tree, borrow in product(range(2), repeat=2):
        for a, b, ia, ib, price, low, high, count in [
            (3, 3, S+1, S+1, 30_000_000, 0, 0, 1),
            (4, 4, S, S, 30_000_000, 0, 0, 1),
            (100_000_000, 100_000_000, S, S, 1, 0, 0, 1),
            (0, 0, S, S, 0, 20, 0, 0), (MAX, MAX, MAX, MAX, 0, 0, 0, 0),
            (MAX, MAX, S, S, 1, 0, 19, 1), (1, 1, S, S, 1, 0, 20, 1),
            (1, 1, S, S, 0, 0, 0, 1), (1, 1, S, S, 0, 1, 0, 1),
            (1, 1, S, S, 0, 0, 0, 0), (1, 1, S-1, S-1, 1, 0, 0, 1),
        ]:
            yield tree, 1, 0, 0, borrow, a, b, ia, ib, price, low, high, count
    for key in [1, MAX]:
        yield 0, 1, 0, key, 1, 1, 1, S, S, 0, 1, 0, 0


def cases():
    yield from edges()
    # Every split and every hit / insertion point in the 11-entry deque.
    for head, key, borrow in product(range(11), range(23), range(2)):
        yield 0, 11, head, key, borrow, 1, 2, S, S, 50_000_000, 0, 0, 23
    rng = random.Random(0x36939f0)
    for _ in range(4096):
        tree = rng.randrange(2)
        n = rng.choice((0, 1, 5, 11, 32, 64, 88, 215) if tree else (0, 1, 5, 11, 32, 64))
        head = rng.randrange(n) if n and not tree else 0
        key = 2*rng.randrange(n) if n and rng.randrange(4) else rng.randrange(2*n + 1)
        count = 2*n if rng.randrange(5) else key
        low, high = rng.choice([(0, 0), (2, 4), (0, 19), (0, 20), (3, 1), (255, 255), (0, 255)])
        def sample():
            return rng.choice([0, 1, 2, S-1, S, S+1, MAX, rng.getrandbits(64)])
        yield (tree, n, head, key, rng.randrange(2), sample(), sample(), sample(), sample(),
               sample(), low, high, count)


def controls(image, reference):
    rejected = []
    for at, replacement in [(0x3693a1b, 0x60), (0x3693af9, 0x00), (0x3693b2c, 0x75),
                            (0x3693b6c, 0x03), (0x3693b7d, 0x01), (0x3693b85, 0x00),
                            (0x3693ba2, 0x08), (0x3693bac, 0x43), (0x3693bb1, 0x0c)]:
        original = bytes_at(image, at, 1)[0]
        mutant = machine_for(image, {at: replacement})
        for i, case in enumerate(edges()):
            result = run(mutant, case)
            if result != reference[i]:
                rejected.append({"at": hex(at), "from": original, "to": replacement,
                                 "case": i, "expected": reference[i], "observed": result})
                break
        else:
            raise ValueError("mutation undetected at " + hex(at))
    return rejected


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = x.load_image(expected=TARGET)
    proof = {"target_sha256": TARGET, "functions": anchors(image), "objects": build(image)}
    machine = machine_for(image)
    lines, expected = [], []
    for case in cases():
        lines.append(" ".join(map(str, case)))
        expected.append(run(machine, case))
    require(set(FDE) <= machine.seen, "missed an FDE")
    require(set(expected) == {"7", "12", "13", "power", "index", "divide"}, "paths")
    data, decoded = ("\n".join(rows).encode() + b"\n" for rows in (lines, expected))
    output = subprocess.run([WORK / "leg-compare"], input=data, stdout=subprocess.PIPE, check=True).stdout
    if decoded != output:
        for i, (left, right) in enumerate(zip(decoded.splitlines(), output.splitlines(), strict=True)):
            require(left == right, f"case {i} {lines[i]} decoded {left!r} Rust {right!r}")
        raise ValueError("output differs")
    proof.update({"cases": len(lines), "results": dict(Counter(expected)), "steps": machine.steps,
                  "input_sha256": digest(data), "decoded_sha256": digest(decoded), "rust_sha256": digest(output),
                  "mismatches": 0, "controls": controls(image, expected)})
    records = HERE / "records.json"
    text = json.dumps(proof, indent=2, sort_keys=True) + "\n"
    if args.save:
        records.write_text(text)
    require(records.read_text() == text, "archive changed")
    print(len(lines), "leg checks", proof["results"], "zero mismatches")
    print(len(proof["controls"]), "mutants detected,", machine.steps, "decoded steps")
    print("Deque search raw equal 284/284. Guard", proof["objects"]["guard"]["rust_bytes"], "vs 465 bytes.")


if __name__ == "__main__":
    main()
