"""Offline comparison against sealed scaler exits and ELF cleanup predicates."""
import collections
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

q = Path(__file__).resolve().parent
d = q.parent
sys.path.insert(0, str(d / "overflow-unwind"))
from check import decode, edge, exception_table, sha, v

start = 0x44896f0
assert v.fde(start) == (start, 0x448a362)
rows = exception_table(start)
print("caller rows", [[hex(x) for x in row] for row in rows])
assert rows == [(start, 0x4489d70, 0, 0), (0x4489d70, 0x4489d88, 0x448a336, 0),
                (0x4489d88, 0x448a362, 0, 0)]
normal = decode(0x4489d3f, 0x4489dbd)
unwind = decode(0x448a336, 0x448a362)
for pc, target in [(0x4489d52, 0x46a6860), (0x4489d83, 0x3c1ae50)]:
    assert normal[pc].mnemonic == "call" and normal[pc].operands[0].imm == target
    assert v.fde(target)[0] == target
edge(normal[0x4489db7], 0x64df4a0, 0x635de30)
edge(unwind[0x448a354], 0x64df4a0, 0x635de30)
assert unwind[0x448a344].mnemonic == "jle"
assert all(normal[x].mnemonic == "je" for x in (0x4489da2, 0x4489da7))
shift = unwind[0x448a34e].operands[1].imm
sentinel = normal[0x4489d90].operands[1].imm % (1 << 64)
assert shift == normal[0x4489db1].operands[1].imm == 5
assert sentinel == 1 << 63
samples = []
expected = []
counts = collections.Counter()
labels = dict(A="FirstDiagnostic", I="InnerDiagnostic", L="LastDiagnostic", R="Returned")


def case(words, kind):
    count, ptr = words[5:7]
    arg = f"{ptr:x}/{(count << shift) % (1 << 64):x}"
    masked = "-" if count in (0, sentinel) else arg
    if kind == "R":
        signed = struct.unpack("<q", struct.pack("<Q", count))[0]
        result = masked + " " + (arg if signed > 0 else "-")
    else:
        assert kind != "I" or count != sentinel
        result = masked
    samples.append(" ".join(map(str, words)))
    expected.append(labels[kind] + " " + result)
    counts[kind] += 1


def read(name):
    return map(json.loads, (d / name).read_text(encoding="utf-8").splitlines())


for (raw, _), (kind, _) in zip(read("inputs.jsonl"), read("expected.jsonl"), strict=True):
    case(struct.unpack("<15Q", bytes.fromhex(raw)), kind)
assert len(samples) == 4691
for count in [0, 1, 2**59-1, 2**59, sentinel-1, sentinel, sentinel+1, 2**64-1]:
    for pos, kind in [(None, "R"), (12, "A"), (13, "A"), (1, "A"), (8, "I"), (14, "L")]:
        words = [0] * 15
        words[0], words[5], words[6] = 1, count, 0x123456789abcdef0
        if pos is not None:
            words[pos] = (2**64-1)//100 + 1
        case(words, "R" if kind == "I" and count == sentinel else kind)
        if pos is None:
            print(hex(count), expected[-1])
print(dict(counts), len(expected))
data = ("\n".join(samples)+"\n").encode()
transport = b"".join(f"{raw}\t{seed}\n".encode() for raw, seed in read("inputs.jsonl"))
gold = (d / "expected.jsonl").read_bytes()
src = Path("src/node115-fee-active-scaling")
print(subprocess.check_output(["rustc", "-Vv"]).decode().strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    lib = tmp + "/libnode115_fee_active_scaling.rlib"
    exe = tmp + "/test"
    original = (src / "lib.rs").read_text(encoding="utf-8")
    for opt, mutate in [(0, False), (3, False), (3, True)]:
        flags = ["rustc", "--edition=2021", "-C", f"opt-level={opt}"]
        source = src / "lib.rs"
        if mutate:
            source = Path(tmp) / "wrong.rs"
            source.write_text(original.replace("((count as i64) > 0)", "(count != 0)"), encoding="utf-8")
        subprocess.run(flags + ["--crate-type=rlib", "--crate-name=node115_fee_active_scaling",
                                source, "-o", lib], check=True)

        def run(driver, inputs):
            subprocess.run(flags + [driver, "--extern", "node115_fee_active_scaling="+lib,
                                    "-o", exe], check=True)
            return subprocess.check_output([exe], input=inputs)

        if not mutate:
            old = run(src / "input_only_driver.rs", transport)
            assert old.splitlines() == gold.splitlines()
            print("original 4691 outputs matched", sha(old))
        actual = run(q / "driver.rs", data)
        errors = sum(a != b for a, b in zip(actual.decode().splitlines(), expected, strict=True))
        print("opt", opt, "unsigned mutant", mutate, "output", sha(actual), "errors", errors)
        assert bool(errors) == mutate
