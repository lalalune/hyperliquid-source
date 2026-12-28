"""Run from repository root. Only the locally compiled trial is executed."""
import hashlib
import itertools
import platform
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone

packet = Path(__file__).resolve().parent
src = Path("src/node115-transient-rollback-branches")
target = Path("artifacts/node/115/hl-node")
vectors = Path("src/node115-sstore-journaled/tests/emulated-undo-accounts.txt")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
rust = ["rustc", "+1.95.0"]
if not __debug__:
    raise RuntimeError("assertions required")
data = target.read_bytes()
assert hashlib.sha256(data).hexdigest() == digest
assert hashlib.sha256(vectors.read_bytes()).hexdigest() == "4b1a32db88e40b1cc4df715ef6a9641fcec47f7c187ce9d1b74df8b8fa036d9b"
print("RE-011 #3918 evm-13", digest, platform.system(), platform.machine())
print("python", platform.python_version(), "capstone", capstone.__version__,
      subprocess.check_output(rust + ["--version"], text=True).strip())
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True
ins = {}
for off, start, end in [(0x115d6c8, 0x29710e0, 0x29712bc),
                        (0x13c8f34, 0x5be3400, 0x5be3b49),
                        (0xfd9ffc, 0x5be2230, 0x5be2344)]:
    _, back, delta, size = struct.unpack_from("<IIiI", data, off)
    assert off + 4 - back in (0xca6ed8, 0x103d604)
    assert (off + 8 + delta, size) == (start, end - start)
    body = list(cs.disasm(data[start-4096:end-4096], start))
    assert sum(i.size for i in body) == size
    ins.update((i.address, i) for i in body)
    print(f"FDE {off:#x} [{start:#x},{end:#x}) {size} bytes {len(body)} instructions")


def show(pc):
    i = ins[pc]
    print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


def rip(pc):
    i = ins[pc]
    assert i.reg_name(i.operands[1].mem.base) == "rip"
    return pc + i.size + i.disp


slot = rip(0x2971195)
assert slot == 0x64e6d68
assert (slot, 8, 0x5be3400) in struct.iter_unpack("<QQq", data[0x6be8:0x6be8+0x163cc8])
print(f"RELATIVE {slot:#x} -> 0x5be3400")
assert ins[0x29711f7].op_str == "rbx" and ins[0x29711f7].mnemonic == "call"
for pc in [0x2971159, 0x2971161, 0x2971195, 0x29711a5, 0x29711a7,
           0x29711ab, 0x29711b0, 0x29711f7, 0x29711f9, 0x2971201,
           0x5be3414, 0x5be3417, 0x5be341e, 0x5be3422, 0x5be3425]:
    show(pc)
table = rip(0x5be3417)
assert table == 0x942248


def entries(raw):
    result = tuple(table + d for d in struct.unpack("<3i", raw))
    if result != (0x5be36bf, 0x5be36f1, 0x5be361d):
        raise ValueError("bad nonce dispatch")
    return result


raw = data[table+20:table+32]
for tag, start in enumerate(entries(raw), 5):
    print("tag", tag, raw[4*(tag-5):4*(tag-4)].hex())
    pc = start
    edges = []
    while True:
        i = ins[pc]
        show(pc)
        if i.mnemonic in ("call", "je", "jmp"):
            edges.append((i.mnemonic, i.operands[0].imm))
        if i.mnemonic == "jmp":
            break
        pc += i.size
    error = [0x5be3a8e, 0x5be3a9b, 0x5be3a67][tag-5]
    assert edges == [("call", 0x5be2230), ("je", error), ("jmp", 0x5be39e4)]
    show(error)
    show(error + ins[error].size)
try:
    entries(raw[4:8] + raw[:4] + raw[8:])
except ValueError as e:
    print("corrupt jump table swapping 5/6 rejected:", e)
else:
    raise AssertionError("swapped targets accepted")

mask = ins[0x5be3646].operands[1].imm
threshold = ins[0x5be371a].operands[1].imm
addend = ins[0x5be371e].operands[1].imm
assert (mask, threshold, addend) == (127, 1, -1)
maximum = (1 << 64) - 1
cases = []


def record(tag, key, mode=0, saved=0):
    row = bytearray([0xcd] * 88)
    row[0] = tag
    row[1:21] = bytes.fromhex(key)
    row[21] = mode
    struct.pack_into("<Q", row, 24, saved)
    return row.hex()


def emit(key, before, after, missing, spec, cut, rows):
    cases.append(" ".join(map(str, [key, *before, *after, missing, spec, cut, *rows])))


# Project prior independently recorded #115 vectors onto the selected account.
addresses = {}
for line in vectors.read_text(encoding="utf-8").splitlines():
    f = line.split()
    if f[0] == "address":
        addresses[f[1]] = f[2]
    elif f[0] == "case":
        tag, idx = int(f[3]), f[4]
        spec = int(f[2]) + 2
        mode, saved = (int(x) if x != "-" else 0 for x in (f[6], f[8]))
        states = {}
    elif f[0] in ("init", "final") and f[1] == idx:
        states[f[0]] = (f[2], f[4])
    elif f[0] == "outcome":
        outcome = f[1]
    elif f[0] == "end" and tag in (5, 6, 7):
        key = addresses[idx]
        if outcome == "ok":
            emit(key, states["init"], states["final"], "-", spec, 0,
                 [record(tag, key, mode, saved)])
        else:
            assert not states and outcome.startswith("panic:")
            emit("ab"*20, (255, 17), (255, 17), key, spec, 0, [record(tag, key)])
assert len(cases) == 600
print("prior vectors", len(cases))

# Reverse traversal of [6,5,6,7,0]. A failed lookup stops older writes.
key = "00"*19 + "03"
for mode, cut, bad, saved in itertools.product(range(256), range(7), range(-1, 5),
                                                 (0, 1, 2, maximum)):
    tags = [6, 5, 6, 7, 0]
    absent = "00"*19 + "83"
    rows = [record(t, absent if n == bad else key, mode, saved)
            for n, t in enumerate(tags)]
    flags, nonce, missing = 0xef, maximum, "-"
    for n in range(4, cut-1, -1):
        if n == bad:
            missing = absent
            break
        if n == 4:
            flags |= 16
        elif n == 3:
            flags &= mode ^ mask
            nonce = 0
        elif n == 1:
            nonce = saved
        else:
            nonce = (nonce + addend + (nonce < threshold)) & maximum
    emit(key, (0xef, maximum), (flags, nonce), missing, mode, cut, rows)
print("mixed suffixes", len(cases)-600)
with tempfile.TemporaryDirectory(dir="work") as tmp:
    out = Path(tmp)
    lib = out/"libmodel.rlib"
    run = out/"trial"
    for mutant in (False, True):
        for name in ("lib", "rehash", "reserve", "release", "compact", "nonce"):
            path = src/(name+".rs")
            text = path.read_text(encoding="utf-8")
            if mutant and name == "nonce":
                assert text.count("entry.nonce.saturating_sub(1)") == 1
                text = text.replace("entry.nonce.saturating_sub(1)", "entry.nonce.wrapping_sub(1)")
            (out/path.name).write_text(text, encoding="utf-8")
        opts = rust + ["--edition=2024", "-O"]
        subprocess.run(opts + ["--crate-type=lib", "--crate-name=node115_transient_rollback_branches", out/"lib.rs", "-o", lib], check=True)
        (out/"trial.rs").write_bytes((packet/"trial.rs").read_bytes())
        subprocess.run(opts + [out/"trial.rs", "--extern", f"node115_transient_rollback_branches={lib}", "-o", run], check=True)
        r = subprocess.run([run], input="\n".join(cases), text=True, capture_output=True)
        if mutant:
            assert r.returncode == 101 and "assertion" in r.stderr and "case " in r.stderr
            print("wrapping decrement rejected", r.stderr.split("failed: ")[-1].split("\nnote:")[0].strip())
        else:
            assert r.returncode == 0, r.stderr
            print(r.stdout.strip())
