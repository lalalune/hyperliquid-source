"""Compare two complete Rust object sections using explicit GOT placements."""
import contextlib
import io
import json
import re
import struct
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / "draw"))
from check import frame, decode, span, node

def run(*args):
    return subprocess.check_output(args, text=True)

def sha(data):
    return sha256(data).hexdigest()

print(run("objdump", "--version").splitlines()[0])
for path in [Path("src/node115-peer-queue/initial.rs"), Path("src/node115-peer-queue/Cargo.lock"),
             here.parents[1] / "RE-002-node115-sysroot-residual-census/harnesses/rsc_c_sort1/Cargo.lock"]:
    print(path.name, sha(path.read_bytes()))
base, end = 0x2360050, 0x2360181
frame(base, end)
frame(0x2cc1120, 0x2cc971b)
with contextlib.redirect_stdout(io.StringIO()) as listing:
    ops = decode([(base, end), (0x2cc20ce, 0x2cc2137)])
for line in listing.getvalue().splitlines():
    print(line.rstrip())
assert ops[0x2cc2103].op_str == hex(base)
assert [a for a, op in ops.items() if a < end and op.mnemonic == "call"] == [
    0x236005f, 0x2360073, 0x236017b]

# Look up independently placed helper bodies and verify loader bindings.
symbols = {
    "alloc::raw_vec::handle_error": (0x64df498, 0x141e264, 0x141e279),
    "_rjem_malloc": (0x64df480, 0x6355830, 0x63558f2),
}
windows = json.loads(Path("research/byte-windows.json").read_text(encoding="utf-8"))["windows"]
dynamic = run("readelf", "-Wr", node)
for name, (slot, addr, stop) in symbols.items():
    frame(addr, stop)
    row, = re.findall(f"^{slot:016x} .*R_X86_64_RELATIVE +{addr:x}$", dynamic, re.M)
    print(row)
    witness, = [w for w in windows if w["start"] == addr and w["end"] == stop
                and name.split("::")[-1] in w["label"] and
                w["source"]["body_sha256"] == w["target_body_sha256"]]
    s = witness["source"]
    data = Path(s["path"]).read_bytes()[s["offset"]:s["offset"]+s["length"]]
    assert sha(data) == s["body_sha256"] and data == span(addr, stop)
    print(name, witness["id"], sha(data))

def section(root):
    obj, = root.glob("probe.probe.*.rcgu.o")
    name = ".text.initial_keys"
    line, = [l.split() for l in run("objdump", "-h", obj).splitlines()
             if l.split()[1:2] == [name]]
    size, start = int(line[2], 16), int(line[5], 16)
    assert size == end - base
    sym, = [l.split() for l in run("objdump", "-t", obj).splitlines()
            if l.endswith(" initial_keys")]
    assert int(sym[0], 16) == 0 and sym[2:4] == ["F", name] and int(sym[4], 16) == size
    relocs = run("objdump", "-rC", obj).split(f"RELOCATION RECORDS FOR [{name}]:")[1]
    fields = []
    for line in relocs.split("\n\n")[0].splitlines()[2:]:
        offset, kind, value = line.split()
        symbol, addend = value.split("-")
        assert kind == "R_X86_64_GOTPCREL" and int(addend, 16) == 4
        fields.append((int(offset, 16), symbol))
    assert fields == [(0x11, "alloc::raw_vec::handle_error"), (0x25, "_rjem_malloc"),
                      (0x12d, "alloc::raw_vec::handle_error")]
    return obj.read_bytes()[start:start+size], fields

a, b = map(Path, sys.argv[1:])
assert a.resolve() != b.resolve()
raw, fields = section(a)
assert section(b) == (raw, fields)
print("two matching compiler sections and relocation tables")
for pos, name in fields:
    print(hex(pos), "R_X86_64_GOTPCREL", name, "-4", hex(symbols[name][0]))

def place(shift=None):
    result = bytearray(raw)
    for pos, name in fields:
        assert raw[pos:pos+4] == bytes(4)
        slot = symbols[name][0] + int(pos == shift)
        struct.pack_into("<i", result, pos, slot - 4 - (base + pos))
    return bytes(result)

target = span(base, end)
linked = place()
for label, body in [("compiler", raw), ("placed", linked), ("target", target)]:
    print(label, sha(body), sum(x == y for x,y in zip(body, target, strict=True)), "/", len(target))
    print(body.hex())
assert linked == target
for pos, _ in fields:
    assert place(pos) != target
    print("rejected shifted slot at", hex(pos))
for pos in (0x80, 0x10f, 0x11a):
    mutant = bytearray(linked)
    mutant[pos] ^= 1
    assert mutant != target
    print("rejected code mutation at", hex(pos))
out = here / "linked.hex"
if out.exists():
    assert bytes.fromhex(out.read_text(encoding="utf-8")) == linked
else:
    out.write_text(linked.hex() + "\n", encoding="utf-8")
