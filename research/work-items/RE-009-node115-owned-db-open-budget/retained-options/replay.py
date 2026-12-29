"""RE-009 #115. Rebuild independent Rust drop glue and validate each edge."""
from pathlib import Path
import hashlib
import json
import struct
import subprocess as sp
import tempfile

import capstone as cs

assert __debug__
packet = Path(__file__).resolve().parent
node = Path("artifacts/node/115/hl-node")
sha = lambda b: hashlib.sha256(b).hexdigest()
raw = node.read_bytes()
assert sha(raw) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-009 node115", sha(raw), "capstone", cs.__version__)
pairs = [(0x230ddf0, 0x22f96c0, 0x23126bd), (0x2abad80, 0x2a92d10, 0x2ac6e26),
         (0x2c9e5c0, 0x2c81cb0, 0x2ca9ea6), (0x5a51180, 0x5a39bf0, 0x5a5a4f6)]


def output(*args):
    return sp.check_output(args, text=True)


for tool in ("rustc", "objdump", "objcopy", "readelf"):
    print(output(tool, "--version").splitlines()[0])
slots = {int(a, 16): int(d, 16) for line in output("readelf", "-Wr", node).splitlines()
         if "R_X86_64_RELATIVE " in line for a, _, _, d in [line.split()]}
fde = {}
for line in Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]:
    a, b, _, _, f, _, lsda, _ = line.split("\t")
    fde[int(a, 16)] = int(b, 16), int(f, 16), int(lsda or "0", 16)


def extent(a):
    end, f, lsda = fde[a]
    rel, length = struct.unpack_from("<iI", raw, f+8)
    assert f+8+rel == a and length == end-a
    if lsda:
        assert raw[f+16] == 4 and f+17+struct.unpack_from("<i", raw, f+17)[0] == lsda
    return raw[a-4096:end-4096]


def build(tmp):
    rust = ["rustc", "--edition=2021", "-O", "--crate-type=lib"]
    obj = tmp/"record.o"
    lib = tmp/"libhandles.rlib"
    sp.run(rust + [packet/"handles.rs", "-o", lib], check=True)
    sp.run(rust + ["--emit=obj", "--extern", f"handles={lib}", packet/"instantiate.rs",
                   "-o", obj], check=True)
    reloc = {}
    for line in output("objdump", "-r", obj).splitlines():
        if line.startswith("RELOCATION RECORDS FOR"):
            section = line.split("[")[1].split("]")[0]
            reloc[section] = []
        elif line.startswith("0"):
            off, kind, sym = line.split()
            reloc[section].append((int(off, 16), kind, sym))

    def extract(name):
        dest = tmp/"section"
        sp.run(["objcopy", "--dump-section", f"{name}={dest}", obj], check=True)
        return dest.read_bytes()

    [outer] = [s for s in reloc if s.startswith(".text.") and "RetainedOptions" in s]
    [inner] = [s for s in reloc if s.startswith(".text.") and "core..option" in s]
    targets = []
    for name in (outer, inner):
        bindings = []
        for off, kind, sym in reloc[name]:
            assert sym.endswith("-0x0000000000000004")
            symbol = sym.split("-")[0]
            if "drop_slow" in symbol:
                drop = reloc[".text."+symbol][0][2]
                assert "handles..Env" in drop or "handles..Cache" in drop
                dest = 0x64e2128 if "handles..Env" in drop else 0x64e2120
            elif symbol == inner:
                dest = "inner"
            elif symbol == "_Unwind_Resume":
                dest = 0x63f0a50
            else:
                assert "panic_in_cleanup" in symbol
                dest = 0x64df4c0
            assert kind == ("R_X86_64_PLT32" if dest in ("inner", 0x63f0a50)
                            else "R_X86_64_GOTPCREL")
            bindings.append((off, kind, sym, dest))
        targets.append((extract(name), bindings))
    return targets, extract(outer.replace(".text.", ".gcc_except_table."))


def compare(a, src, bindings, body, inner):
    assert len(src) == len(body)
    linked = bytearray(src)
    for off, _, _, expected in bindings:
        dest = inner if expected == "inner" else expected
        assert src[off:off+4] == bytes(4)
        struct.pack_into("<i", linked, off, dest-a-off-4)
    assert linked == body


with tempfile.TemporaryDirectory(dir="work") as directory:
    compiled, table = build(Path(directory))
    assert (compiled, table) == build(Path(directory))
print("source LSDA", table.hex())
assert len(table) == 36
for slot, callee in [(0x64e2128, 0x5c41470), (0x64e2120, 0x5c414a0),
                     (0x64df4c0, 0x1680cab)]:
    assert slots[slot] == callee
    print("RELATIVE", hex(slot), hex(callee))
for src, bindings in compiled:
    print("compiled", sha(src), src.hex(), bindings)
records = []
for outer, inner, site in pairs:
    [caller] = [a for a, (end, _, _) in fde.items() if a <= site < end]
    [call] = [i for i in cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64).disasm(extent(caller), caller) if i.address == site]
    assert call.mnemonic == "call" and int(call.op_str, 16) == outer
    print("caller", hex(caller), hex(site), call.bytes.hex(), call.op_str)
    lsda = fde[outer][2]
    assert raw[lsda:lsda+len(table)] == table
    print("lsda", hex(lsda), table.hex())
    for a, (src, bindings) in zip((outer, inner), compiled):
        body = extent(a)
        compare(a, src, bindings, body, inner)
        diffs = [i for i, (x, y) in enumerate(zip(src, body)) if x != y]
        print(hex(a), hex(fde[a][1]), sha(body), body.hex(), "raw differences", diffs)
        records.append(dict(start=a, end=a+len(body), source_hex=src.hex(),
                            source_sha256=sha(src), target_sha256=sha(body),
                            relocations=bindings, raw_differences=diffs))
        for off in (0, *(r[0] for r in bindings)):
            bad = bytearray(body)
            bad[off] ^= 1
            try:
                compare(a, src, bindings, bad, inner)
            except AssertionError:
                continue
            raise ValueError("undetected mutation")
        print("mutations rejected", 1+len(bindings))
print("raw equal positions", sum(r["end"]-r["start"]-len(r["raw_differences"]) for r in records))
print(json.dumps(records))
