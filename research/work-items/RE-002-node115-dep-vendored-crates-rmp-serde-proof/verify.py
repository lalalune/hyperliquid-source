"""Offline only. Run from repository root with Python 3.11+."""
import hashlib
import io
import struct
import subprocess
import tarfile
import tomllib
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).resolve().parent
sha = lambda b: hashlib.sha256(b).hexdigest()
node = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(node) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", sha(node))
lock = tomllib.loads((packet / "Cargo.lock").read_text())
pin = next(p for p in lock["package"] if p["name"] == "rmp-serde")
archive = next(sorted((Path.home()/".cargo/registry/cache").glob("*/rmp-serde-1.3.0.crate")))
assert sha(archive.read_bytes()) == pin["checksum"]
vendor = Path("src/node-runtime/vendor/rmp-serde-1.3.0")
with tarfile.open(archive) as tar:
    files = {m.name.split("/", 1)[1]: tar.extractfile(m).read()
             for m in tar if m.isfile() and m.name.startswith("rmp-serde-1.3.0/src/")}
assert files == {str(p.relative_to(vendor)): p.read_bytes()
                 for p in sorted((vendor/"src").rglob("*")) if p.is_file()}
print("archive", pin["checksum"], "local src identical", len(files))
subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
                "-j2", "--manifest-path", packet/"Cargo.toml", "--target-dir",
                "work/entry115", "--", "-Ccodegen-units=5"], check=True)
probe = ELFFile(io.BytesIO(Path("work/entry115/release/entry_probe").read_bytes()))
symbols = {s["st_value"]: s for s in probe.get_section_by_name(".symtab").iter_symbols()}
entry, = [s for s in symbols.values() if "SerializeMap15serialize_entry" in s.name]
target = ELFFile(io.BytesIO(node))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def read(e, va, n):
    off, = e.address_offsets(va, n)
    e.stream.seek(off)
    return e.stream.read(n)


def relative(e):
    return {a: v for a, t, v in struct.iter_unpack("<QQq", e.get_section_by_name(".rela.dyn").data())
            if t == 8}


def rip(i):
    assert i.operands[-1].mem.base == capstone.x86.X86_REG_RIP
    return i.address + i.size + i.operands[-1].mem.disp


def fde(start, size, record):
    section = target.get_section_by_name(".eh_frame")
    assert section["sh_addr"] <= record < section["sh_addr"] + section["sh_size"]
    length, cie, rel, extent = struct.unpack("<IIiI", read(target, record, 16))
    assert length >= 12 and record + 4 - cie in (0xca6ed8, 0x103d604)
    assert (record + 8 + rel, extent) == (start, size)
    return read(target, start, size)


def paths(body, base, roles, location, got):
    ins = {i.address: i for i in md.disasm(body, base)}
    assert sum(i.size for i in ins.values()) == len(body)
    seen, result = set(), {}

    def walk(pc, history, decisions, trace):
        assert pc not in history
        seen.add(pc)
        history = history | {pc}
        i = ins[pc]
        nxt = pc + i.size
        if i.mnemonic == "jmp":
            return walk(i.operands[0].imm, history, decisions, trace)
        if i.group(capstone.CS_GRP_JUMP):
            for bit, dest in enumerate((nxt, i.operands[0].imm)):
                walk(dest, history, decisions + str(bit), trace + [i.mnemonic])
            return
        token = bytes(i.bytes).hex()
        if i.mnemonic == "lea":
            assert i.reg_name(i.operands[0].reg) == "rdi" and rip(i) == location
            token = "location"
        if i.mnemonic == "call":
            if i.operands[0].type == capstone.CS_OP_IMM:
                token = roles[i.operands[0].imm]
            else:
                assert rip(i) == got and trace[-1] == "location"
                token = "overflow"
        trace = trace + [token]
        if token == "overflow" or i.mnemonic == "ret":
            result[decisions] = trace
        else:
            walk(nxt, history, decisions, trace)

    walk(base, set(), "", [])
    assert seen == ins.keys()
    return result


def boundary(e, body, start, rel):
    *_, lea, call = md.disasm(body, start)
    loc, got = rip(lea), rip(call)
    n, line, col = struct.unpack("<QII", read(e, loc+8, 16))
    path = read(e, rel[loc], n)
    assert (line, col) == (525, 17)
    if e is target:
        assert path == b"/home/ubuntu/hl/code_Mainnet/z_vendor/rmp-serde/src/encode.rs"
        assert (loc, got, rel[got]) == (0x6481ff8, 0x64df520, 0x1681da0)
        panic = list(md.disasm(read(e, rel[got], 25), rel[got]))
        assert read(e, rip(panic[3]), 28) == b"attempt to add with overflow"
    else:
        assert path.endswith(b"/rmp-serde-1.3.0/src/encode.rs")
        assert "panic_const_add_overflow" in symbols[rel[got]].name
    return loc, got


start = entry["st_value"]
source = read(probe, start, entry["st_size"])
roles = {a: "key" if "3rmp6encode3str9write_str" in s.name else "value"
         for a, s in symbols.items() if "3rmp6encode3str9write_str" in s.name
         or "RawMarginTable$GT$9serialize" in s.name}
expected = paths(source, start, roles, *boundary(probe, source, start, relative(probe)))
print("probe bytes", len(source), "paths", sorted(expected))
assert len(source) == 226
assert set(expected) == {"00", "010", "01100", "01101", "0111", "1000",
                         "100100", "100101", "10011", "101", "11"}
common = {p: t for p, t in expected.items() if not p.startswith("01")}
direct = expected["010"]
print("probe direct success", *direct)
assert direct[18:20] == ["4d3926", "jne"]
rel = relative(target)
for unit in ("decode", "encode"):
    path = f"/home/ubuntu/hl/code_Mainnet/z_vendor/rmp-serde/src/{unit}.rs".encode()
    pa = node.index(path)
    assert read(target, pa, len(path)) == path
    coords = {}
    for va, addend in rel.items():
        if addend != pa:
            continue
        n, line, column = struct.unpack("<QII", read(target, va+8, 16))
        assert n == len(path)
        token = files[f"src/{unit}.rs"].splitlines()[line-1][column-1:].split()[0]
        coords.setdefault((line, column, token), []).append(va)
    for (line, column, token), sites in sorted(coords.items()):
        print(unit, line, column, token.decode(), len(sites), hex(sites[0]))
    assert len(coords) == (5 if unit == "decode" else 1)
bodies = []

roles = {0x41c6110: "key", 0x41c6610: "key", 0x469d430: "value", 0x469d570: "value"}
for base, record, caller, length, cfde, site, calls in [
    (0x41b3300, 0xe7c1e8, 0x471f770, 338, 0x12c1dec, 0x471f802,
     [0x41c6610, 0x41c6610, 0x469d570, 0x469d570]),
    (0x41b5ce0, 0xe7c8f8, 0x47245d0, 320, 0x12c2528, 0x4724668,
     [0x41c6110, 0x41c6610, 0x469d430, 0x469d570]),
]:
    outer = list(md.disasm(fde(caller, length, cfde), caller))
    k = next(j for j, i in enumerate(outer) if i.address == site)
    assert outer[k].mnemonic == "call" and outer[k].operands[0].imm == base
    assert outer[k-5].op_str.startswith("rdx, [rip") and read(target, rip(outer[k-5]), 1) == b"g"
    assert outer[k-2].op_str == "ecx, 1" and outer[k-1].op_str == "r8, r14"
    body = fde(base, 229, record)
    assert [i.operands[0].imm for i in md.disasm(body, base)
            if i.mnemonic == "call" and i.operands[0].type == capstone.CS_OP_IMM] == calls
    args = boundary(target, body, base, rel)
    actual = paths(body, base, roles, *args)
    assert set(actual) == set(common) | {"01"}
    assert all(actual[p] == t for p, t in common.items())
    assert actual["01"] == direct[:18] + direct[20:]
    print("target direct success", *actual["01"])
    print("buffered both successful", *actual["100100"])
    bodies.append(body)
    print(hex(site), "key=g", hex(base), len(body), sha(body), *map(hex, calls))
    damaged = bytearray(body)
    assert damaged[0x62] == 0x74
    damaged[0x62] = 0x75
    bad = paths(bytes(damaged), base, roles, *args)
    assert sum(bad[p] != actual[p] for p in bad) == 5
    print("common", len(common), "direct skips cmp/jne, JE->JNE control divergent paths",
          sum(bad[p] != actual[p] for p in bad))
diff = [j for j, (x, y) in enumerate(zip(*bodies)) if x != y]
fields = {j for i in md.disasm(bodies[0], 0) if i.mnemonic in ("call", "lea")
          for j in range(i.address+i.size-4, i.address+i.size)}
assert set(diff) <= fields and len(fields) == 24
print("target pair differences", diff, "outside six disp32 fields", len(set(diff)-fields))
