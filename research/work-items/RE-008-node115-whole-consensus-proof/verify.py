"""Replay from repository root. Only independently compiled Rust tests execute."""
import csv
import hashlib
import io
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
P = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REV = "59807616e1fa2540724bfbac14d7976d7e4a3860"
rust = ["rustc", "+1.95.0"]
digest = lambda b: hashlib.sha256(b).hexdigest()
raw = Path("artifacts/node/115/hl-node").read_bytes()
assert digest(raw) == SHA
elf = ELFFile(io.BytesIO(raw))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
print("node115", SHA, "capstone", cs.__version__, "pyelftools", elftools.__version__)


def read(va, n, section):
    s = elf.get_section_by_name(section)
    off = va - s["sh_addr"]
    assert 0 <= off <= s.data_size - n
    pos = s["sh_offset"] + off
    return raw[pos:pos+n]


# Both CIEs specify signed PC-relative 32-bit initial locations.
def body(va, fde):
    _, back, rel, size = struct.unpack("<IIiI", read(fde, 16, ".eh_frame"))
    cie = fde + 4 - back
    assert cie in (0xca6ed8, 0x103d604)
    assert read(cie + (16 if cie == 0xca6ed8 else 24), 1, ".eh_frame") == b"\x1b"
    assert fde + 8 + rel == va
    return read(va, size, ".text")


def decode(va, code):
    ins = {i.address: i for i in md.disasm(code, va)}
    assert sum(i.size for i in ins.values()) == len(code)
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in ins
    return ins


def build(out):
    version = subprocess.check_output(rust + ["-Vv"], text=True)
    assert REV in version and "host: x86_64-unknown-linux-gnu" in version
    root = subprocess.check_output(rust + ["--print", "sysroot"], text=True).strip()
    flags = ["-O", "-Ccodegen-units=16",
             f"--remap-path-prefix={root}/lib/rustlib/src/rust=/rustc/{REV}"]
    print(version.splitlines()[0], version.splitlines()[-1], *flags[:2])
    subprocess.run(rust + flags + ["--crate-type=lib", "--emit=obj", "--out-dir", out,
                                    P/"history.rs"], check=True)
    subprocess.run(rust + ["-O", "--test", P/"history.rs", "-o", out/"test"], check=True)
    subprocess.run([out/"test"], check=True, capture_output=True)
    print("PASS 720 boundary and 4097 large-history queries per representation")
    for path in out.glob("*.o"):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            idx = sym["st_shndx"]
            if isinstance(idx, int) and sym.name and sym["st_size"]:
                section = obj.get_section(idx)
                if section.name.startswith(".text."):
                    assert sym["st_value"] == 0 and sym["st_size"] == section.data_size
                symbols[sym.name] = (obj, section, sym["st_value"])


def relocs(obj, section):
    rs = obj.get_section_by_name(".rela" + section.name)
    if rs is None:
        return {}
    table = obj.get_section(rs["sh_link"])
    result = {}
    for r in rs.iter_relocations():
        sym = table.get_symbol(r["r_info_sym"])
        name = sym.name or obj.get_section(sym["st_shndx"]).name
        result[r["r_offset"]] = (r["r_info_type"], name, r["r_addend"])
    assert len(result) == rs.num_relocations()
    return result


def function(fragment):
    name, = [k for k in symbols if fragment in k]
    return name


def location(name, va):
    obj, section, offset = symbols[name]
    assert offset == 0 and section.data_size == 24
    assert section.data() == read(va, 24, ".data.rel.ro")
    rs = relocs(obj, section)
    kind, path, add = rs[0]
    assert len(rs) == 1 and kind == 1 and add == 0
    _, data, pos = symbols[path]
    n, line, col = struct.unpack_from("<QII", section.data(), 8)
    text = data.data()[pos:pos+n]
    assert text == read(relative[va], n, ".rodata")
    print(f"location {va:#x} -> {relative[va]:#x}", text.decode(), line, col)


def compare(va, fde, name, bindings):
    obj, section, _ = symbols[name]
    original = section.data()
    target = body(va, fde)
    ins = decode(va, target)
    rs = relocs(obj, section)
    assert rs.keys() == bindings.keys()
    linked = bytearray(original)
    for off, (kind, destination) in bindings.items():
        assert rs[off][::2] == (kind, -4)
        assert linked[off:off+4] == bytes(4)
        struct.pack_into("<i", linked, off, destination - (va + off + 4))
    assert linked == target, (hex(va), len(linked), len(target))
    equal = sum(a == b for a, b in zip(original, target))
    print(f"{va:#x} FDE={fde:#x} bytes={len(target)} raw={equal} linked=equal",
          " ".join(f"+{o:x}->{v:#x}" for o, (_, v) in bindings.items()), digest(original))
    return rs, ins


def check_table(obj, section, va, base, ins, actual):
    table = obj.get_section_by_name(".rodata" + section.name[5:])
    rs = relocs(obj, table)
    assert len(actual) == table.data_size == 16 and table.data() == bytes(16)
    for i in range(0, 16, 4):
        kind, sym, add = rs[i]
        assert kind == 2 and sym == section.name
        dest = va + add - i
        assert dest in ins and dest == base + struct.unpack_from("<i", actual, i)[0]
    return [hex(va + rs[i][2] - i) for i in range(0, 16, 4)]


def lane(label, provider, dispatch, ring, tree, table, last, stride):
    start, fde, call, extract = provider
    p = decode(start, body(start, fde))
    for site, dest in [(call, dispatch[0]), (extract, last[0])]:
        print(f"{site:#x}", p[site].bytes.hex(), p[site].mnemonic, p[site].op_str)
        assert p[site].mnemonic == "call" and p[site].operands[0].imm == dest
    assert p[call+45].op_str == f"rax, -0x{stride:x}"
    assert p[call+49].op_str == "rdx, [rax + 8]"
    print(label, f"provider={start:#x} calls={call:#x},{extract:#x} stride={stride}")
    entry = function("history6" + label + "17h")
    rs, _ = compare(*dispatch, entry, {52: (4, tree[0]), 75: (4, ring[0]),
                                       232: (2, 0x64bb250), 243: (9, 0x64df570)})
    assert "slice_index_fail" in rs[243][1]
    location(rs[232][1], 0x64bb250)
    search = rs[75][1]
    assert "VecDeque" in search and "partition_point" in search
    compare(*ring, search, {})
    span = rs[52][1]
    assert "find_leaf_edges_spanning_range" in span
    tr, ins = compare(*tree, span, {157: (2, table)})
    obj, section, _ = symbols[span]
    assert tr[157][1] == ".rodata" + section.name[5:]
    assert [i.op_str for i in ins.values() if i.mnemonic == "jmp"
            and i.operands[0].type == cs.CS_OP_REG] == ["r11", "r11"]
    data = read(table, 16, ".rodata")
    args = (obj, section, tree[0], table, ins)
    print(f"table {table:#x}", data.hex(), *check_table(*args, data))
    corrupt = bytearray(data)
    corrupt[0] ^= 1
    try:
        check_table(*args, corrupt)
    except AssertionError:
        print("PASS rejected corrupted jump displacement", hex(table))
    else:
        raise AssertionError("corruption accepted")
    wrapper = function("last_stake17h" if label == "stakes" else "last_jailed17h")
    symbol = relocs(*symbols[wrapper][:2])[1][1]
    assert "perform_next_back_checked" in symbol
    lr, _ = compare(*last, symbol, {30: (2, 0x64a3778), 36: (9, 0x64df830),
                                     70: (2, 0x64a3790), 76: (9, 0x64df830)})
    for off, va in [(30, 0x64a3778), (70, 0x64a3790)]:
        location(lr[off][1], va)
    assert "unwrap_failed" in lr[36][1] == lr[76][1]


relative = {}
for va, info, add in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()):
    if va in (0x64bb250, 0x64a3778, 0x64a3790, 0x64df830, 0x64df570):
        assert info == 8 and va not in relative
        relative[va] = add
for slot, dest in [(0x64df830, 0x1680c10), (0x64df570, 0x16817e0)]:
    assert relative[slot] == dest
    print(f"GOT {slot:#x} -> {dest:#x}")
symbols = {}
with tempfile.TemporaryDirectory(dir="work") as tmp:
    build(Path(tmp))
lane("stakes", (0x595e5c0, 0xfbaa60, 0x595e796, 0x595e7d7),
     (0x4dce480, 0xf228c8), (0x57f35c0, 0xf96a9c), (0x4d391b0, 0xf17004),
     0x912fe4, (0x51f5620, 0x1330d9c), 64)
lane("jailed", (0x595c3a0, 0xfba9e8, 0x595c57f, 0x595c5c0),
     (0x4dce7b0, 0xf22948), (0x57f2b50, 0xf9694c), (0x4d38fd0, 0xf16fcc),
     0x912fd4, (0x51f5470, 0x1330d74), 32)

# Optional snapshot only. Future registrations must not invalidate the proof.
if "--snapshot" in sys.argv:
    windows = json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())["windows"]
    spans = {(r["start"], r["end"]) for r in windows if r["target"] == "node115"}
    with (P.parent/"RE-008-node115-consensus-mapped-inventory/inventory.tsv").open() as f:
        mapped = {(int(r["start_va"], 16), int(r["end_va"], 16))
                  for r in csv.DictReader(f, delimiter="\t")}
    print("mapped", len(mapped), "exact spans in any component", len(mapped & spans),
          "absent", len(mapped - spans), "absent bytes", sum(b-a for a, b in mapped-spans))
    candidates = {0x4dce480, 0x57f35c0, 0x4d391b0, 0x4dce7b0, 0x57f2b50, 0x4d38fd0}
    for a in sorted(candidates):
        n = 247 if a in (0x4dce480, 0x4dce7b0) else 234 if a >= 0x5700000 else 472
        print(hex(a), "mapped", (a, a+n) in mapped, "overlapping windows",
              sum(lo < a+n and a < hi for lo, hi in spans))
    for r in windows:
        if r["start"] in (0x1680c10, 0x16817e0, 0x595e5c0, 0x595c3a0, 0x51f5470, 0x51f5620):
            assert digest(read(r["start"], r["end"]-r["start"], ".text")) == r["target_body_sha256"]
            print(hex(r["start"]), r["id"], r["label"][:80])
