"""RE-002 #3929. Run from checkout root with Python 3, without -O."""
import csv
import hashlib
import json
import struct
import subprocess
import tempfile
from io import BytesIO
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("requires assertions")

ROOT = Path("research/work-items")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DISPLAY, WRAPPER, DEBUG = 0x1456ae0, 0x1457050, 0x14566a0
WRITE = "_RNvNtCsgEmfK2I1SDS_4core3fmt5write"
digest = lambda b: hashlib.sha256(b).hexdigest()
image = Path("artifacts/node/115/hl-node").read_bytes()
assert digest(image) == SHA
elf = ELFFile(BytesIO(image))
print("RE-002 #115", SHA, "capstone", cs.__version__, "pyelftools", elftools.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(section, va, size):
    s = elf.get_section_by_name(section)
    i = va - s["sh_addr"]
    assert 0 <= i <= s["sh_size"] - size
    p = s["sh_offset"] + i
    return image[p:p+size]


with open("work/index/node-115-fde.tsv") as f:
    index = {int(r["start_va"], 16): r for r in csv.DictReader(f, delimiter="\t")
             if int(r["start_va"], 16) in (DISPLAY, WRAPPER, DEBUG, 0x1455e50, 0x1680500)}


def body(va):
    row = index[va]
    p = int(row["fde_va"], 16)
    length, delta, start, size = struct.unpack("<IIiI", read(".eh_frame", p, 16))
    cie = p + 4 - delta
    assert cie == int(row["cie_va"], 16)
    assert cie in (0xca6ed8, 0x103d604)
    # zR and zPLR CIEs encode initial_location as pcrel|sdata4.
    assert read(".eh_frame", cie, 17 if cie == 0xca6ed8 else 25)[-1] == 0x1b
    assert length >= 12 and start + p + 8 == va and size == int(row["size"])
    assert va + size == int(row["end_va"], 16)
    code = read(".text", va, size)
    print("FDE", hex(p), hex(va), size, digest(code))
    return code


def cfg(code, va):
    ins = {i.address: i for i in md.disasm(code, va)}
    queue, seen, edges = [va], set(), []
    while queue:
        pc = queue.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = ins[pc]
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.x86.X86_OP_IMM
            dst = i.operands[0].imm
            edges.append((hex(pc), hex(dst)))
            if va == WRAPPER:
                assert dst == DISPLAY
            else:
                queue.append(dst)
            if i.mnemonic == "jmp":
                continue
        if not i.group(cs.CS_GRP_RET):
            queue.append(pc + i.size)
    assert sum(ins[p].size for p in seen) == len(code)
    print("reachable", len(seen), "jumps", sorted(edges))


rela = {p: a for p, t, a in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
        if t == 8}
debug = body(DEBUG)
refs = {}
for i in md.disasm(debug, DEBUG):
    for op in i.operands:
        if op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP:
            refs[i.address] = i.address + i.size + op.mem.disp
helper, plain, got = (refs[p] for p in (0x14566e5, 0x14566f8, 0x1456704))
assert helper == 0x1455e50 and rela[got] == 0x1680500
dispatch = body(helper)
assert digest(body(rela[got])) == "1d04ea71bff68d24b04f11ccfc52b1341ef49aabea0b199d73e0c2f7edd43561"
prefix = elf.get_section_by_name(".rodata")["sh_addr"]
print("debug anchors", hex(helper), hex(plain), hex(got), "RELATIVE", hex(rela[got]))

inv = json.loads((ROOT / "RE-002-node115-vendor-inventory/inventory.json").read_text(encoding="utf-8"))
prov = json.loads((ROOT / "RE-002-build-provenance/provenance-115.json").read_text(encoding="utf-8"))
entry, = [r for r in inv["vendored"] if r["directory"] == "anyhow"]
fact, = [r for r in prov["facts"] if r["key"] == "crate.z_vendor_dir"
         and r["value"]["dir"] == "anyhow"]
assert entry["version_in_path"] is fact["value"]["version_in_path"] is None
assert not any(r["directory"] == "anyhow" for r in inv["forks"])
assert image.count(b"z_vendor/anyhow/") == fact["evidence"]["occurrences"] == 2
assert image.index(b"z_vendor/anyhow/") == int(fact["evidence"]["file_offset"], 16)
base = "/home/ubuntu/hl/code_Mainnet/z_vendor/anyhow"
locations = []
for file in entry["source_files"]:
    path = (base + "/" + file).encode()
    addr = image.index(path + b"\0")
    assert read(".rodata", addr, len(path)) == path
    for p, a in rela.items():
        if a == addr:
            n, line, col = struct.unpack("<QII", read(".data.rel.ro", p+8, 16))
            assert n == len(path)
            locations.append((file, line, col))
            print("Location", hex(p), file, line, col)
assert refs[0x145698d] == 0x63f7228 and refs[0x1456a45] == 0x63f7258
assert sorted(locations) == [("src/error.rs", 939, 14), ("src/fmt.rs", 54, 31),
                             ("src/fmt.rs", 60, 27)]


def symbol_bytes(obj, sym):
    start = sym["st_value"]
    return obj.get_section(sym["st_shndx"]).data()[start:start+sym["st_size"]]


def build(src, edition, flags):
    h = hashlib.sha256()
    for path in sorted((src / "src").rglob("*.rs")):
        h.update(str(path.relative_to(src)).encode() + b"\0" + hashlib.sha256(path.read_bytes()).digest())
    assert h.hexdigest() == {
        "2018": "ad6ea8d21253fdab5c63b9f702da6c21a9f257c3fbcbfef0b85ae9947b24a3b2",
        "2021": "d5b97464e43208b3ea65edbc5a52f57781415e086421bcce6b3e07fcf931ca9a",
    }[edition]
    print(src, "Rust tree", h.hexdigest())
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        lib = Path(tmp).resolve() / "lib.rlib"
        subprocess.run(["rustc", "+1.95.0", "--crate-name", "anyhow", "--crate-type", "rlib",
                        "--edition", edition, "--cfg", 'feature="std"', *flags, "-O",
                        "-Ccodegen-units=16", "--cap-lints=allow", "--remap-path-prefix",
                        f"{src}={base}", str(src/"src/lib.rs"), "-o", lib], check=True)
        subprocess.run(["ar", "x", lib], cwd=tmp, check=True)
        objects = [ELFFile(BytesIO(p.read_bytes())) for p in sorted(Path(tmp).glob("*.o"))]
    defs, coords = {}, set()
    for obj in objects:
        syms = obj.get_section_by_name(".symtab")
        for sym in syms.iter_symbols():
            if sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"]:
                defs[sym.name] = obj, sym
        for sec in obj.iter_sections():
            if not sec.name.startswith(".rela.data.rel.ro"):
                continue
            data = obj.get_section(sec["sh_info"]).data()
            for r in sec.iter_relocations():
                s = syms.get_symbol(r["r_info_sym"])
                pos = r["r_offset"]
                if r["r_info_type"] != 1 or not isinstance(s["st_shndx"], int) or pos+24 > len(data):
                    continue
                off = s["st_value"] + r["r_addend"]
                n, line, col = struct.unpack_from("<QII", data, pos+8)
                path = obj.get_section(s["st_shndx"]).data()[off:off+n]
                for file in entry["source_files"]:
                    if path == (base + "/" + file).encode():
                        coords.add((file, line, col))
    print("emitted", sorted(coords), "missing", sorted(set(locations)-coords))
    assert (set(locations) <= coords) == (edition == "2018")
    if edition == "2021":
        assert ("src/error.rs", 972, 14) in coords
    return defs


def compare(linked, target):
    if linked != target:
        raise ValueError("linked body mismatch")


def link(defs, name, va):
    obj, sym = defs[name]
    section = obj.get_section(sym["st_shndx"])
    raw = symbol_bytes(obj, sym)
    assert len(raw) == section["sh_size"]
    linked = bytearray(raw)
    reloc = obj.get_section_by_name(".rela" + section.name)
    fields = set()
    for r in reloc.iter_relocations():
        s = obj.get_section(reloc["sh_link"]).get_symbol(r["r_info_sym"])
        at, kind = r["r_offset"], r["r_info_type"]
        assert r["r_addend"] == -4 and raw[at:at+4] == bytes(4)
        if kind == 9:
            assert s.name == WRITE
            dest = got
        elif kind == 4:
            assert va == WRAPPER and s.name == display_name
            dest = DISPLAY
        elif kind == 2 and s.name.startswith(".Lanon"):
            data = symbol_bytes(obj, s)
            dest = {b"\xc0\0": plain, b"\x02: \xc0\0": prefix}[data]
            assert read(".rodata", dest, len(data)) == data
        else:
            assert kind == 2 and "core..fmt..Display" in s.name
            assert symbol_bytes(*defs[s.name]) == dispatch
            dest = helper
        struct.pack_into("<i", linked, at, dest + r["r_addend"] - (va + at))
        fields.update(range(at, at+4))
        print(hex(at), kind, s.name, hex(dest), linked[at:at+4].hex())
    target = body(va)
    cfg(target, va)
    diffs = {i for i, (x, y) in enumerate(zip(raw, target)) if x != y}
    print("raw", digest(raw), "equal", len(raw)-len(diffs), "/", len(target),
          "linked", digest(linked), "diffs", [i for i, (x, y) in enumerate(zip(linked, target)) if x != y])
    assert len(fields) == (36 if va == DISPLAY else 4) and diffs == fields
    compare(linked, target)
    if va == DISPLAY:
        damaged = bytearray(target)
        damaged[0x54] ^= 1
        try:
            compare(linked, damaged)
        except ValueError:
            pass
        else:
            raise AssertionError("accepted damaged input")
        assert 0x54 + va + 4 + struct.unpack_from("<i", damaged, 0x54)[0] == got + 1
        print("REJECT corrupted +0x54 GOT displacement, destination", hex(got+1))


print(subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True).strip())
for src, edition, flags in [
    ("src/node115-base/vendor/anyhow-1.0.86", "2018", ["--cfg", "std_backtrace"]),
    ("research/work-items/RE-015-node115-info-api-identity-batch-10/harness/vendor/anyhow-1.0.104",
     "2021", []),
]:
    symbols = build(Path(src), edition, flags)
    display_name, = [n for n in symbols if "ErrorImpl$GT$7display" in n]
    wrapper, = [n for n in symbols if "Display$u20$for$u20$anyhow..Error$GT$3fmt" in n]
    debug_name, = [n for n in symbols if "ErrorImpl$GT$5debug" in n]
    print("debug object size", len(symbol_bytes(*symbols[debug_name])), "target", len(debug))
    link(symbols, display_name, DISPLAY)
    link(symbols, wrapper, WRAPPER)
