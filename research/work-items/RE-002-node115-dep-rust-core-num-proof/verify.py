"""Static RE-002 replay. Run from the checkout root."""
import csv
import hashlib
import io
import json
import re
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo, FDE
from elftools.dwarf.structs import DWARFStructs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("run without -O")

P = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REV = "59807616e1fa2540724bfbac14d7976d7e4a3860"
STARTS = (0x1584db0, 0x1629bf0, 0x5615b10, 0x5c4d2b9, 0x5ccd5c0)
NODE = Path("artifacts/node/115/hl-node")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    return json.loads(Path(path).read_bytes())


def provenance(elf):
    inv = read(P.parent / "RE-002-node115-vendor-inventory/inventory.json")
    prov = read(P.parent / "RE-002-build-provenance/provenance-115.json")
    assert inv["target"]["sha256"] == prov["sha256"] == SHA
    assert REV in [r["value"] for r in prov["facts"]]
    assert not any(r["directory"] in ("core", "rust-core")
                   for r in inv["vendored"] + inv["forks"])
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    assert REV in version and "host: x86_64-unknown-linux-gnu" in version
    assert version.splitlines()[0].replace("rustc ", "rustc version ").encode() in elf.get_section_by_name(".comment").data()
    print("RE-002 #3929 node115", SHA, "pyelftools", elftools.__version__, "capstone", cs.__version__)
    print(version.strip())
    print("inventory", len(inv["vendored"]), len(inv["forks"]), "no core/rust-core directory")


def build(tmp):
    base = ["rustc", "+1.95.0", "-O", str(P / "probe.rs")]
    plain = tmp / "plain.o"
    subprocess.run(base + ["--emit=obj", "-o", plain], check=True)
    obj = ELFFile(io.BytesIO(plain.read_bytes()))
    raw = obj.get_section_by_name(".text.render").data()
    assert len(raw) == 43 and raw[-6:-4] == b"\xff\x25"
    rel = obj.get_section_by_name(".rela.text.render")
    got, = [r for r in rel.iter_relocations() if r["r_info_type"] == 9]
    symbol = obj.get_section(rel["sh_link"]).get_symbol(got["r_info_sym"])
    assert got["r_offset"] == 39 and symbol.name.endswith("9Formatter9write_str")
    print("plain -O rejected", symbol.name, len(raw), raw.hex())
    subprocess.run(base + ["-Clto=thin", "-Ccodegen-units=1", "-Csave-temps",
                           "--out-dir", tmp], check=True)
    path, = tmp.glob("probe.probe.*rcgu.o")
    return ELFFile(io.BytesIO(path.read_bytes()))


def relocations(obj, sec):
    rel = obj.get_section_by_name(".rela" + sec.name)
    assert obj.get_section(rel["sh_info"]).name == sec.name
    syms = obj.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        assert r["r_info_type"] == 2 and sym["st_value"] == 0
        yield r["r_offset"], r["r_addend"], obj.get_section(sym["st_shndx"])


def pc32(data, base, refs, addresses):
    result = bytearray(data)
    for (offset, addend, _), address in zip(refs, addresses, strict=True):
        struct.pack_into("<i", result, offset, address + addend - (base + offset))
    return bytes(result)


def require_equal(expected, actual):
    if expected != actual:
        raise ValueError("byte difference")


def reject(expected, actual, pos):
    corrupt = bytearray(actual)
    corrupt[pos] ^= 1
    try:
        require_equal(expected, corrupt)
    except ValueError:
        return
    raise AssertionError("corruption accepted")


def layouts(obj, ro):
    code = obj.get_section_by_name(".text.render")
    refs = list(relocations(obj, code))
    assert [(o, a) for o, a, _ in refs] == [(9, -4), (20, -4)]
    lengths, offsets = [s for _, _, s in refs]
    entries = list(relocations(obj, offsets))
    assert [(o, a) for o, a, _ in entries] == [(4*i, 4*i) for i in range(5)]
    names = [s.data() for _, _, s in entries]
    assert struct.unpack("<5Q", lengths.data()) == tuple(map(len, names))
    assert offsets.data() == bytes(20)
    print("thin", code.data().hex(), "names", *[n.decode() for n in names])
    data, start = ro.data(), ro["sh_addr"]
    # Placement from data alone, independent of both target LEA operands.
    zero = 0x459e38
    require_equal(names[4], data[zero-start:zero-start+len(names[4])])
    for m in re.finditer(re.escape(lengths.data()), data):
        pos = data.rfind(b"".join(names[:4]), 0, m.start())
        assert pos >= 0
        strings = [start + pos + sum(map(len, names[:i])) for i in range(4)] + [zero]
        tables = [start + m.start(), start + m.end()]
        packed = pc32(offsets.data(), tables[1], entries, strings)
        observed = data[m.end():m.end()+20]
        require_equal(packed, observed)
        reject(packed, observed, 12)
        print("tables", *map(hex, tables), "strings", *map(hex, strings), "relative", packed.hex())
        yield code.data(), refs, tables


def frames(elf):
    eh = elf.get_section_by_name(".eh_frame")
    info = CallFrameInfo(io.BytesIO(eh.data()), eh.data_size, eh["sh_addr"],
                         DWARFStructs(True, 32, 8), for_eh_frame=True)
    result = {}
    with open("work/index/node-115-fde.tsv") as f:
        for row in csv.DictReader(f, delimiter="\t"):
            va = int(row["start_va"], 16)
            if va in STARTS:
                loc = int(row["fde_va"], 16)
                entry = info._parse_entry_at(loc - eh["sh_addr"])
                assert isinstance(entry, FDE) and entry["initial_location"] == va
                assert entry["address_range"] == int(row["size"]) == 47
                assert int(row["end_va"], 16) == va + 47 and va not in result
                result[va] = loc
    return result


def replay(elf, obj):
    data = list(layouts(obj, elf.get_section_by_name(".rodata")))
    assert len(data) == 5
    fdes = frames(elf)
    prior = P.parent / "RE-002-node115-sysroot-residual-census"
    old = {r["start"]: r for r in read(prior / "census.json")["records"] if r["start"] in STARTS}
    bodies = (prior / "bodies.bin").read_bytes()
    base = "b7afab26968638c5f50e58fd5f8796fe725a398a"
    catalogue = subprocess.check_output(["git", "show", base + ":research/catalogue/byte-coverage.json"])
    rows = {w["start"]: w for w in json.loads(catalogue)["windows"]
            if w["start"] in STARTS}
    text = elf.get_section_by_name(".text")
    buf = text.data()
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    dis.detail = True
    output = bytearray()
    for va, (raw, refs, tables) in zip(STARTS, data, strict=True):
        off = va - text["sh_addr"]
        assert 0 <= off <= len(buf)-47
        target = buf[off:off+47]
        row = rows[va]
        assert digest(target) == row["target_body_sha256"]
        if va != STARTS[-1]:
            rec = old[va]
            i = rec["source_offset"]
            assert raw == bodies[i:i+47] and digest(raw) == rec["source_body_sha256"]
            assert rec["link_outcomes"] == {"data-equal": 2}
            diff = [i for i, (x, y) in enumerate(zip(raw, target, strict=True)) if x != y]
            assert diff == row["raw_difference_offsets"] == [9,10,11,12,20,21,22,23]
        else:
            assert row["raw_equal"]
        linked = pc32(raw, va, refs, tables)
        require_equal(linked, target)
        reject(linked, target, 9)
        reject(linked, target, 41)
        ins = list(dis.disasm(target, va))
        assert sum(i.size for i in ins) == 47
        assert [i.mnemonic for i in ins] == "mov movzx lea mov lea movsxd add mov mov mov mov jmp".split()
        assert ins[-1].op_str == "rcx" and ins[-3].operands[1].mem.disp == 24
        assert [i.address + i.size + i.disp for i in ins if i.mnemonic == "lea"
                and i.operands[1].mem.base == cs.x86.X86_REG_RIP] == tables
        print(row["id"], "FDE", hex(fdes[va]), "prior", row["raw_equal_bytes"], "linked", linked.hex())
        if va != STARTS[-1]:
            output.extend(linked)
    assert output == bytes.fromhex((P / "linked.hex").read_text())
    print("4 candidates 156 -> 188/188 sha256", digest(output), "1 exact control 47/47")
    print("rejected 5 each: altered relative string entry, LEA displacement, vtable slot")


with NODE.open("rb") as stream, tempfile.TemporaryDirectory(dir="work") as tmp:
    assert hashlib.file_digest(stream, "sha256").hexdigest() == SHA
    node = ELFFile(stream)
    provenance(node)
    replay(node, build(Path(tmp)))
