"""RE-008 #3926. Static block summary comparison for Linux x86-64 #115."""
import hashlib
import json
import io
from pathlib import Path
import struct
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile
from flow import paths

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-008-node115-listener-certificates"))
import compare as cert

VA, END = 0x4e2bbb0, 0x4e2c157
EDGES = [
    ("digest", 0x57e8d40, "3map6digest17"),
    ("keys", 0x5acc370, "SpecFromIterNested"),
    ("keys", 0x5acc370, "SpecFromIterNested"),
    ("rounds", 0x5ba6950, "SpecFromIterNested"),
    ("build", 0x4dbffc0, "3map5build17"),
    ("free", 0x64df4a0, "_rjem_sdallocx"),
    ("resume", 0x63f0a50, "_Unwind_Resume"),
]


def sha(b):
    return hashlib.sha256(b).hexdigest()


def decode(b, start=0):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = {i.address: i for i in md.disasm(b, start)}
    assert sum(i.size for i in ins.values()) == len(b)
    return ins


def analyze(body, va=0, relocations=None):
    code = decode(body, va)
    calls = [i for i in code.values() if i.mnemonic == "call"]
    roles, syms = {}, {}
    print("body", hex(va), len(body), sha(body), len(code), "instructions")
    for i, (role, dest, stem) in zip(calls, EDGES, strict=True):
        roles[i.address] = role
        indirect = role == "free"
        assert i.bytes[:-4] == (b"\xff\x15" if indirect else b"\xe8")
        pos = i.address + i.size - 4 - va
        if relocations is None:
            assert cert.destination(body, va, pos) == dest
            print(hex(i.address), i.bytes.hex(), role, hex(dest))
        else:
            sym, kind, addend = relocations[pos]
            assert stem in sym and kind == (9 if indirect else 4) and addend == -4
            assert syms.setdefault(role, sym) == sym and i.bytes[-4:] == bytes(4)
            print(hex(pos), kind, addend, role, sym)
    if relocations is not None:
        assert len(relocations) == len(calls) and syms["keys"] != syms["rounds"]
    return paths(code, roles)


def helper(obj, sym):
    sec = obj.get_section(sym["st_shndx"])
    assert sec.name == ".text."+sym.name and sym["st_value"] == 0 and sec.data_size == sym["st_size"]
    return sec.data(), [(r["r_offset"], r["r_info_type"], r["r_addend"], label)
                        for r, label in cert.relocations(obj, sec)]


def nested(parts, read, idx):
    keys = json.loads((HERE.parent / "RE-008-node115-consensus-identity-batch-14/records.json").read_text(encoding="utf-8"))["records"][0]
    build = json.loads((HERE.parent / "RE-008-node115-tc-projection/census.json").read_text(encoding="utf-8"))["records"][1]
    rows = [(s["destination"], stem) for s, stem in zip(
        keys["sites"], ["10next_large", "handle_error", "_rjem_malloc", "10next_large",
                        "do_reserve_and_handle", "handle_error", "_rjem_sdallocx", "_Unwind_Resume"], strict=True)]
    maps = [(int(r["endpoint"], 16), stem) for r, stem in zip(
        build["relocations"], ["dedup_by", "BTreeMap", "shrink_to", "insertion_sort_shift_left",
                               "driftsort_main", "_rjem_sdallocx", "_Unwind_Resume"], strict=True)]
    for role, addr, ref, sites in [("keys", 0x5acc370, keys, rows), ("build", 0x4dbffc0, build, maps)]:
        b, rels = parts[role]
        assert ref["start"] == addr and idx[addr]["end"] == addr + len(b) == ref["end"]
        assert sha(b) == ref["source_body_sha256"]
        linked = bytearray(b)
        for (off, kind, add, sym), expected, (dst, stem) in zip(rels, ref["relocations"], sites, strict=True):
            assert (off, kind, add) == (expected["offset"], expected["type"], -4)
            assert stem in sym and b[off:off+4] == bytes(4)
            struct.pack_into("<i", linked, off, dst-addr-off-4)
            print(role, hex(off), kind, add, sym, hex(dst))
        assert linked == read(addr, len(b))
        print("placed", hex(addr), len(b), sha(b), sha(linked))


def extract(folder):
    funcs = {}
    for p in folder.glob("node.node.*.o"):
        obj = ELFFile(io.BytesIO(p.read_bytes()))
        for s in obj.get_section_by_name(".symtab").iter_symbols():
            if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]:
                funcs[s.name] = obj, s
    name, = [n for n in funcs if "3map7concise17" in n]
    obj, sym = funcs[name]
    sec = obj.get_section(sym["st_shndx"])
    assert sec.name == ".text."+name and sym["st_value"] == 0 and sec.data_size == sym["st_size"]
    rel = {r["r_offset"]: (label, r["r_info_type"], r["r_addend"])
           for r, label in cert.relocations(obj, sec)}
    sizes = {label: funcs[label.removeprefix(".text.")][1]["st_size"]
             for label, kind, _ in rel.values() if kind == 4 and label != "_Unwind_Resume"}
    parts = {role: helper(*funcs[label.removeprefix(".text.")])
             for (role, _, _), (_, (label, _, _)) in zip(EDGES, sorted(rel.items()), strict=True)
             if role in ("keys", "build", "rounds")}
    return name, sec.data(), rel, sizes, parts


def compare(a, b):
    assert len(a) == len(b) == 30
    diffs = set()
    for (p, calls, out), (q, other, model) in zip(a, b):
        assert p == q and calls == other and out.keys() == model.keys()
        diffs.update(i for i in out if out[i] != model[i])
    return sorted(diffs)


def run(folder):
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert sha(data) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    print("Linux x86-64 #115", sha(data))
    elf = ELFFile(io.BytesIO(data))
    idx = {r["start"]: r for r in cert.fde_extents.eh_frame_records(data)[1]}

    def read(a, n):
        off, = elf.address_offsets(a, n)
        return data[off:off+n]

    assert idx[VA]["end"] == END
    print(idx[VA])
    rel = {a: val for a, info, val in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if info == 8}
    assert rel[0x64eb2f0] == VA and rel[0x64df4a0] == 0x635de30
    for a, pc in [(0x57e7f20, 0x57e8246), (0x57e82e0, 0x57e8325), (0x57e8870, 0x57e8887)]:
        site = decode(read(a, idx[a]["end"]-a), a)[pc]
        assert site.bytes == b"\xff\x15" + struct.pack("<i", 0x64eb2f0-pc-6)
        print("caller", hex(a), hex(pc), site.bytes.hex(), "slot 0x64eb2f0")
    ref = analyze(read(VA, END-VA), VA)
    name, body, rows, sizes, parts = extract(folder/"first")
    assert (name, body, rows, sizes, parts) == extract(folder/"second")
    print("two builds", name, sizes)
    assert len(body) == 1500 != END-VA
    model = analyze(body, relocations=rows)
    assert not compare(ref, model) and "inactive" not in repr(ref)
    assert [len(calls) for _, calls, _ in ref].count(2) == 5
    # INC sets ZF on wrap. The final CMOVNE supplies MAX in that case.
    for _, _, out in ref:
        op, flags, selected, fallback = out[176][1]
        assert op == "cmovne" and flags == selected and selected[:2] == ("inc", 8)
        assert fallback == (1 << 64)-1 and out[180] == ("part", out[176][1], 4)
    for before in (0, fallback-1, fallback):
        after = ((before+1) & fallback) or fallback
        assert after == min(before+1, fallback)
        print("successor", before, after)
    nested(parts, read, idx)
    # The output specialization of the second iterator differs from the keys collector.
    ins = decode(parts["rounds"][0])
    assert any(i.mnemonic == "lea" and i.op_str == "rdx, [rax + 0x68]" for i in ins.values())
    assert any(i.mnemonic == "mov" and i.op_str == "r8d, 0x20" for i in ins.values())
    print("round collector", len(parts["rounds"][0]), "target", idx[0x5ba6950]["end"]-0x5ba6950)
    for count in (2, 4):
        _, calls, out = next(p for p in ref if len(p[1]) == count)
        print("sample", [role for role, _ in calls], "defined bytes", len(out)*4)
        for offset in (0, 24, 40, 48, 56, 64, 96, 128, 136, 144, 160, 168, 176, 184, 216, 228):
            if offset in out:
                print(hex(offset), out[offset])
    print("PASS normal path flows", len(ref), sha(repr(ref).encode()))
    # Corrupt the TC high-QC-round source in a private copy of the target.
    bad = bytearray(read(VA, END-VA))
    pos = 0x4e2bf45 - VA
    assert bad[pos:pos+4].hex() == "4d8b6648"
    bad[pos+3] = 0x50
    altered = analyze(bytes(bad), VA)
    assert compare(altered, model) == [136, 140]
    assert sum(a != b for a, b in zip(ref, altered)) == 25
    print("TC source +0x48 to +0x50 changes output +0x88 on 25 paths")
    for mode in ("parent", "wrap"):
        _, control, sites, _, _ = extract(folder/mode)
        delta = compare(ref, analyze(control, relocations=sites))
        assert delta == {"parent": [56, 60], "wrap": [176, 180]}[mode]
        print(mode, delta)


if __name__ == "__main__":
    if not __debug__:
        sys.exit("assertions required")
    run(Path(sys.argv[1]))
