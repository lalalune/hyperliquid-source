"""Register node 115 drop_in_place thunks that add a field offset and tail-jump (add rdi,imm8; jmp rel32, 9 bytes).

build OBJECT   extract the compiled drop_in_place::<At8> and ::<At16> thunks from the object made by build.sh and select the node thunks
verify         recheck bodies.bin, records.json and the window shard against the authenticated node
A node thunk is selected only when (1) it is listed in CANDIDATES and its first five bytes equal one compiled body, (2) its jmp lands on
the start of a registered window whose label names drop glue, and (3) an R_X86_64_RELATIVE slot holds its address and the two following
words read as a vtable size and alignment. The checks are those of RE-002-node115-core-drop-forward-thunks.
"""
import hashlib, json, struct, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-002-node115-core-drop-forward-thunks"))
import thunks as base
sys.path.append(str(HERE.parents[2] / "tools"))
from packet_files import packet_row

TARGET = base.TARGET
SHARD = "research/byte-windows/dep-rust-core-drop-offset-thunks.json"
CANDIDATES = [0x3D908A0, 0x3D95580, 0x5B0C560]
SIZE = 9
REPORT = str((HERE / "records.json").relative_to(ROOT))
NAMES = ("drop_in_place$LT$off..At8$GT$", "drop_in_place$LT$off..At16$GT$")
sha = base.sha


def windows():
    reg = json.loads((ROOT / "research/byte-windows.json").read_text())
    out = {}
    for p in ["research/byte-windows.json"] + reg["shards"]:
        if p != SHARD:
            for w in json.loads((ROOT / p).read_text()).get("windows", []):
                if w.get("target") == "node115":
                    out[w["start"]] = w
    return out


def examine(n, ws, bodies, a):
    code = n.code(a, SIZE)
    offsets = [i for i in range(0, len(bodies), SIZE) if bodies[i:i + 5] == code[:5]]
    if len(offsets) != 1:
        return None, "first five bytes match no compiled body"
    dest = a + SIZE + struct.unpack("<i", code[5:])[0]
    w = ws.get(dest)
    if w is None or not any(k in w["label"] for k in base.DROP_WORDS):
        return None, "jmp target is not a registered drop-glue window"
    tables = []
    for s in n.slots.get(a, []):
        size, align = n.word(s + 8), n.word(s + 16)
        if s + 8 not in n.relocated and s + 16 not in n.relocated and 0 < align <= 4096 and align & (align - 1) == 0 and size % align == 0:
            tables.append(dict(slot=s, size=size, align=align))
    if not tables:
        return None, "no vtable drop slot holds it"
    return dict(start=a, end=a + SIZE, source_offset=offsets[0], dest=dest, dest_id=w["id"], dest_label=w["label"],
                component=w.get("component"), vtables=tables), None


def build(obj):
    elf = ELFFile(open(obj, "rb"))
    bodies, relocs = bytearray(), None
    for name in NAMES:
        (s,) = [s for s in elf.get_section_by_name(".symtab").iter_symbols() if s["st_info"]["type"] == "STT_FUNC" and name in s.name]
        sec = elf.get_section(s["st_shndx"])
        code = sec.data()[s["st_value"]:s["st_value"] + s["st_size"]]
        rela = elf.get_section_by_name(".rela" + sec.name)
        symtab = elf.get_section(rela["sh_link"])
        rs = [dict(offset=r["r_offset"] - s["st_value"], width=4, kind=r["r_info_type"], addend=r["r_addend"],
                   symbol=elf.get_section(symtab.get_symbol(r["r_info_sym"])["st_shndx"]).name) for r in rela.iter_relocations()]
        assert len(code) == SIZE and [(x["offset"], x["kind"]) for x in rs] == [(5, 4)], (code, rs)
        assert "drop_in_place$LT$off..Inner$GT$" in rs[0]["symbol"]
        bodies += code
        relocs = rs
    bodies = bytes(bodies)
    (HERE / "bodies.bin").write_bytes(bodies)
    n, ws = base.Node(), windows()
    records, rejected = [], []
    for a in CANDIDATES:
        rec, why = examine(n, ws, bodies, a)
        if rec is None:
            rejected.append(dict(start=a, reason=why))
            continue
        o = rec["source_offset"]
        rec.update(source_body_sha256=sha(bodies[o:o + SIZE]), target_body_sha256=sha(n.code(a, SIZE)), relocations=relocs)
        records.append(rec)
    (HERE / "records.json").write_text(json.dumps(dict(target_sha256=TARGET, bodies_sha256=sha(bodies), records=records, rejected=rejected), indent=1) + chr(10))


def verify():
    n, ws = base.Node(), windows()
    bodies = (HERE / "bodies.bin").read_bytes()
    top = json.loads((HERE / "records.json").read_text())
    assert top["target_sha256"] == TARGET and top["bodies_sha256"] == sha(bodies)
    shard = {w["start"]: w for w in json.loads((ROOT / SHARD).read_text())["windows"]}
    assert sorted(shard) == [r["start"] for r in top["records"]]
    for i, r in enumerate(top["records"]):
        rec, why = examine(n, ws, bodies, r["start"])
        assert rec is not None and rec["dest"] == r["dest"] and rec["vtables"] == r["vtables"], (hex(r["start"]), why)
        o = r["source_offset"]
        t = n.code(r["start"], SIZE)
        assert rec["source_offset"] == o and t[:5] == bodies[o:o + 5] and sha(t) == r["target_body_sha256"]
        w = packet_row(shard[r["start"]], HERE.name)  # later packets filled the jump operand
        assert w["end"] == r["end"] and w["source"]["offset"] == o and w["source"]["body_sha256"] == sha(bodies[o:o + SIZE])
        assert w["relocations"]["pointer"] == ["records", i, "relocations"]
        v = r["vtables"][0]
        start, dest, dest_id, slot, size, align = r["start"], r["dest"], r["dest_id"], v["slot"], v["size"], v["align"]
        print(f"0x{start:x} add rdi,{t[3]}; jmp 0x{dest:x} ({dest_id}); vtable slot 0x{slot:x} size {size} align {align}; non-relocation 5/5")
    for x in top["rejected"]:
        rec, why = examine(n, ws, bodies, x["start"])
        if rec is not None:
            # Its callee has been named as drop glue since, and another packet registered the thunk.
            assert x["reason"] == "jmp target is not a registered drop-glue window"
            assert ws[x["start"]]["end"] == x["start"] + SIZE and ws[x["start"]]["evidence"] != REPORT
        else:
            assert why == x["reason"]
        print(hex(x["start"]), "rejected:", x["reason"])
    print(len(top["records"]), "windows,", SIZE * len(top["records"]), "bytes, relocation-qualified;", len(top["rejected"]), "rejected")


if __name__ == "__main__":
    build(sys.argv[2]) if sys.argv[1:2] == ["build"] else verify()
