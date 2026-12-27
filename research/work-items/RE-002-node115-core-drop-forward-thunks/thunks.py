"""Register node 115 drop_in_place forwarding thunks (jmp rel32, 5 bytes) against a rustc 1.95.0 compiled thunk.

build OBJECT   extract the compiled drop_in_place::<Wrapper> thunk from the object made by build.sh and select the node thunks
verify         recheck bodies.bin, records.json and the window shard against the authenticated node
A node thunk is selected only when (1) it is a whole uncompared FDE candidate listed in CANDIDATES, (2) its jmp lands on the start of a
registered window whose label names drop glue, and (3) an R_X86_64_RELATIVE slot holds its address and the two following words read as a
vtable size and alignment (no relocation, alignment a power of two up to 4096, size a multiple of it).
"""
import hashlib, io, json, struct, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.append(str(ROOT / "tools"))
from packet_files import packet_row  # noqa: E402
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = "research/byte-windows/dep-rust-core-drop-forward-thunks.json"
CANDIDATES = [0x154D210, 0x154D270, 0x2428CF0, 0x29EF5E0, 0x29F2ED0, 0x2AB0990, 0x2C84900, 0x2DEB7D0, 0x2DF6920, 0x36CDAB0,
              0x36CE800, 0x36CF4D0, 0x36E10A0, 0x38EAE70, 0x3CED880, 0x3CEE2F0, 0x3CF04E0, 0x3CF20E0, 0x3D139B0, 0x3D144E0,
              0x3D16210, 0x4230C60, 0x44DDD40, 0x44DE9B0, 0x46E92B0, 0x46E9AA0, 0x56222E0, 0x5640C90, 0x5643C60, 0x59458B0]
DROP_WORDS = ("drop_in_place", "Drop", "drop")
sha = lambda b: hashlib.sha256(b).hexdigest()


class Node:
    def __init__(self):
        data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        assert sha(data) == TARGET
        self.data, elf = data, ELFFile(io.BytesIO(data))
        t = elf.get_section_by_name(".text")
        self.base, self.text = t["sh_addr"], data[t["sh_offset"]:t["sh_offset"] + t["sh_size"]]
        self.segs = [(s["p_vaddr"], s["p_filesz"], s["p_offset"]) for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
        self.slots, self.relocated = {}, set()
        for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
            self.relocated.add(r["r_offset"])
            if r["r_info_type"] == 8:
                self.slots.setdefault(r["r_addend"], []).append(r["r_offset"])

    def code(self, a, n):
        return self.text[a - self.base:a - self.base + n]

    def word(self, va):
        for v, size, off in self.segs:
            if v <= va and va + 8 <= v + size:
                return struct.unpack("<Q", self.data[off + va - v:off + va - v + 8])[0]
        raise KeyError(hex(va))


def windows():
    reg = json.loads((ROOT / "research/byte-windows.json").read_text())
    out = {}
    for p in ["research/byte-windows.json"] + reg["shards"]:
        if p == SHARD:
            continue
        for w in json.loads((ROOT / p).read_text()).get("windows", []):
            if w.get("target") == "node115":
                out[w["start"]] = w
    return out


def examine(n, ws, a):
    body = n.code(a, 5)
    if body[0] != 0xE9:
        return None, "not a jmp rel32"
    dest = a + 5 + struct.unpack("<i", body[1:])[0]
    w = ws.get(dest)
    if w is None or not any(k in w["label"] for k in DROP_WORDS):
        return None, f"jmp target {hex(dest)} is not a registered drop-glue window"
    tables = []
    for s in n.slots.get(a, []):
        size, align = n.word(s + 8), n.word(s + 16)
        if s + 8 not in n.relocated and s + 16 not in n.relocated and 0 < align <= 4096 and align & (align - 1) == 0 and size % align == 0:
            tables.append(dict(slot=s, size=size, align=align))
    if not tables:
        return None, "no vtable drop slot holds it"
    return dict(start=a, end=a + 5, dest=dest, dest_id=w["id"], dest_label=w["label"], component=w.get("component"), vtables=tables), None


def build(obj):
    elf = ELFFile(open(obj, "rb"))
    (s,) = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
            if s["st_info"]["type"] == "STT_FUNC" and "drop_in_place$LT$th..Wrapper$GT$" in s.name]
    sec = elf.get_section(s["st_shndx"])
    body = sec.data()[s["st_value"]:s["st_value"] + s["st_size"]]
    rela = elf.get_section_by_name(".rela" + sec.name)
    symtab = elf.get_section(rela["sh_link"])
    relocs = [dict(offset=r["r_offset"] - s["st_value"], width=4, kind=r["r_info_type"], addend=r["r_addend"],
                   symbol=symtab.get_symbol(r["r_info_sym"]).name or elf.get_section(symtab.get_symbol(r["r_info_sym"])["st_shndx"]).name)
              for r in rela.iter_relocations()]
    assert len(body) == 5 and body[0] == 0xE9 and [(x["offset"], x["kind"]) for x in relocs] == [(1, 4)], (body, relocs)
    assert "drop_in_place$LT$th..Inner$GT$" in relocs[0]["symbol"]
    (HERE / "bodies.bin").write_bytes(body)
    n, ws = Node(), windows()
    records, rejected = [], []
    for a in CANDIDATES:
        rec, why = examine(n, ws, a)
        if rec is None:
            rejected.append(dict(start=a, reason=why))
            continue
        rec.update(harness_symbol=s.name, source_offset=0, source_body_sha256=sha(body), target_body_sha256=sha(n.code(a, 5)), relocations=relocs)
        records.append(rec)
    (HERE / "records.json").write_text(json.dumps(dict(target_sha256=TARGET, bodies_sha256=sha(body), records=records, rejected=rejected), indent=1) + chr(10))


def verify():
    n, ws = Node(), windows()
    body = (HERE / "bodies.bin").read_bytes()
    top = json.loads((HERE / "records.json").read_text())
    assert top["target_sha256"] == TARGET and top["bodies_sha256"] == sha(body)
    shard = {w["start"]: w for w in json.loads((ROOT / SHARD).read_text())["windows"]}
    assert sorted(shard) == [r["start"] for r in top["records"]]
    for i, r in enumerate(top["records"]):
        rec, why = examine(n, ws, r["start"])
        assert rec is not None and rec["dest"] == r["dest"] and rec["vtables"] == r["vtables"], (hex(r["start"]), why)
        t = n.code(r["start"], 5)
        assert t[0] == body[0] and sha(t) == r["target_body_sha256"]
        w = packet_row(shard[r["start"]], HERE.name)  # as this packet registered it
        assert w["end"] == r["end"] and w["source"]["body_sha256"] == sha(body) and w["relocations"]["pointer"] == ["records", i, "relocations"]
        v = r["vtables"][0]
        start, dest, dest_id, slot, size, align = r["start"], r["dest"], r["dest_id"], v["slot"], v["size"], v["align"]
        print(f"0x{start:x} jmp 0x{dest:x} ({dest_id}); vtable slot 0x{slot:x} size {size} align {align}")
    for x in top["rejected"]:
        rec, why = examine(n, ws, x["start"])
        assert rec is None and why == x["reason"], hex(x["start"])
        start = x["start"]
        print(f"0x{start:x} rejected: {why}")
    print(len(top["records"]), "windows,", 5 * len(top["records"]), "bytes, relocation-qualified;", len(top["rejected"]), "candidates rejected")


if __name__ == "__main__":
    build(sys.argv[2]) if sys.argv[1:2] == ["build"] else verify()
