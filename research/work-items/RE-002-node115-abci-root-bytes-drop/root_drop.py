"""Compare four uncompared 31-byte node 115 drop functions with the rustc 1.95.0 drop_in_place::<Root> of the packet harness.

build OUT   extract the body from OUT/release/deps/by-*.o made by build.sh
verify      recheck bodies.bin, records.json and the window shard against the authenticated node
"""
import hashlib, io, json, struct, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = "research/byte-windows/abci-root-bytes-drop.json"
STARTS = [0x23106A0, 0x24B52B0, 0x57E4080, 0x5B24640]
VISIT, DESCRIBE = 0x37BED40, 0x37BECE0
sha = lambda b: hashlib.sha256(b).hexdigest()


class Node:
    def __init__(self):
        data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        assert sha(data) == TARGET
        self.data, elf = data, ELFFile(io.BytesIO(data))
        t = elf.get_section_by_name(".text")
        self.base, self.text = t["sh_addr"], data[t["sh_offset"]:t["sh_offset"] + t["sh_size"]]
        self.segs = [(s["p_vaddr"], s["p_filesz"], s["p_offset"]) for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
        self.rel, self.slots = {}, {}
        for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
            if r["r_info_type"] == 8:
                self.rel[r["r_offset"]] = r["r_addend"]
                self.slots.setdefault(r["r_addend"], []).append(r["r_offset"])

    def word(self, va):
        if va in self.rel:
            return ("ptr", self.rel[va])
        for v, size, off in self.segs:
            if v <= va and va + 8 <= v + size:
                return ("int", struct.unpack("<Q", self.data[off + va - v:off + va - v + 8])[0])
        raise KeyError(hex(va))


def build(out):
    (obj,) = sorted(Path(out, "release/deps").glob("by-*.o"))[:1]
    elf = ELFFile(open(obj, "rb"))
    (s,) = [s for s in elf.get_section_by_name(".symtab").iter_symbols() if s["st_info"]["type"] == "STT_FUNC" and "drop_in_place$LT$by..Root$GT$" in s.name]
    sec = elf.get_section(s["st_shndx"])
    body = sec.data()[s["st_value"]:s["st_value"] + s["st_size"]]
    assert len(body) == 31 and elf.get_section_by_name(".rela" + sec.name) is None
    (HERE / "bodies.bin").write_bytes(body)
    n = Node()
    recs = [dict(start=a, end=a + 31, harness_symbol=s.name, source_offset=0, source_body_sha256=sha(body),
                 target_body_sha256=sha(n.text[a - n.base:a - n.base + 31]), relocations=[]) for a in STARTS]
    (HERE / "records.json").write_text(json.dumps(dict(target_sha256=TARGET, bodies_sha256=sha(body), records=recs), indent=1) + chr(10))


def verify():
    n = Node()
    body = (HERE / "bodies.bin").read_bytes()
    top = json.loads((HERE / "records.json").read_text())
    assert top["target_sha256"] == TARGET and top["bodies_sha256"] == sha(body)
    shard = {w["start"]: w for w in json.loads((ROOT / SHARD).read_text())["windows"]}
    assert sorted(shard) == STARTS == [r["start"] for r in top["records"]]
    for i, r in enumerate(top["records"]):
        a = r["start"]
        t = n.text[a - n.base:a - n.base + 31]
        assert t == body and sha(t) == r["target_body_sha256"] and r["relocations"] == []
        (slot,) = n.slots[a]
        table = [n.word(slot + 8 * k) for k in range(5)]
        assert table[:5] == [("ptr", a), ("int", 192), ("int", 8), ("ptr", VISIT), ("ptr", DESCRIBE)], table
        w = shard[a]
        assert w["end"] == a + 31 and w["source"]["body_sha256"] == sha(body) and w["target_body_sha256"] == sha(t)
        assert w["relocations"]["pointer"] == ["records", i, "relocations"]
        print(f"0x{a:x} 31 B raw-equal 31/31; vtable 0x{slot:x}: drop, size 192, align 8, 0x{VISIT:x}, 0x{DESCRIBE:x}")
    print(len(STARTS), "windows,", 31 * len(STARTS), "bytes, raw-equal, no relocations")


if __name__ == "__main__":
    build(sys.argv[2]) if sys.argv[1:2] == ["build"] else verify()
