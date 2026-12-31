"""RE-004 #3913. Preserve unequal extents and rebind both adjacent credit methods."""
from pathlib import Path
from hashlib import sha256
import io
import json
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import fees_credit_distribution_115 as target
from byte_progress import compare

WINDOW_PREFIX = "node115-fees-indexed-distribution-3c1ae50"
START, END = 0x3c1ae50, 0x3c1b378


def build_delta(records, bodies_sha, census_sha):
    r, = records
    assert (r["start"], r["end"]) == (START, END)
    path = HERE.relative_to(ROOT).as_posix()
    evidence, data = path + "/census.json", path + "/bodies.bin"
    row = dict(id=WINDOW_PREFIX, target="node115", component="fees",
               start=START, end=END, comparison_mode="extent-mismatch",
               label="Indexed fee distribution, primary and secondary splits",
               target_body_sha256=r["target_body_sha256"], evidence=evidence,
               source_kind="Rust 1.95.0 indexed ledger",
               boundary_basis="Full .eh_frame FDE versus full STT_FUNC",
               source=dict(path=data, encoding="binary", offset=0, length=r["source_bytes"],
                           body_sha256=r["source_body_sha256"]))
    return dict(windows=[row], evidence_sha256={data: bodies_sha, evidence: census_sha})


def digest(b):
    return sha256(b).hexdigest()


def extract(elf, method):
    syms = elf.get_section_by_name(".symtab")
    fn, = [s for s in syms.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"
           and method + "17h" in s.name]
    sec = elf.get_section(fn["st_shndx"])
    body = sec.data()
    assert fn["st_value"] == 0 and fn["st_size"] == len(body)
    fields = []
    for r in elf.get_section_by_name(".rela" + sec.name).iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        name = sym.name or elf.get_section(sym["st_shndx"]).name
        off = r["r_offset"]
        assert r["r_addend"] == -4 and body[off:off+4] == bytes(4)
        fields.append(dict(offset=off, width=4, kind=r["r_info_type"], addend=-4, symbol=name))
    return body, fields


def main():
    image = (ROOT / target.BINARY).read_bytes()
    print("node #115", target.check_digest(image))
    img = target.Image(image)
    fdes = target.Fdes(img)
    frame = fdes.range_of(START)
    assert frame["start"] == START and frame["end"] == END and frame["fde"] == 0xe513fc
    callers = list(target.callers(img, fdes, START))
    assert callers == [0x3c10000, 0x44896f0]
    for pc in (0x3c10bc9, 0x4489d83):
        assert img.read(pc, 5) == b"\xe8" + struct.pack("<i", START - pc - 5)
    objects = [(ROOT / f"work/fees-distribution/{n}/ledger.o").read_bytes() for n in "ab"]
    assert objects[0] == objects[1]
    elf = ELFFile(io.BytesIO(objects[0]))
    assert elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64"
    body, fields = extract(elf, "distribute")
    raw = img.read(START, END-START)
    assert len(body) != len(raw)
    print("two equal objects", digest(objects[0]))
    print("distribution", hex(START), "target", len(raw), "source", len(body), "extent mismatch")
    print("callers", [hex(a) for a in callers])
    dis = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    dis.detail = True
    calls = []
    for ins in dis.disasm(raw, START):
        if ins.mnemonic == "call":
            op, = ins.operands
            if op.type == capstone.x86.X86_OP_IMM:
                dest = op.imm
            else:
                assert op.mem.base == capstone.x86.X86_REG_RIP
                dest = ins.address + ins.size + op.mem.disp
                assert dest == target.HOOK_SLOT
            calls.append([hex(ins.address), hex(dest)])
    assert ins.address + ins.size == END
    print("target calls", calls)
    record = dict(start=START, end=END, fde=frame, callers=callers, calls=calls,
                  target_hex=raw.hex(), target_body_sha256=digest(raw),
                  source_body_sha256=digest(body), source_bytes=len(body), object_fields=fields)
    prior = HERE.parent / "RE-004-node115-indexed-fee-credit/records.json"
    credits = []
    for r in json.loads(prior.read_text())["records"]:
        src, rel = extract(elf, r["method"])
        assert digest(src) == r["source_body_sha256"]
        start = r["start"]
        dst = img.read(start, len(src))
        assert digest(dst) == r["target_body_sha256"]
        assert fdes.range_of(start)["end"] == start + len(src)
        placed = bytearray(src)
        for got, ref in zip(rel, r["relocations"], strict=True):
            assert all(got[k] == ref[k] for k in ("offset", "kind", "width", "addend"))
            # Crate prefixes differ. Check the method suffix or the Location section.
            if got["kind"] == 2:
                assert got["symbol"].startswith(".data.rel.ro.")
            else:
                assert any(x+"17h" in got["symbol"] and x+"17h" in ref["symbol"]
                           for x in ("hash", "find", "user_row", "entry", "ensure", "report_overflow"))
            off = got["offset"]
            struct.pack_into("<i", placed, off, ref["destination"] - 4 - start - off)
        assert placed == dst
        for off in range(len(dst)):
            placed[off] ^= 1
            assert placed != dst
            placed[off] ^= 1
        result = compare(src, dst, rel)
        print(r["method"], result["raw_equal_bytes"], "/", len(dst), "raw, bound fields", len(rel))
        credits.append(dict(method=r["method"], start=start, result=result))
    report = dict(target_sha256=digest(image), records=[record], credits=credits)
    for name, data in [("bodies.bin", body), ("census.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode())]:
        if sys.argv[1:] == ["--write"]:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data


if __name__ == "__main__":
    main()
