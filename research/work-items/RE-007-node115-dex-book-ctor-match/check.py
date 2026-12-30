#!/usr/bin/env python3
"""Offline check: verify Book::new body.bin and lsda.bin against #115 0x38cca40 and 0x23e6390."""
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent


def read_va(elf, img, va, n):
    for s in elf.iter_sections():
        sa, sz = s["sh_addr"], s["sh_size"]
        if sa and sa <= va < sa + sz:
            off = s["sh_offset"] + (va - sa)
            return s.name, img[off : off + n]
    raise AssertionError(f"VA {hex(va)} not mapped")


def main() -> int:
    doc = json.loads((HERE / "windows.json").read_text(encoding="utf-8"))
    img = (ROOT / doc["target"]["path"]).read_bytes()
    assert hashlib.sha256(img).hexdigest() == doc["target"]["sha256"]
    elf = ELFFile(open(ROOT / doc["target"]["path"], "rb"))
    text = elf.get_section_by_name(".text")
    rela_dyn = {
        r["r_offset"]: (r["r_info_type"], r["r_addend"])
        for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
    }
    source = (HERE / "body.bin").read_bytes()
    lsda = (HERE / "lsda.bin").read_bytes()
    assert len(source) == 477
    assert len(lsda) == 28

    for w, rec in zip(doc["windows"], doc["records"]):
        start, end = w["start"], w["end"]
        off = text["sh_offset"] + start - text["sh_addr"]
        target = img[off : off + (end - start)]
        assert hashlib.sha256(target).hexdigest() == w["target_body_sha256"]
        cur = w
        while cur["source"]["body_sha256"] != hashlib.sha256(source).hexdigest() and "prior_candidate" in cur:
            cur = cur["prior_candidate"]
        assert hashlib.sha256(source).hexdigest() == cur["source"]["body_sha256"]
        res = byte_progress.compare(source, target, rec["relocations"])
        assert res["relocation_qualified"], (hex(start), res["non_relocation_difference_offsets"])
        assert res["equal_non_relocation_bytes"] == 434
        assert res["non_relocation_difference_offsets"] == []

        for r, dst in zip(rec["relocations"], rec["target_destinations"]):
            ro = r["offset"]
            assert ro == dst["offset"]
            disp = struct.unpack_from("<i", target, ro)[0]
            if r["type"] == 22:
                assert disp == dst["tpoff"], (hex(start), ro, disp, dst)
            else:
                got = start + ro + 4 + disp
                exp = int(dst["dest"], 16)
                assert got == exp, (hex(start), ro, hex(got), hex(exp))
                if "rela_dyn_addend" in dst:
                    rtype, radd = rela_dyn[exp]
                    assert rtype == 8 and radd == int(dst["rela_dyn_addend"], 16), (
                        hex(exp),
                        rtype,
                        hex(radd),
                    )

        lsda_va = int(rec["lsda_va"], 16)
        _, tgt_lsda = read_va(elf, img, lsda_va, rec["lsda_len"])
        assert tgt_lsda == lsda, (hex(start), tgt_lsda.hex(), lsda.hex())

        reloc_spans = set()
        for r in rec["relocations"]:
            if r.get("relaxation") == "gottpoff-ie-le":
                reloc_spans.update(range(r["offset"] - 3, r["offset"] + r["width"]))
            else:
                reloc_spans.update(range(r["offset"], r["offset"] + r["width"]))
        mutated_checked = 0
        for idx in range(len(source)):
            if idx in reloc_spans:
                continue
            bad = bytearray(source)
            bad[idx] ^= 1
            mres = byte_progress.compare(bytes(bad), target, rec["relocations"])
            assert not mres["relocation_qualified"], (hex(start), idx)
            mutated_checked += 1

        shifted = img[off + 1 : off + 1 + (end - start)]
        try:
            sres = byte_progress.compare(source, shifted, rec["relocations"])
            assert not sres["relocation_qualified"]
        except ValueError:
            pass

        print(
            "window %s %s bytes=%d raw_equal_bytes=%d non_relocation=%d/%d "
            "relocation_qualified=%s lsda=%d/%d relocs_bound=%d/10 bit_controls=%d"
            % (
                hex(start),
                hex(end),
                res["bytes"],
                res["raw_equal_bytes"],
                res["equal_non_relocation_bytes"],
                res["non_relocation_bytes"],
                res["relocation_qualified"],
                len(lsda),
                len(lsda),
                len(rec["target_destinations"]),
                mutated_checked,
            )
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
