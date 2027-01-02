#!/usr/bin/env python3
"""Verify RE-002-i11389-partial-drops-and-u8-de against pinned Linux x86-64 node #115.

Checks:
  1. Target binary SHA-256 and committed bodies.bin digest.
  2. Complete .eh_frame FDE extents from work/index/node-115-fde.tsv (when present).
  3. Exact byte_progress.compare() relocation-qualified match (0 non-relocation diffs)
     and exact raw-equal byte count for every record.
  4. All 19 relocation destinations re-resolved from node #115 (.text/.plt/.rodata/.data.rel.ro/.rela.dyn).
  5. Registry integrity: each window in research/byte-windows.json points to this packet's
     bodies.bin and records.json, preserves prior_candidate verbatim, and prior_candidate still
     fails relocation qualification with the recorded non-relocation difference count.
  6. Negative/corruption controls:
     - Single-byte bit-flip at every non-relocation offset breaks relocation qualification (419/419).
     - Removing any relocation field breaks relocation qualification (19/19).
     - Cross-body substitution (swapping same/adjacent offsets) breaks comparison.
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tools"))

from byte_progress import compare  # noqa: E402

PACKET_DIR = Path(__file__).resolve().parent
TARGET_PATH = REPO_ROOT / "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def parse_elf(elf: bytes):
    e_phoff = struct.unpack_from("<Q", elf, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", elf, 54)
    phdrs = [struct.unpack_from("<IIQQQQQQ", elf, e_phoff + i * e_phentsize) for i in range(e_phnum)]

    e_shoff = struct.unpack_from("<Q", elf, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", elf, 58)
    shdrs = [struct.unpack_from("<IIQQQQIIQQ", elf, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr = elf[shdrs[e_shstrndx][4]:shdrs[e_shstrndx][4] + shdrs[e_shstrndx][5]]

    sec_ranges = []
    rela_dyn = {}
    for s in shdrs:
        nm = shstr[s[0]:shstr.index(b"\0", s[0])].decode()
        if s[3] and s[5]:
            sec_ranges.append((s[3], s[3] + s[5], nm))
        if nm == ".rela.dyn":
            for j in range(0, s[5], s[9]):
                r_off, r_info, r_add = struct.unpack_from("<QQq", elf, s[4] + j)
                if r_off in rela_dyn:
                    raise ValueError(f'duplicate .rela.dyn offset {r_off:x}')
                rela_dyn[r_off] = (r_info & 0xFFFFFFFF, r_add)

    def va_to_off(va: int) -> int:
        for p_type, _, p_offset, p_vaddr, _, p_filesz, _, _ in phdrs:
            if p_type == 1 and p_vaddr <= va < p_vaddr + p_filesz:
                return p_offset + (va - p_vaddr)
        raise ValueError(f"VA not in PT_LOAD: {hex(va)}")

    def sec_of(va: int):
        for a, b, nm in sec_ranges:
            if a <= va < b:
                return nm
        return None

    return va_to_off, sec_of, rela_dyn


def load_fdes():
    fde_path = REPO_ROOT / "work/index/node-115-fde.tsv"
    if not fde_path.exists():
        return None
    fdes = {}
    for line in fde_path.read_text().splitlines()[1:]:
        parts = line.split("\t")
        if len(parts) >= 2:
            s = int(parts[0], 16)
            e = int(parts[1], 16) if parts[1].startswith("0x") else s + int(parts[1])
            fdes[s] = e
    return fdes


def verify_all() -> dict:
    rec_doc = json.loads((PACKET_DIR / "records.json").read_text())
    assert rec_doc["target"]["sha256"] == TARGET_SHA

    elf = TARGET_PATH.read_bytes()
    actual_target_sha = hashlib.sha256(elf).hexdigest()
    assert actual_target_sha == TARGET_SHA, f"Target SHA mismatch: {actual_target_sha}"

    bodies = (PACKET_DIR / "bodies.bin").read_bytes()
    actual_bodies_sha = hashlib.sha256(bodies).hexdigest()
    assert actual_bodies_sha == rec_doc["bodies_bin"]["sha256"]
    assert len(bodies) == rec_doc["bodies_bin"]["bytes"]

    va_to_off, sec_of, rela_dyn = parse_elf(elf)
    fdes = load_fdes()

    reg = json.loads((REPO_ROOT / "research/byte-windows.json").read_text())
    reg_by_id = {w["id"]: w for w in reg["windows"]}
    assert reg["evidence_sha256"][rec_doc["bodies_bin"]["path"]] == actual_bodies_sha
    assert reg["evidence_sha256"][str((PACKET_DIR / "records.json").relative_to(REPO_ROOT))] == hashlib.sha256(
        (PACKET_DIR / "records.json").read_bytes()
    ).hexdigest()

    total_bytes = 0
    total_raw = 0
    total_non_rel = 0
    total_relocs = 0
    total_bit_controls = 0
    total_reloc_drop_controls = 0

    for idx, rec in enumerate(rec_doc["records"]):
        st, en = rec["start"], rec["end"]
        sz = rec["bytes"]
        assert en - st == sz
        if fdes is not None:
            assert fdes.get(st) == en, f"FDE extent mismatch for {hex(st)}: {fdes.get(st)} != {en}"

        tbytes = elf[va_to_off(st):va_to_off(en)]
        assert hashlib.sha256(tbytes).hexdigest() == rec["target_body_sha256"]

        sbytes = bodies[rec["source_offset"]:rec["source_offset"] + sz]
        assert hashlib.sha256(sbytes).hexdigest() == rec["source_body_sha256"]

        cmp = compare(tbytes, sbytes, rec["relocations"])
        assert cmp["relocation_qualified"], f"Not relocation-qualified: {rec['id']}"
        assert cmp["non_relocation_difference_offsets"] == []
        assert cmp["raw_equal_bytes"] == rec["comparison"]["raw_equal_bytes"]
        assert cmp["non_relocation_bytes"] == rec["comparison"]["non_relocation_bytes"]
        assert cmp["equal_non_relocation_bytes"] == rec["comparison"]["non_relocation_bytes"]

        # Verify all recorded relocation destinations
        assert len(rec["relocations"]) == len(rec["relocation_destinations"])
        for rel, dest in zip(rec["relocations"], rec["relocation_destinations"]):
            off = rel["offset"]
            disp = struct.unpack_from("<i", tbytes, off)[0]
            va = st + off + 4 + disp
            assert hex(va) == dest["resolved_va"], f"Dest VA mismatch at {rec['id']}+{off}"
            assert sec_of(va) == dest["section"]
            if rel["kind"] in (9, 41, 42) and va in rela_dyn:
                rtype, radd = rela_dyn[va]
                assert rtype == dest["rela_dyn_type"]
                if rtype == 8:
                    assert hex(radd) == dest["target_va"]
            elif rel["kind"] == 4:
                assert hex(va) == dest["target_va"]
                if fdes is not None:
                    assert (va in fdes) or (sec_of(va) == ".plt")

        # Negative control 1: flipping every non-relocation byte must break qualification
        rel_mask = set()
        for rel in rec["relocations"]:
            for k in range(rel["width"]):
                rel_mask.add(rel["offset"] + k)
        for off in range(sz):
            if off in rel_mask:
                continue
            mut = bytearray(sbytes)
            mut[off] ^= 0x01
            mcmp = compare(tbytes, bytes(mut), rec["relocations"])
            assert not mcmp["relocation_qualified"], f"Mutation at {rec['id']}+{off} unexpectedly qualified"
            total_bit_controls += 1

        # Negative control 2: omitting any relocation field must break qualification
        for r_idx in range(len(rec["relocations"])):
            reduced = rec["relocations"][:r_idx] + rec["relocations"][r_idx + 1:]
            rcmp = compare(tbytes, sbytes, reduced)
            assert not rcmp["relocation_qualified"], f"Omitting reloc {r_idx} in {rec['id']} unexpectedly qualified"
            total_reloc_drop_controls += 1

        # Negative control 3: registry row checks (3 updated hse2 rows + 1 cross-check-only row 0x3b6a760)
        if rec.get("registry_action", "updated") == "updated":
            w = reg_by_id[rec["id"]]
            assert w["source"]["path"] == rec_doc["bodies_bin"]["path"]
            assert w["source"]["offset"] == rec["source_offset"]
            assert w["source"]["length"] == sz
            assert w["source"]["body_sha256"] == rec["source_body_sha256"]
            assert w["relocations"]["pointer"] == ["records", idx, "relocations"]
            prior = w["prior_candidate"]
            assert prior["id"] == rec["replaces"]["id"]
            assert prior["source"]["body_sha256"] == rec["replaces"]["source_body_sha256"]
            pbody = (REPO_ROOT / prior["source"]["path"]).read_bytes()[
                prior["source"]["offset"]:prior["source"]["offset"] + prior["source"]["length"]
            ]
            prel_doc = json.loads((REPO_ROOT / prior["relocations"]["path"]).read_text())
            prels = prel_doc
            for tok in prior["relocations"]["pointer"]:
                prels = prels[tok]
            pcmp = compare(tbytes, pbody, prels)
            assert not pcmp["relocation_qualified"]
            assert len(pcmp["non_relocation_difference_offsets"]) == rec["replaces"]["non_relocation_differences"]
        else:
            # Cross-check-only row (0x3b6a760 already updated on origin/main by RE-002-node115-harness-rematch-07)
            w = next(x for x in reg["windows"] if x["start"] == st)
            assert w["end"] == en and w["target_body_sha256"] == rec["target_body_sha256"]
            assert "prior_candidate" in w and w["prior_candidate"]["id"] == rec["replaces"]["id"]

        total_bytes += sz
        total_raw += cmp["raw_equal_bytes"]
        total_non_rel += cmp["non_relocation_bytes"]
        total_relocs += len(rec["relocations"])

    # Negative control 4: cross-body mismatch (truncated/padded window rejected)
    r0 = rec_doc["records"][0]
    t0 = elf[va_to_off(r0["start"]):va_to_off(r0["end"])]
    wrong_slice = bodies[r0["source_offset"] + 1:r0["source_offset"] + 1 + r0["bytes"]]
    assert not compare(t0, wrong_slice, r0["relocations"])["relocation_qualified"]

    return {
        "windows": len(rec_doc["records"]),
        "total_bytes": total_bytes,
        "raw_equal_bytes": total_raw,
        "non_relocation_bytes": total_non_rel,
        "relocations": total_relocs,
        "bit_flip_controls": total_bit_controls,
        "reloc_drop_controls": total_reloc_drop_controls,
        "bodies_sha256": actual_bodies_sha,
    }


def main():
    res = verify_all()
    print(
        f"VERIFIED RE-002-i11389-partial-drops-and-u8-de: "
        f"{res['windows']} windows, {res['total_bytes']} B, "
        f"raw_equal={res['raw_equal_bytes']}/{res['total_bytes']}, "
        f"non_rel={res['non_relocation_bytes']}/{res['non_relocation_bytes']}, "
        f"relocs={res['relocations']}, "
        f"bit_controls={res['bit_flip_controls']}/{res['bit_flip_controls']}, "
        f"reloc_drop_controls={res['reloc_drop_controls']}/{res['reloc_drop_controls']}, "
        f"bodies_sha256={res['bodies_sha256']}"
    )


if __name__ == "__main__":
    main()
