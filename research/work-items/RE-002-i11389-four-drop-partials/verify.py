#!/usr/bin/env python3
"""Verify RE-002-i11389-four-drop-partials against Linux x86-64 node #115."""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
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
    shstr = elf[shdrs[e_shstrndx][4] : shdrs[e_shstrndx][4] + shdrs[e_shstrndx][5]]

    sec_ranges = []
    rela_dyn = {}
    for s in shdrs:
        nm = shstr[s[0] : shstr.index(b"\0", s[0])].decode()
        if s[3] and s[5]:
            sec_ranges.append((s[3], s[3] + s[5], nm))
        if nm == ".rela.dyn":
            for j in range(0, s[5], s[9]):
                r_off, r_info, r_add = struct.unpack_from("<QQq", elf, s[4] + j)
                if r_off in rela_dyn:
                    raise ValueError(f"duplicate .rela.dyn offset {r_off:#x}")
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
    for line in fde_path.read_text().splitlines():
        if line.startswith("0x"):
            parts = line.split("\t")
            s = int(parts[0], 16)
            e = int(parts[1], 16) if parts[1].startswith("0x") else s + int(parts[1])
            fdes[s] = e
    return fdes


def _extract_obj_body(work_dir: Path, sym_name: str, want_len: int):
    for obj in sorted(work_dir.glob("*.o")):
        data = obj.read_bytes()
        if data[:4] != b"\x7fELF":
            continue
        shoff = struct.unpack_from("<Q", data, 40)[0]
        shent, shnum, _ = struct.unpack_from("<HHH", data, 58)
        osecs = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shent) for i in range(shnum)]
        symtab = next((s for s in osecs if s[1] == 2), None)
        if not symtab:
            continue
        strtab = data[osecs[symtab[6]][4] : osecs[symtab[6]][4] + osecs[symtab[6]][5]]
        rela_by = {s[7]: s for s in osecs if s[1] == 4}
        syms = [struct.unpack_from("<IBBHQQ", data, p) for p in range(symtab[4], symtab[4] + symtab[5], symtab[9])]
        for st_name, _, _, st_shndx, st_val, st_size in syms:
            if st_size != want_len or not (0 < st_shndx < shnum):
                continue
            nm = strtab[st_name : strtab.index(b"\x00", st_name)].decode(errors="replace")
            if nm == sym_name:
                sec = osecs[st_shndx]
                body = data[sec[4] + st_val : sec[4] + st_val + st_size]
                rels = []
                if st_shndx in rela_by:
                    rs = rela_by[st_shndx]
                    for rp in range(rs[4], rs[4] + rs[5], rs[9]):
                        r_off, r_info, r_add = struct.unpack_from("<QQq", data, rp)
                        if st_val <= r_off < st_val + st_size:
                            rels.append((int(r_off - st_val), int(r_info & 0xFFFFFFFF), int(r_add)))
                rels.sort()
                return body, rels
    raise AssertionError(f"Symbol {sym_name} (len={want_len}) not found in {work_dir}")


def rebuild_and_check() -> None:
    rec_doc = json.loads((PACKET_DIR / "records.json").read_text())
    bodies = (PACKET_DIR / "bodies.bin").read_bytes()
    with tempfile.TemporaryDirectory(prefix="re002-four-drop-") as tmp:
        tmp_path = Path(tmp)
        for idx, rec in enumerate(rec_doc["records"]):
            bc = rec["build_config"]
            out_dir = tmp_path / f"r{idx}"
            out_dir.mkdir()
            cmd = [
                "rustc", "+1.95.0",
                f"--edition={bc['edition']}",
                f"--target={bc['target']}",
                f"-Copt-level={bc['opt_level']}",
                "-Coverflow-checks=yes",
                f"-Ccodegen-units={bc['codegen_units']}",
                "-Csymbol-mangling-version=v0",
                f"-Clto={bc['lto']}",
                "-Clinker=true",
                "-Csave-temps",
                "--emit=obj",
                "--crate-name=probe",
                "--out-dir", str(out_dir),
                str(PACKET_DIR / rec["source_file"]),
            ]
            if bc["import_instr_limit"] is not None:
                cmd.append(f"-Cllvm-args=-import-instr-limit={bc['import_instr_limit']}")
            subprocess.run(cmd, cwd=PACKET_DIR / "src", check=True)
            rebuilt_body, rebuilt_rels = _extract_obj_body(out_dir, rec["compiled_symbol"], rec["bytes"])
            expected_body = bodies[rec["source_offset"] : rec["source_offset"] + rec["bytes"]]
            expected_rels = sorted((r["offset"], r["kind"], r["addend"]) for r in rec["relocations"])
            assert rebuilt_body == expected_body, f"Rebuilt body mismatch for {rec['id']}"
            assert rebuilt_rels == expected_rels, f"Rebuilt relocs mismatch for {rec['id']}"


def verify_all() -> dict:
    rec_doc = json.loads((PACKET_DIR / "records.json").read_text())
    assert rec_doc["target"]["sha256"] == TARGET_SHA

    elf = TARGET_PATH.read_bytes()
    assert hashlib.sha256(elf).hexdigest() == TARGET_SHA

    bodies = (PACKET_DIR / "bodies.bin").read_bytes()
    actual_bodies_sha = hashlib.sha256(bodies).hexdigest()
    assert actual_bodies_sha == rec_doc["bodies_bin"]["sha256"]
    assert len(bodies) == rec_doc["bodies_bin"]["bytes"] == 614

    va_to_off, sec_of, rela_dyn = parse_elf(elf)
    fdes = load_fdes()

    reg = json.loads((REPO_ROOT / "research/byte-windows.json").read_text())
    reg_by_id = {w["id"]: w for w in reg["windows"]}
    assert reg["evidence_sha256"][rec_doc["bodies_bin"]["path"]] == actual_bodies_sha
    assert reg["evidence_sha256"]["research/work-items/RE-002-i11389-four-drop-partials/records.json"] == hashlib.sha256(
        (PACKET_DIR / "records.json").read_bytes()
    ).hexdigest()

    total_bytes = 0
    total_raw = 0
    total_non_rel = 0
    total_relocs = 0
    total_bit_controls = 0
    total_reloc_drop_controls = 0

    for idx, rec in enumerate(rec_doc["records"]):
        st, en, sz = rec["start"], rec["end"], rec["bytes"]
        assert en - st == sz
        if fdes is not None:
            assert fdes.get(st) == en, f"FDE mismatch for {rec['id']}"

        sbytes = bodies[rec["source_offset"] : rec["source_offset"] + sz]
        assert hashlib.sha256(sbytes).hexdigest() == rec["source_body_sha256"]

        tbytes = elf[va_to_off(st) : va_to_off(en)]
        assert hashlib.sha256(tbytes).hexdigest() == rec["target_body_sha256"]

        cmp = compare(sbytes, tbytes, rec["relocations"])
        assert cmp["relocation_qualified"], f"Non-reloc diffs in {rec['id']}: {cmp['non_relocation_difference_offsets']}"
        assert cmp["raw_equal_bytes"] == rec["raw_equal_bytes"]
        assert cmp["relocation_bytes"] == rec["relocation_bytes"]
        assert cmp["non_relocation_bytes"] == rec["non_relocation_bytes"]

        # Verify all relocation destinations
        assert len(rec["relocations"]) == len(rec["relocation_destinations"])
        for rel, dest in zip(rec["relocations"], rec["relocation_destinations"]):
            off = rel["offset"]
            disp = struct.unpack_from("<i", tbytes, off)[0]
            va = st + off + 4 + disp
            assert hex(va) == dest["resolved_va"]
            assert sec_of(va) == dest["section"]
            if rel["kind"] in (9, 41, 42) and va in rela_dyn:
                rt, ra = rela_dyn[va]
                assert rt == dest["rela_dyn_type"]
                if rt == 8:
                    assert hex(ra) == dest["target_va"]
            elif rel["kind"] == 4:
                assert hex(va) == dest["target_va"]
                if fdes is not None:
                    assert (va in fdes) or (sec_of(va) == ".plt")

        # Negative control 1: flip every non-relocation byte
        rel_mask = set()
        for rel in rec["relocations"]:
            for k in range(rel["width"]):
                rel_mask.add(rel["offset"] + k)
        for off in range(sz):
            if off in rel_mask:
                continue
            mut = bytearray(sbytes)
            mut[off] ^= 0x01
            assert not compare(bytes(mut), tbytes, rec["relocations"])["relocation_qualified"]
            total_bit_controls += 1

        # Negative control 2: omit every relocation
        for r_idx in range(len(rec["relocations"])):
            reduced = rec["relocations"][:r_idx] + rec["relocations"][r_idx + 1 :]
            assert not compare(sbytes, tbytes, reduced)["relocation_qualified"]
            total_reloc_drop_controls += 1

        # Negative control 3: registry row + prior_candidate still fails with exact recorded ndiff
        w = reg_by_id[rec["id"]]
        while w["source"]["path"] != rec_doc["bodies_bin"]["path"]:
            # A later packet equals every byte and kept this comparison as its prior candidate.
            assert w["source"]["body_sha256"] == w["target_body_sha256"] == rec["target_body_sha256"]
            assert w.get("relocations") is None and "comparison_mode" not in w
            w = w["prior_candidate"]
        assert w["source"]["path"] == rec_doc["bodies_bin"]["path"]
        assert w["source"]["offset"] == rec["source_offset"]
        assert w["source"]["length"] == sz
        assert w["source"]["body_sha256"] == rec["source_body_sha256"]
        assert w["relocations"]["pointer"] == ["records", idx, "relocations"]
        prior = w["prior_candidate"]
        assert prior["id"] == rec["replaces"]["id"]
        assert prior["source"]["body_sha256"] == rec["replaces"]["source_body_sha256"]
        pbody = (REPO_ROOT / prior["source"]["path"]).read_bytes()[
            prior["source"]["offset"] : prior["source"]["offset"] + prior["source"]["length"]
        ]
        prels = json.loads((REPO_ROOT / prior["relocations"]["path"]).read_text())
        for tok in prior["relocations"]["pointer"]:
            prels = prels[tok]
        pcmp = compare(pbody, tbytes, prels)
        assert not pcmp["relocation_qualified"]
        assert len(pcmp["non_relocation_difference_offsets"]) == rec["replaces"]["non_relocation_differences"]

        total_bytes += sz
        total_raw += cmp["raw_equal_bytes"]
        total_non_rel += cmp["non_relocation_bytes"]
        total_relocs += len(rec["relocations"])

    # Negative control 4: shifted/cross-body mismatch rejected
    r0 = rec_doc["records"][0]
    t0 = elf[va_to_off(r0["start"]) : va_to_off(r0["end"])]
    wrong_slice = bodies[r0["source_offset"] + 1 : r0["source_offset"] + 1 + r0["bytes"]]
    assert not compare(wrong_slice, t0, r0["relocations"])["relocation_qualified"]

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


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true", help="Recompile all 4 pure-Rust sources and check bit-for-bit equality")
    args = ap.parse_args()
    if args.rebuild:
        rebuild_and_check()
    res = verify_all()
    print(
        f"VERIFIED RE-002-i11389-four-drop-partials: "
        f"{res['windows']} windows, {res['total_bytes']} B, "
        f"raw_equal={res['raw_equal_bytes']}/{res['total_bytes']}, "
        f"non_rel={res['non_relocation_bytes']}/{res['non_relocation_bytes']}, "
        f"relocs={res['relocations']}, "
        f"bit_controls={res['bit_flip_controls']}/{res['bit_flip_controls']}, "
        f"reloc_drop_controls={res['reloc_drop_controls']}/{res['reloc_drop_controls']}, "
        f"bodies_sha256={res['bodies_sha256']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
