#!/usr/bin/env python3
"""Pure-stdlib verifier for RE-010-node115-agy-wire-compact-decoders.

Verifies two complete first-party action-wire .eh_frame FDEs in Linux x86-64 node #115:
  - 0x3be5340..0x3be572c (1,004 B): compact wire Order decoder (decode_order)
  - 0x3c262a0..0x3c267d3 (1,331 B): compact wire MultiSigAction decoder (decode_multi_sig)

Uses 100% Python stdlib (no pyelftools, no capstone).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE115 = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = ROOT / "research/byte-windows/agy-wire-compact-decoders.json"
BODIES = HERE / "bodies.bin"
RECORDS = HERE / "records.json"
PROBE = HERE / "probe"

RELOC_WIDTH = {2: 4, 4: 4, 9: 4, 41: 4, 42: 4}  # PC32, PLT32, GOTPCREL, GOTPCRELX, REX_GOTPCRELX

SPECS = [
    {
        "id": "node115-agy-wire-decode-order-3be5340",
        "label": "action-wire compact wire Order decoder (0x3be5340)",
        "component": "action-wire",
        "va": 0x3BE5340,
        "end": 0x3BE572C,
        "length": 1004,
        "obj_glob": "app-*.dec_order-*.rcgu.o.rcgu.o",
        "sym_substr": "12decode_order",
        "expected_relocs": 14,
        "jump_tables": [
            (246, 0x7B365C, 4),
            (555, 0x7B366C, 9),
        ],
    },
    {
        "id": "node115-agy-wire-decode-multi-sig-3c262a0",
        "label": "action-wire compact wire MultiSigAction decoder (0x3c262a0)",
        "component": "action-wire",
        "va": 0x3C262A0,
        "end": 0x3C267D3,
        "length": 1331,
        "obj_glob": "app-*.dec_msig-*.rcgu.o.rcgu.o",
        "sym_substr": "16decode_multi_sig",
        "expected_relocs": 14,
        "jump_tables": [],
    },
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


class Elf64:
    """Minimal pure-stdlib ELF64 LE parser for sections, symbols, relocations, and .eh_frame."""

    def __init__(self, data: bytes):
        self.data = data
        if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
            raise ValueError("not ELF64 LE")
        self.e_shoff = struct.unpack_from("<Q", data, 40)[0]
        self.e_shentsize, self.e_shnum, self.e_shstrndx = struct.unpack_from("<HHH", data, 58)
        self.sections = []
        for i in range(self.e_shnum):
            off = self.e_shoff + i * self.e_shentsize
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = (
                struct.unpack_from("<IIQQQQIIQQ", data, off)
            )
            self.sections.append(
                {
                    "index": i,
                    "name_off": sh_name,
                    "type": sh_type,
                    "flags": sh_flags,
                    "addr": sh_addr,
                    "offset": sh_offset,
                    "size": sh_size,
                    "link": sh_link,
                    "info": sh_info,
                    "entsize": sh_entsize,
                }
            )
        shstr = self.sections[self.e_shstrndx]
        shstr_bytes = data[shstr["offset"] : shstr["offset"] + shstr["size"]]
        for s in self.sections:
            end = shstr_bytes.find(b"\x00", s["name_off"])
            s["name"] = shstr_bytes[s["name_off"] : end].decode("utf-8", "replace")
        self.by_name = {s["name"]: s for s in self.sections}

    def sec_bytes(self, sec: dict) -> bytes:
        return self.data[sec["offset"] : sec["offset"] + sec["size"]]

    def read_va(self, va: int, size: int) -> bytes:
        for s in self.sections:
            if s["addr"] and s["addr"] <= va and va + size <= s["addr"] + s["size"]:
                off = s["offset"] + (va - s["addr"])
                return self.data[off : off + size]
        raise KeyError(f"VA {hex(va)}..{hex(va + size)} not found")

    def iter_funcs_matching(self, substr: str, target_len: int):
        symtab = self.by_name.get(".symtab")
        if not symtab:
            return []
        strtab = self.sections[symtab["link"]]
        str_bytes = self.sec_bytes(strtab)
        sym_bytes = self.sec_bytes(symtab)
        entsize = symtab["entsize"] or 24
        count = symtab["size"] // entsize
        sym_names = []
        for idx in range(count):
            st_name, st_info, _st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", sym_bytes, idx * entsize)
            end = str_bytes.find(b"\x00", st_name)
            name = str_bytes[st_name:end].decode("utf-8", "replace")
            sym_names.append((name, st_info, st_shndx, st_value, st_size))

        out = []
        for name, st_info, st_shndx, st_value, st_size in sym_names:
            if (st_info & 0xF) != 2:  # STT_FUNC
                continue
            if st_size != target_len or substr not in name or st_value != 0:
                continue
            sec = self.sections[st_shndx]
            body = self.sec_bytes(sec)
            if len(body) != target_len:
                continue
            rela = self.by_name.get(".rela" + sec["name"])
            rels = []
            if rela:
                rbytes = self.sec_bytes(rela)
                rent = rela["entsize"] or 24
                for j in range(rela["size"] // rent):
                    r_offset, r_info, r_addend = struct.unpack_from("<QQq", rbytes, j * rent)
                    rtype = r_info & 0xFFFFFFFF
                    rsym_idx = r_info >> 32
                    if rtype not in RELOC_WIDTH:
                        raise AssertionError(f"unexpected reloc type {rtype} in {name}")
                    rsym_name, _si, rsym_shndx, _sv, _ss = sym_names[rsym_idx]
                    rsym_sec = self.sections[rsym_shndx]["name"] if rsym_shndx < len(self.sections) else ""
                    rels.append(
                        {
                            "offset": r_offset,
                            "width": RELOC_WIDTH[rtype],
                            "kind": rtype,
                            "addend": r_addend,
                            "symbol": rsym_name,
                            "section": rsym_sec,
                        }
                    )
            rels.sort(key=lambda r: r["offset"])
            out.append((name, body, rels, self))
        return out


def verify_fde_bounds(node_elf: Elf64, va: int, end: int) -> None:
    """Verify exact (va, end) FDE extent directly from .eh_frame_hdr + .eh_frame in pure stdlib."""
    hdr = node_elf.by_name[".eh_frame_hdr"]
    hbytes = node_elf.sec_bytes(hdr)
    version, eh_ptr_enc, fde_cnt_enc, table_enc = struct.unpack_from("<BBBB", hbytes, 0)
    assert version == 1 and eh_ptr_enc == 0x1B and fde_cnt_enc == 0x03 and table_enc == 0x3B
    _eh_ptr, fde_count = struct.unpack_from("<iI", hbytes, 4)
    hdr_va = hdr["addr"]
    # Binary search .eh_frame_hdr table (entries: int32 init_loc_rel, int32 fde_ptr_rel)
    lo, hi = 0, fde_count - 1
    fde_va = None
    while lo <= hi:
        mid = (lo + hi) // 2
        init_rel, fde_rel = struct.unpack_from("<ii", hbytes, 12 + mid * 8)
        init_va = hdr_va + init_rel
        if init_va == va:
            fde_va = hdr_va + fde_rel
            break
        if init_va < va:
            lo = mid + 1
        else:
            hi = mid - 1
    if fde_va is None:
        raise AssertionError(f"FDE start {hex(va)} not found in .eh_frame_hdr")
    eh = node_elf.by_name[".eh_frame"]
    eh_off = eh["offset"] + (fde_va - eh["addr"])
    fde_len = struct.unpack_from("<I", node_elf.data, eh_off)[0]
    assert fde_len > 0 and fde_len != 0xFFFFFFFF
    init_rel = struct.unpack_from("<i", node_elf.data, eh_off + 8)[0]
    addr_range = struct.unpack_from("<I", node_elf.data, eh_off + 12)[0]
    pc_begin = (fde_va + 8) + init_rel
    if pc_begin != va or pc_begin + addr_range != end:
        raise AssertionError(f"FDE mismatch: got {hex(pc_begin)}..{hex(pc_begin + addr_range)}, expected {hex(va)}..{hex(end)}")


def build_once(probe_dir: Path, target_dir: Path, cargo_home: Path) -> dict[str, tuple[str, bytes, list[dict], Elf64]]:
    env = dict(
        os.environ,
        CARGO_HOME=str(cargo_home),
        CARGO_INCREMENTAL="0",
        RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all",
    )
    subprocess.run(
        [
            "cargo",
            "+1.95.0",
            "rustc",
            "--quiet",
            "--release",
            "--offline",
            "--locked",
            "--manifest-path",
            str(probe_dir / "Cargo.toml"),
            "-p",
            "app",
            "--bin",
            "app",
            "--target-dir",
            str(target_dir),
            "--",
            "-Csave-temps",
        ],
        check=True,
        cwd=ROOT,
        env=env,
    )
    results = {}
    deps = target_dir / "release/deps"
    for spec in SPECS:
        hits = []
        for p in sorted(deps.glob(spec["obj_glob"])):
            elf = Elf64(p.read_bytes())
            hits.extend(elf.iter_funcs_matching(spec["sym_substr"], spec["length"]))
        if len(hits) != 1:
            raise AssertionError(f"{spec["id"]}: expected 1 match of len {spec["length"]}, got {len(hits)}")
        results[spec["id"]] = hits[0]
    return results


def compare_body(source: bytes, target: bytes, relocs: list[dict]) -> tuple[int, int, list[int]]:
    assert len(source) == len(target)
    mask = bytearray(len(source))
    for r in relocs:
        off, w = r["offset"], r["width"]
        for k in range(off, off + w):
            assert mask[k] == 0, f"overlapping reloc at {k}"
            mask[k] = 1
    raw_eq = sum(1 for a, b in zip(source, target) if a == b)
    diffs = [i for i in range(len(source)) if not mask[i] and source[i] != target[i]]
    fixed_total = len(source) - sum(mask)
    return raw_eq, fixed_total, diffs


def verify_jump_tables(spec: dict, obj_elf: Elf64, relocs: list[dict], node_elf: Elf64) -> None:
    by_off = {r["offset"]: r for r in relocs}
    for rel_off, tgt_jt_va, count in spec["jump_tables"]:
        r = by_off[rel_off]
        sec = obj_elf.by_name[r["section"]]
        sec_bytes = obj_elf.sec_bytes(sec)
        # In the compiled .o, jump table starts at (r["addend"] + 4) inside .rodata
        src_jt_off = r["addend"] + 4
        # Compare target jump table entries: each entry is rel32 relative to jt_va (target) vs rel32 relative to src_jt_off (object)?
        # In object file, .rodata jump table entries have .rela.rodata relocs pointing to .text + func_offset!
        rela_ro = obj_elf.by_name.get(".rela" + sec["name"])
        assert rela_ro is not None, f"missing .rela for {sec[name]}"
        symtab = obj_elf.by_name[".symtab"]
        sym_bytes = obj_elf.sec_bytes(symtab)
        rbytes = obj_elf.sec_bytes(rela_ro)
        rent = rela_ro["entsize"] or 24
        src_targets = {}
        for j in range(rela_ro["size"] // rent):
            ro_off, r_info, r_addend = struct.unpack_from("<QQq", rbytes, j * rent)
            if src_jt_off <= ro_off < src_jt_off + count * 4:
                idx = (ro_off - src_jt_off) // 4
                src_targets[idx] = r_addend - (ro_off - src_jt_off)
        assert len(src_targets) == count, f"expected {count} jt entries, got {len(src_targets)}"
        tgt_raw = node_elf.read_va(tgt_jt_va, count * 4)
        tgt_entries = struct.unpack(f"<{count}i", tgt_raw)
        for idx in range(count):
            tgt_fn_off = (tgt_jt_va + tgt_entries[idx]) - spec["va"]
            if src_targets[idx] != tgt_fn_off:
                raise AssertionError(
                    f"{spec["id"]} jt@{hex(tgt_jt_va)}[{idx}]: src_off={src_targets[idx]} != tgt_off={tgt_fn_off}"
                )


def run_negative_controls(records: list[dict], bodies: bytes, node_elf: Elf64) -> tuple[int, int, int]:
    total_flips = 0
    total_reloc_drops = 0
    total_shifts = 0
    for rec in records:
        va = rec["start"] if isinstance(rec["start"], int) else int(rec["start"], 16)
        length = rec["length"]
        src = bodies[rec["source_offset"] : rec["source_offset"] + length]
        tgt = node_elf.read_va(va, length)
        rels = rec["relocations"]
        mask = bytearray(length)
        for r in rels:
            for k in range(r["offset"], r["offset"] + r["width"]):
                mask[k] = 1
        # 1. Flip every single fixed byte -> must fail
        for i in range(length):
            if mask[i]:
                continue
            mut = bytearray(src)
            mut[i] ^= 0x01
            _, _, diffs = compare_body(bytes(mut), tgt, rels)
            assert len(diffs) == 1, f"fixed-byte flip at {i} not detected"
            total_flips += 1
        # 2. Drop every single relocation -> must fail (unless target coincidentally equals 0x00000000)
        for j in range(len(rels)):
            sub_rels = rels[:j] + rels[j + 1 :]
            _, _, diffs = compare_body(src, tgt, sub_rels)
            assert len(diffs) > 0, f"reloc drop {j} at off {rels[j][offset]} not detected"
            total_reloc_drops += 1
        # 3. ±1B shifted target window -> must fail
        for delta in (-1, 1):
            shifted = node_elf.read_va(va + delta, length)
            _, _, diffs = compare_body(src, shifted, rels)
            assert len(diffs) > 0, f"shifted window delta={delta} not detected"
            total_shifts += 1
    return total_flips, total_reloc_drops, total_shifts


def run_source_mutation_control(cargo_home: Path, node_elf: Elf64) -> None:
    """Verify mutating clean-room Rust source breaks exact byte match."""
    with tempfile.TemporaryDirectory(prefix="agy-wire-mut-") as td:
        tmp_root = Path(td)
        mut_probe = tmp_root / "probe"
        shutil.copytree(PROBE, mut_probe)
        # Rewrite relative vendor paths in mut_probe Cargo.toml and dec_msig/Cargo.toml to absolute repo vendor dir
        vendor = ROOT / "src/node-runtime/vendor"
        for rel_toml in ["Cargo.toml", "dec_msig/Cargo.toml"]:
            p = mut_probe / rel_toml
            txt = p.read_text()
            txt = txt.replace("../../../../../src/node-runtime/vendor", str(vendor))
            txt = txt.replace("../../../../src/node-runtime/vendor", str(vendor))
            p.write_text(txt)
        # Mutate dec_order: split the combined || V135 guard into two separate ifs (known to produce 1002 B != 1004 B)
        ord_p = mut_probe / "dec_order/src/lib.rs"
        ord_txt = ord_p.read_text()
        old = "if trigger_px.is_some() != expect_trigger || has_cloid != cloid.is_some() {"
        new = "if trigger_px.is_some() != expect_trigger { return Err(Error::V135(bytes.to_vec())); }\n    if has_cloid != cloid.is_some() {"
        assert old in ord_txt
        ord_p.write_text(ord_txt.replace(old, new, 1))
        # Mutate dec_msig: swap field order of Y (known to produce 59 fixed diffs at 1331 B)
        msig_p = mut_probe / "dec_msig/src/lib.rs"
        msig_txt = msig_p.read_text()
        old_y = "pub struct Y { pub h: [u8; 32], pub signatures: Vec<Sig>, pub payload: MultiSigPayload }"
        new_y = "pub struct Y { pub signatures: Vec<Sig>, pub h: [u8; 32], pub payload: MultiSigPayload }"
        assert old_y in msig_txt
        msig_p.write_text(msig_txt.replace(old_y, new_y, 1))

        # Build mutated probe
        env = dict(
            os.environ,
            CARGO_HOME=str(cargo_home),
            CARGO_INCREMENTAL="0",
            RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all",
        )
        tdir = tmp_root / "target"
        subprocess.run(
            [
                "cargo",
                "+1.95.0",
                "rustc",
                "--quiet",
                "--release",
                "--offline",
                "--locked",
                "--manifest-path",
                str(mut_probe / "Cargo.toml"),
                "-p",
                "app",
                "--bin",
                "app",
                "--target-dir",
                str(tdir),
                "--",
                "-Csave-temps",
            ],
            check=True,
            cwd=ROOT,
            env=env,
        )
        deps = tdir / "release/deps"
        # dec_order must NOT match 1004 B
        ord_hits = []
        for p in sorted(deps.glob("app-*.dec_order-*.rcgu.o.rcgu.o")):
            ord_hits.extend(Elf64(p.read_bytes()).iter_funcs_matching("12decode_order", 1004))
        assert len(ord_hits) == 0, "mutated dec_order unexpectedly stayed 1004 B"
        # dec_msig must have >0 fixed diffs
        msig_hits = []
        for p in sorted(deps.glob("app-*.dec_msig-*.rcgu.o.rcgu.o")):
            msig_hits.extend(Elf64(p.read_bytes()).iter_funcs_matching("16decode_multi_sig", 1331))
        assert len(msig_hits) == 1
        _nm, mbody, mrels, _melf = msig_hits[0]
        _, _, mdiffs = compare_body(mbody, node_elf.read_va(0x3C262A0, 1331), mrels)
        assert len(mdiffs) > 0, "mutated dec_msig unexpectedly had 0 diffs"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--extract", action="store_true", help="Build probe and write bodies.bin, records.json, and shard JSON")
    ap.add_argument("--rebuild", action="store_true", help="Deterministic double-build and source-mutation negative control")
    ap.add_argument("--check", action="store_true", help="Verify committed bodies.bin, records.json, shard, and negative controls")
    args = ap.parse_args()
    if not (args.extract or args.rebuild or args.check):
        args.check = True

    # Verify target node #115 digest
    actual_sha = sha256_file(NODE115)
    assert actual_sha == TARGET_SHA256, f"node #115 SHA-256 mismatch: {actual_sha}"
    node_elf = Elf64(NODE115.read_bytes())

    # Verify Cargo.lock has zero registry+ entries
    lock_txt = (PROBE / "Cargo.lock").read_text()
    assert "registry+" not in lock_txt, "Cargo.lock must contain 0 registry+ crates.io entries"

    for spec in SPECS:
        verify_fde_bounds(node_elf, spec["va"], spec["end"])

    if args.extract:
        with tempfile.TemporaryDirectory(prefix="agy-wire-extract-") as td:
            cargo_home = Path(td) / "cargo-home"
            cargo_home.mkdir()
            built = build_once(PROBE, Path(td) / "target", cargo_home)
        bodies_buf = bytearray()
        records = []
        windows = []
        for idx, spec in enumerate(SPECS):
            sym_name, body, rels, obj_elf = built[spec["id"]]
            assert len(rels) == spec["expected_relocs"]
            tgt = node_elf.read_va(spec["va"], spec["length"])
            raw_eq, fixed_total, diffs = compare_body(body, tgt, rels)
            assert len(diffs) == 0, f"{spec["id"]} had {len(diffs)} non-reloc diffs"
            verify_jump_tables(spec, obj_elf, rels, node_elf)
            src_off = len(bodies_buf)
            bodies_buf.extend(body)
            clean_rels = [
                {
                    "offset": r["offset"],
                    "width": r["width"],
                    "kind": r["kind"],
                    "addend": r["addend"],
                }
                for r in rels
            ]
            dests = []
            for r in rels:
                disp = struct.unpack_from("<i", tgt, r["offset"])[0]
                dest = spec["va"] + r["offset"] + 4 + disp
                dests.append({"offset": r["offset"], "kind": r["kind"], "target_va": hex(dest)})
            records.append(
                {
                    "id": spec["id"],
                    "label": spec["label"],
                    "component": spec["component"],
                    "start": spec["va"],
                    "end": spec["end"],
                    "length": spec["length"],
                    "source_offset": src_off,
                    "source_body_sha256": sha256_bytes(body),
                    "target_body_sha256": sha256_bytes(tgt),
                    "raw_equal_bytes": raw_eq,
                    "fixed_bytes": fixed_total,
                    "fixed_equal_bytes": fixed_total,
                    "relocation_count": len(clean_rels),
                    "relocations": clean_rels,
                    "target_referents": dests,
                }
            )
            windows.append(
                {
                    "id": spec["id"],
                    "label": spec["label"],
                    "component": spec["component"],
                    "target": "node115",
                    "start": spec["va"],
                    "end": spec["end"],
                    "target_body_sha256": sha256_bytes(tgt),
                    "source": {
                        "path": "research/work-items/RE-010-node115-agy-wire-compact-decoders/bodies.bin",
                        "encoding": "binary",
                        "offset": src_off,
                        "length": spec["length"],
                        "body_sha256": sha256_bytes(body),
                    },
                    "source_kind": "first-party clean-room rebuild",
                    "boundary_basis": "Complete #115 .eh_frame FDE and rustc 1.95.0 ThinLTO STT_FUNC of equal extent",
                    "evidence": "research/work-items/RE-010-node115-agy-wire-compact-decoders/records.json",
                    "relocations": {
                        "path": "research/work-items/RE-010-node115-agy-wire-compact-decoders/records.json",
                        "pointer": ["records", idx, "relocations"],
                    },
                }
            )
        BODIES.write_bytes(bytes(bodies_buf))
        RECORDS.write_text(
            json.dumps(
                {
                    "target": "node115",
                    "target_sha256": TARGET_SHA256,
                    "bodies_sha256": sha256_bytes(bytes(bodies_buf)),
                    "records": records,
                },
                indent=2,
            )
            + "\n"
        )
        SHARD.write_text(json.dumps({"schema_version": 1, "windows": windows}, separators=(",", ":")) + "\n")
        print(f"EXTRACTED: {len(records)} functions, {len(bodies_buf)} bytes")

    if args.rebuild:
        with tempfile.TemporaryDirectory(prefix="agy-wire-rebuild-") as td:
            cargo_home = Path(td) / "cargo-home"
            cargo_home.mkdir()
            b1 = build_once(PROBE, Path(td) / "t1", cargo_home)
            b2 = build_once(PROBE, Path(td) / "t2", cargo_home)
            committed_bodies = BODIES.read_bytes()
            committed_records = json.loads(RECORDS.read_text())["records"]
            rec_by_id = {r["id"]: r for r in committed_records}
            for spec in SPECS:
                _, body1, rels1, elf1 = b1[spec["id"]]
                _, body2, rels2, _ = b2[spec["id"]]
                assert body1 == body2, f"{spec["id"]}: non-deterministic double-build"
                c1 = [(r["offset"], r["width"], r["kind"], r["addend"]) for r in rels1]
                c2 = [(r["offset"], r["width"], r["kind"], r["addend"]) for r in rels2]
                assert c1 == c2, f"{spec["id"]}: non-deterministic relocations"
                verify_jump_tables(spec, elf1, rels1, node_elf)
                rec = rec_by_id[spec["id"]]
                comm_body = committed_bodies[rec["source_offset"] : rec["source_offset"] + rec["length"]]
                assert body1 == comm_body, f"{spec["id"]}: rebuilt body differs from committed bodies.bin"
            run_source_mutation_control(cargo_home, node_elf)
        print("REBUILD PASS: deterministic double-build + jump-table check + source-mutation control")

    if args.check:
        meta = json.loads(RECORDS.read_text())
        assert meta["target_sha256"] == TARGET_SHA256
        bodies = BODIES.read_bytes()
        assert sha256_bytes(bodies) == meta["bodies_sha256"]
        records = meta["records"]
        shard = json.loads(SHARD.read_text())
        assert len(shard["windows"]) == len(records) == len(SPECS)
        total_bytes = 0
        total_raw = 0
        total_fixed = 0
        total_relocs = 0
        pkt_ev = str(RECORDS.relative_to(ROOT))
        for rec, win in zip(records, shard["windows"]):
            assert "dependency" not in win, "first-party window must omit dependency"
            va = rec["start"] if isinstance(rec["start"], int) else int(rec["start"], 16)
            end = rec["end"] if isinstance(rec["end"], int) else int(rec["end"], 16)
            assert win["start"] == va and win["end"] == end
            orig = win
            while orig.get("evidence") != pkt_ev and "prior_candidate" in orig:
                orig = orig["prior_candidate"]
            assert orig.get("evidence") == pkt_ev
            assert orig["source"]["offset"] == rec["source_offset"]
            src = bodies[rec["source_offset"] : rec["source_offset"] + rec["length"]]
            tgt = node_elf.read_va(va, rec["length"])
            assert sha256_bytes(src) == rec["source_body_sha256"] == orig["source"]["body_sha256"]
            assert sha256_bytes(tgt) == rec["target_body_sha256"] == win["target_body_sha256"]
            raw_eq, fixed_total, diffs = compare_body(src, tgt, rec["relocations"])
            assert len(diffs) == 0, f"{rec["id"]} has {len(diffs)} diffs"
            assert raw_eq == rec["raw_equal_bytes"] and fixed_total == rec["fixed_bytes"]
            total_bytes += rec["length"]
            total_raw += raw_eq
            total_fixed += fixed_total
            total_relocs += len(rec["relocations"])
        flips, rdrops, shifts = run_negative_controls(records, bodies, node_elf)
        print(
            f"PASS: {len(records)} functions, {total_bytes} bytes "
            f"({total_raw}/{total_bytes} raw-equal, {total_fixed}/{total_fixed} fixed-equal outside {total_relocs} relocations; "
            f"controls: {flips} fixed-byte flips, {rdrops} reloc-drop, {shifts} shift-window)"
        )


if __name__ == "__main__":
    main()
