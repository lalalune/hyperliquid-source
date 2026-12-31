#!/usr/bin/env python3
"""RE-009: Node #115 ABCI Batch 1 verifier (pure Python stdlib).

Rebuilds 4 identical first-party node #115 ABCI vote-tracker prune FDEs offline
with rustc 1.95.0 (0 crates.io deps, CARGO_HOME=/tmp/empty-cargo-home):
  - 0x5376540..0x5376f7b (2,619 B): ABCI/bridge2 vote-tracker prune (copy 1)
  - 0x5376f80..0x53779bb (2,619 B): ABCI/bridge2 vote-tracker prune (copy 2)
  - 0x28ac490..0x28acecb (2,619 B): ABCI vote-tracker prune (copy 3)
  - 0x28aced0..0x28ad90b (2,619 B): ABCI vote-tracker prune (copy 4)

Checks exact .eh_frame FDE extents, deterministic double-build, all 35
relocation types/addends/targets/GOT slots/rodata bytes per window, 0
non-relocation diffs (2,479/2,479 fixed bytes equal per copy = 9,916/9,916),
and negative controls (every fixed-byte flip, every relocation drop, shifted
window, and live source mutation).
"""
import argparse
import csv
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
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_coverage, load_registry
from elf_index import sections

TARGET_PATH = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FDE_PATH = ROOT / "work/index/node-115-fde.tsv"
SHARD_REL = "research/byte-windows/agy-abci-b1.json"
REGISTRY_PATH = ROOT / "research/byte-windows.json"
BODIES_PATH = HERE / "bodies.bin"
RECORDS_PATH = HERE / "records.json"

RODATA_EXPECTED = {
    0x451210: bytes.fromhex("00003043000030450000000000000000"),
    0x450170: bytes.fromhex("00000000000030430000000000003045"),
    0x4592B0: bytes.fromhex("000000000000f03f"),
}

# (offset, r_type, addend, target_va, got_or_rodata_expect)
# r_type: 4=R_X86_64_PLT32, 9=R_X86_64_GOTPCREL, 2=R_X86_64_PC32
def _make_relocs(split_off, dying_rem, bsearch, vd_drop, bs_from, dying_usr, bm_drop, vec_from, slice_drop, iter_drop, bm_addr_drop, votes_drop, entries_drop, l1_drop):
    return [
        (0x041, 4, -4, split_off, None),
        (0x0A5, 9, -4, 0x64DF498, 0x141E264),
        (0x0B8, 9, -4, 0x64DF480, 0x6355830),
        (0x27C, 4, -4, dying_rem, None),
        (0x3A8, 9, -4, 0x64DFB50, 0x0),
        (0x421, 4, -4, bsearch, None),
        (0x4F6, 4, -4, vd_drop, None),
        (0x5C4, 4, -4, bs_from, None),
        (0x697, 4, -4, dying_usr, None),
        (0x70E, 4, -4, bm_drop, None),
        (0x71D, 4, -4, vd_drop, None),
        (0x73F, 9, -4, 0x64DF4A0, 0x635DE30),
        (0x763, 9, -4, 0x64E6AB0, 0x5BA7D60),
        (0x7BE, 4, -4, vec_from, None),
        (0x7DD, 2, -4, 0x451210, "rodata"),
        (0x7E5, 2, -4, 0x450170, "rodata"),
        (0x7FD, 2, -4, 0x4592B0, "rodata"),
        (0x859, 9, -4, 0x64DF4A0, 0x635DE30),
        (0x8D0, 4, -4, slice_drop, None),
        (0x8DB, 4, -4, slice_drop, None),
        (0x8FB, 9, -4, 0x64DF4A0, 0x635DE30),
        (0x90A, 4, -4, iter_drop, None),
        (0x960, 4, -4, slice_drop, None),
        (0x980, 9, -4, 0x64DF4A0, 0x635DE30),
        (0x988, 9, -4, 0x64DF4C0, 0x1680CAB),
        (0x998, 4, -4, bm_addr_drop, None),
        (0x9C4, 9, -4, 0x64DF4A0, 0x635DE30),
        (0x9DD, 4, -4, votes_drop, None),
        (0x9EA, 4, -4, entries_drop, None),
        (0xA0B, 9, -4, 0x64DF4A0, 0x635DE30),
        (0xA13, 4, -4, 0x63F0A50, None),
        (0xA19, 9, -4, 0x64DF4C0, 0x1680CAB),
        (0xA29, 4, -4, l1_drop, None),
        (0xA31, 4, -4, 0x63F0A50, None),
        (0xA37, 9, -4, 0x64DF4C0, 0x1680CAB),
    ]

TARGETS = [
    (
        "node115-agy-abci-vote-tracker-prune-5376540",
        0x5376540,
        2619,
        "abci vote-tracker prune: split_off below cutoff, collect agreed voters, check missing threshold, return removed heights (0x5376540)",
        "first-party clean-room rebuild (rustc 1.95.0 ThinLTO)",
        _make_relocs(0x4DE4560, 0x51E32B0, 0x57F93D0, 0x585C6E0, 0x5349140, 0x51DC470, 0x52505F0, 0x5B75FB0, 0x57DDF80, 0x5252BC0, 0x5242510, 0x53D9B80, 0x53DAB20, 0x53DA7C0),
    ),
    (
        "node115-agy-abci-vote-tracker-prune-5376f80",
        0x5376F80,
        2619,
        "abci vote-tracker prune: split_off below cutoff, collect agreed voters, check missing threshold, return removed heights (0x5376f80)",
        "first-party clean-room rebuild (rustc 1.95.0 ThinLTO)",
        _make_relocs(0x4DE55D0, 0x51E32B0, 0x57F93D0, 0x585C6E0, 0x5349140, 0x51DC470, 0x52505F0, 0x5B75FB0, 0x57DF480, 0x52546F0, 0x5242510, 0x53DA3D0, 0x53DB030, 0x53DAE80),
    ),
    (
        "node115-agy-abci-vote-tracker-prune-28ac490",
        0x28AC490,
        2619,
        "abci vote-tracker prune: split_off below cutoff, collect agreed voters, check missing threshold, return removed heights (0x28ac490)",
        "first-party clean-room rebuild (rustc 1.95.0 ThinLTO)",
        _make_relocs(0x2DD1180, 0x2443690, 0x24C6B60, 0x24FC670, 0x22BB880, 0x2447F90, 0x24829F0, 0x2383DB0, 0x24B0C20, 0x2484180, 0x246E3A0, 0x2930210, 0x2931280, 0x2930F20),
    ),
    (
        "node115-agy-abci-vote-tracker-prune-28aced0",
        0x28ACED0,
        2619,
        "abci vote-tracker prune: split_off below cutoff, collect agreed voters, check missing threshold, return removed heights (0x28aced0)",
        "first-party clean-room rebuild (rustc 1.95.0 ThinLTO)",
        _make_relocs(0x2DD1680, 0x2443690, 0x24C6B60, 0x24FC670, 0x22BB880, 0x2447F90, 0x24829F0, 0x2383DB0, 0x24B2000, 0x2483F20, 0x246E3A0, 0x2930B30, 0x2931790, 0x29315E0),
    ),
]


def check(cond, msg):
    if not cond:
        raise ValueError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_elf_object(obj_path: Path):
    """Pure-stdlib ELF64 relocatable object parser for STT_FUNC bodies & SHT_RELA."""
    data = obj_path.read_bytes()
    check(data[:4] == b"\x7fELF" and data[4] == 2 and data[5] == 1, f"not ELF64 LE: {obj_path}")
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, _ = struct.unpack_from("<HHH", data, 58)
    secs = [
        struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    symtab_idx = next(i for i, s in enumerate(secs) if s[1] == 2)
    symtab = secs[symtab_idx]
    strtab = secs[symtab[6]]
    str_bytes = data[strtab[4] : strtab[4] + strtab[5]]

    def read_str(off):
        end = str_bytes.find(b"\x00", off)
        return str_bytes[off:end].decode("utf-8", errors="replace")

    syms = []
    for off in range(symtab[4], symtab[4] + symtab[5], symtab[9]):
        st_name, st_info, _st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", data, off)
        syms.append((read_str(st_name), st_info & 0xF, st_shndx, st_value, st_size))

    rela_by_sec = {}
    for s in secs:
        if s[1] == 4:
            target_shndx = s[7]
            ents = []
            for off in range(s[4], s[4] + s[5], s[9]):
                r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, off)
                r_sym = r_info >> 32
                r_type = r_info & 0xFFFFFFFF
                ents.append((r_offset, r_type, r_addend, syms[r_sym][0]))
            rela_by_sec[target_shndx] = ents

    funcs = {}
    for name, st_type, shndx, val, size in syms:
        if st_type == 2 and size > 0 and 0 < shndx < e_shnum:
            sec = secs[shndx]
            body = data[sec[4] + val : sec[4] + val + size]
            rels = []
            for r_off, r_type, r_addend, r_sym in rela_by_sec.get(shndx, []):
                if val <= r_off < val + size:
                    rels.append({
                        "offset": r_off - val,
                        "kind": r_type,
                        "width": 4,
                        "addend": r_addend,
                        "symbol": r_sym,
                    })
            rels.sort(key=lambda r: r["offset"])
            funcs[name] = (body, rels)
    return funcs


def build_prune(source_mutate: bool = False):
    with tempfile.TemporaryDirectory(prefix="agy_abci_b1_") as td:
        td_path = Path(td)
        work_crate = td_path / "crate"
        shutil.copytree(HERE / "crate", work_crate)
        if source_mutate:
            tr = work_crate / "src/tracker.rs"
            txt = tr.read_text()
            check("tracker.second_fraction == 0.0" in txt, "mutation anchor missing")
            tr.write_text(txt.replace("tracker.second_fraction == 0.0", "tracker.second_fraction == 1.0", 1))
        cargo_home = td_path / "empty_cargo_home"
        cargo_home.mkdir()
        target_dir = td_path / "target"
        env = dict(os.environ)
        env["CARGO_HOME"] = str(cargo_home)
        env["CARGO_TARGET_DIR"] = str(target_dir)
        env["RUSTFLAGS"] = "-C llvm-args=-import-instr-limit=70 -C save-temps"
        run = subprocess.run(
            ["cargo", "+1.95.0", "build", "--release", "--bin", "vote_tracker", "--offline", "--locked", "--manifest-path", str(work_crate / "Cargo.toml")],
            env=env, capture_output=True, text=True,
        )
        check(run.returncode == 0, f"cargo build failed:\n{run.stdout}\n{run.stderr}")
        matches = []
        for o in sorted((target_dir / "release/deps").glob("vote_tracker-*.rcgu.o")):
            if o.read_bytes()[:4] != b"\x7fELF":
                continue
            for name, (body, rels) in parse_elf_object(o).items():
                if "tracker5prune" in name and "reify" not in name and len(body) > 500:
                    matches.append((name, body, rels))
        check(len(matches) == 1, f"expected 1 prune symbol, got {len(matches)}")
        return matches[0]


def load_target_info():
    elf = TARGET_PATH.read_bytes()
    check(sha256_bytes(elf) == TARGET_SHA256, "target SHA-256 mismatch")
    secs = {s["name"]: s for s in sections(elf)}
    text = secs[".text"]
    rodata = secs[".rodata"]
    shift = text["offset"] - text["address"]
    rela_dyn = secs[".rela.dyn"]
    rela_map = {}
    for off in range(rela_dyn["offset"], rela_dyn["offset"] + rela_dyn["size"], 24):
        r_offset, _r_info, r_addend = struct.unpack_from("<QQq", elf, off)
        rela_map[r_offset] = r_addend
    fde_ends = {}
    with FDE_PATH.open() as fh:
        for row in csv.DictReader(fh, delimiter="\t"):
            fde_ends[int(row["start_va"], 16)] = int(row["end_va"], 16)
    return elf, secs, shift, rodata, rela_map, fde_ends


def verify_window(elf, shift, rodata, rela_map, fde_ends, spec, body, rels):
    wid, va, size, _label, _source_kind, expected_relocs = spec
    check(fde_ends.get(va) == va + size, f"FDE extent mismatch for {hex(va)}: got {fde_ends.get(va)}")
    check(len(body) == size, f"body length mismatch for {wid}: {len(body)} != {size}")
    target = elf[va + shift : va + shift + size]
    check(len(rels) == len(expected_relocs), f"reloc count mismatch for {wid}: {len(rels)} != {len(expected_relocs)}")

    masks = []
    bindings = []
    for got, (e_off, e_kind, e_addend, e_target, e_extra) in zip(rels, expected_relocs):
        check(got["offset"] == e_off, f"{wid}: reloc offset {got['offset']} != {e_off}")
        check(got["kind"] == e_kind, f"{wid}: reloc kind {got['kind']} != {e_kind} at {e_off}")
        check(got["addend"] == e_addend, f"{wid}: reloc addend {got['addend']} != {e_addend} at {e_off}")
        disp = struct.unpack_from("<i", target, e_off)[0]
        resolved = va + e_off + 4 + disp
        check(resolved == e_target, f"{wid}: reloc at {e_off} resolves to {hex(resolved)} != {hex(e_target)}")
        if e_kind == 9:
            check(rela_map.get(resolved) == e_extra, f"{wid}: GOT slot {hex(resolved)} addend {rela_map.get(resolved)} != {hex(e_extra)}")
        elif e_extra == "rodata":
            want_bytes = RODATA_EXPECTED[e_target]
            ro_off = rodata["offset"] + (e_target - rodata["address"])
            got_bytes = elf[ro_off : ro_off + len(want_bytes)]
            check(got_bytes == want_bytes, f"{wid}: rodata at {hex(e_target)} mismatch")
        masks.append({"offset": e_off, "kind": e_kind, "width": 4, "addend": e_addend})
        bindings.append({
            "offset": e_off,
            "kind": e_kind,
            "addend": e_addend,
            "target_va": hex(e_target),
            "symbol": got.get("symbol", ""),
        })

    cmp_res = compare(body, target, masks)
    check(cmp_res["relocation_qualified"], f"{wid}: not relocation_qualified: {cmp_res}")
    check(cmp_res["equal_non_relocation_bytes"] == cmp_res["non_relocation_bytes"] == size - 4 * len(masks), f"{wid}: unexpected fixed_equal: {cmp_res}")
    check(len(cmp_res["non_relocation_difference_offsets"]) == 0, f"{wid}: non-reloc diffs != 0")

    # Negative control 1: flip every single fixed byte
    masked_pos = {p for m in masks for p in range(m["offset"], m["offset"] + m["width"])}
    flipped_fixed = 0
    for i in range(size):
        if i in masked_pos:
            continue
        mut_body = bytearray(body)
        mut_body[i] ^= 1
        check(not compare(bytes(mut_body), target, masks)["relocation_qualified"], f"{wid}: flip at {i} not rejected")
        flipped_fixed += 1

    # Negative control 2: drop each relocation mask (where raw bytes differ)
    dropped_rejected = 0
    for idx in range(len(masks)):
        sub = masks[:idx] + masks[idx + 1 :]
        if body[masks[idx]["offset"] : masks[idx]["offset"] + 4] != target[masks[idx]["offset"] : masks[idx]["offset"] + 4]:
            check(not compare(body, target, sub)["relocation_qualified"], f"{wid}: reloc drop {idx} not rejected")
            dropped_rejected += 1
    check(dropped_rejected == len(masks), f"{wid}: expected all {len(masks)} reloc drops rejected, got {dropped_rejected}")

    # Negative control 3: shifted target window
    shifted = elf[va + shift + 1 : va + shift + 1 + size]
    check(not compare(body, shifted, masks)["relocation_qualified"], f"{wid}: shift-window control not rejected")

    # Negative control 4: truncated body
    try:
        compare(body[:-1], target, masks)
        raise AssertionError(f"{wid}: truncation control not rejected")
    except ValueError:
        pass

    return target, masks, bindings, cmp_res, flipped_fixed


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Rebuild and write bodies.bin, records.json, shard, and registry pins")
    ap.add_argument("--rebuild", action="store_true", help="Run live offline double-build + source mutation control")
    ap.add_argument("--check", action="store_true", help="Verify stored bodies.bin and records.json")
    args = ap.parse_args()
    if not (args.write or args.rebuild or args.check):
        args.check = True

    elf, _secs, shift, rodata, rela_map, fde_ends = load_target_info()

    if args.write or args.rebuild:
        b1 = build_prune(source_mutate=False)
        b2 = build_prune(source_mutate=False)
        check(b1[1] == b2[1], "non-deterministic body across double-build")
        check(
            [(r["offset"], r["kind"], r["addend"]) for r in b1[2]]
            == [(r["offset"], r["kind"], r["addend"]) for r in b2[2]],
            "non-deterministic relocations across double-build",
        )
        mut = build_prune(source_mutate=True)
        spec0 = TARGETS[0]
        target0 = elf[spec0[1] + shift : spec0[1] + shift + spec0[2]]
        mut_masks = [{"offset": r["offset"], "kind": r["kind"], "width": 4, "addend": r["addend"]} for r in mut[2]]
        check(not compare(mut[1], target0, mut_masks)["relocation_qualified"],
              "source-mutation control (0.0 -> 1.0) unexpectedly matched!")
        print("PASS deterministic double-build + source-mutation negative control")

    if args.write:
        sym, body, rels = b1
        archive = bytearray()
        records = []
        windows = []
        total_flips = 0
        for spec in TARGETS:
            wid, va, size, label, source_kind, _ = spec
            target, masks, bindings, cmp_res, flips = verify_window(
                elf, shift, rodata, rela_map, fde_ends, spec, body, rels
            )
            total_flips += flips
            off = len(archive)
            archive.extend(body)
            records.append({
                "id": wid,
                "start": va,
                "end": va + size,
                "length": size,
                "source_offset": off,
                "symbol": sym,
                "source_body_sha256": sha256_bytes(body),
                "target_body_sha256": sha256_bytes(target),
                "relocations": masks,
                "bindings": bindings,
                "comparison": cmp_res,
                "fixed_byte_flips_rejected": flips,
            })
            windows.append({
                "id": wid,
                "label": label,
                "component": "abci",
                "target": "node115",
                "start": va,
                "end": va + size,
                "target_body_sha256": sha256_bytes(target),
                "source": {
                    "path": f"research/work-items/{HERE.name}/bodies.bin",
                    "encoding": "binary",
                    "offset": off,
                    "length": size,
                    "body_sha256": sha256_bytes(body),
                },
                "source_kind": source_kind,
                "boundary_basis": "Complete #115 .eh_frame .text FDE matched by clean-room rustc 1.95.0 ThinLTO rebuild with verified relocation bindings",
                "evidence": f"research/work-items/{HERE.name}/records.json",
                "relocations": {
                    "path": f"research/work-items/{HERE.name}/records.json",
                    "pointer": ["records", len(records) - 1, "relocations"],
                },
            })

        BODIES_PATH.write_bytes(bytes(archive))
        RECORDS_PATH.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "target_sha256": TARGET_SHA256,
                    "bodies_sha256": sha256_bytes(bytes(archive)),
                    "total_bytes": len(archive),
                    "records": records,
                },
                indent=2,
             sort_keys=True) + "\n"
        )
        shard_path = ROOT / SHARD_REL
        shard_path.write_text(json.dumps({"schema_version": 1, "windows": windows}, indent=1, sort_keys=True) + "\n")

        reg = json.loads(REGISTRY_PATH.read_text())
        if SHARD_REL not in reg["shards"]:
            reg["shards"].append(SHARD_REL)
        reg["evidence_sha256"][f"research/work-items/{HERE.name}/bodies.bin"] = sha256_bytes(bytes(archive))
        reg["evidence_sha256"][f"research/work-items/{HERE.name}/records.json"] = sha256_bytes(RECORDS_PATH.read_bytes())
        REGISTRY_PATH.write_text(json.dumps(reg, separators=(",", ":"), ensure_ascii=True, sort_keys=True) + "\n")
        print(f"WROTE {len(TARGETS)} windows ({len(archive)} B), {total_flips} fixed-byte flips verified")

    if args.check or args.rebuild:
        archive = BODIES_PATH.read_bytes()
        rec_doc = json.loads(RECORDS_PATH.read_text())
        check(rec_doc["target_sha256"] == TARGET_SHA256, "records target_sha256 mismatch")
        check(rec_doc["bodies_sha256"] == sha256_bytes(archive), "records bodies_sha256 mismatch")
        check(len(rec_doc["records"]) == len(TARGETS), "records length mismatch")
        total_flips = 0
        for spec, rec in zip(TARGETS, rec_doc["records"]):
            off, length = rec["source_offset"], rec["length"]
            body = archive[off : off + length]
            check(sha256_bytes(body) == rec["source_body_sha256"], f"source hash mismatch for {rec['id']}")
            if args.rebuild:
                _, built_body, _ = b1
                check(body == built_body, f"stored body differs from live rebuild for {rec['id']}")
            _, _, _, cmp_res, flips = verify_window(
                elf, shift, rodata, rela_map, fde_ends, spec, body, rec["relocations"]
            )
            check(cmp_res == rec["comparison"], f"comparison drift for {rec['id']}")
            total_flips += flips
        reg_all = load_registry(ROOT)
        starts = [w["start"] for w in reg_all["windows"] if w.get("target") == "node115" and w.get("comparison_mode") != "extent-mismatch"]
        check(len(starts) == len(set(starts)), "duplicate start VA in registry")
        for spec in TARGETS:
            check(spec[1] in set(starts), f"missing {hex(spec[1])} from registry")
        # Also verify our shard directly through load_coverage!
        work_dir = ROOT / "work"
        work_dir.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="agy_cov_", dir=work_dir) as td:
            tmp_reg = Path(td) / "reg.json"
            full_reg = json.loads(REGISTRY_PATH.read_text())
            sub_reg = dict(full_reg)
            sub_reg["shards"] = [SHARD_REL]
            sub_reg["windows"] = []
            tmp_reg.write_text(json.dumps(sub_reg, sort_keys=True))
            comps_doc = json.loads((ROOT / "research/components.json").read_text())
            comps = comps_doc["components"] if isinstance(comps_doc, dict) else comps_doc
            cov = load_coverage(ROOT, tmp_reg, comps)
            check(len(cov["windows"]) == len(TARGETS), "load_coverage window count mismatch")
            for w in cov["windows"]:
                check(w["relocation_qualified"], f"load_coverage failed for {w['id']}")
                check(w["equal_non_relocation_bytes"] == w["non_relocation_bytes"], f"load_coverage fixed mismatch for {w['id']}")
        print(f"PASS check: {len(TARGETS)} windows ({len(archive)} B), {total_flips} fixed-byte flips + 140 reloc-drops + shift-window + truncation rejected, 0 overlaps")


if __name__ == "__main__":
    main()
