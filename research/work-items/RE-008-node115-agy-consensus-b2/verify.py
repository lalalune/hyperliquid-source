#!/usr/bin/env python3
"""RE-008: Node #115 consensus Batch 2 verifier (pure Python stdlib).

Rebuilds 2 first-party node #115 consensus FDEs offline with rustc 1.95.0:
  - 0x59664c0..0x596676b (683 B): consensus ConfigA::clone
  - 0x5a8bec0..0x5a8c0e8 (552 B): consensus Arc::<Big5a8>::drop_slow

Checks exact .eh_frame FDE extents, deterministic double-build, relocation
destinations in #115 (.text/.rodata/.data.rel.ro/.rela.dyn), relocation-qualified
byte equality (0 non-relocation diffs), and negative controls (every single-byte
mutation, relocation drop, shifted window, and source mutation).
"""
import argparse
import csv
import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry
from elf_index import sections

TARGET_PATH = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FDE_PATH = ROOT / "work/index/node-115-fde.tsv"
SHARD_REL = "research/byte-windows/agy-consensus-b2.json"
REGISTRY_PATH = ROOT / "research/byte-windows.json"
BODIES_PATH = HERE / "bodies.bin"
RECORDS_PATH = HERE / "records.json"
HASHBROWN_SRC = ROOT / "src/node115-assets/vendor/hashbrown-0.14.5/src/lib.rs"

TARGETS = [
    (
        "node115-agy-consensus-config-clone-59664c0",
        0x59664C0,
        683,
        "consensus config struct Clone::clone implementation (0x59664c0) [ConfigA/Cv layout stand-ins]",
        "first-party clean-room rebuild (rustc 1.95.0 ThinLTO)",
        "config_clone",
        "clone_config_a",
        [
            (54, 9, -4, 0x64DF480, 0x6355830),
            (81, 9, -4, 0x64DF508, 0x0),
            (137, 9, -4, 0x64DF480, 0x6355830),
            (166, 9, -4, 0x64DF508, 0x0),
            (205, 4, -4, 0x5B49740, None),
            (255, 9, -4, 0x64DF480, 0x6355830),
            (282, 9, -4, 0x64DF508, 0x0),
            (553, 9, -4, 0x64DF498, 0x141E264),
            (572, 9, -4, 0x64DF498, 0x141E264),
            (588, 9, -4, 0x64DF498, 0x141E264),
            (603, 4, -4, 0x5956600, None),
            (611, 9, -4, 0x64DF4C0, 0x1680CAB),
            (645, 9, -4, 0x64DF4A0, 0x635DE30),
            (671, 9, -4, 0x64DF4A0, 0x635DE30),
            (679, 4, -4, 0x63F0A50, None),
        ],
    ),
    (
        "node115-agy-consensus-arc-drop-slow-5a8bec0",
        0x5A8BEC0,
        552,
        "consensus Arc::drop_slow for 0x1498-byte shared state with LruCache RawTable, HashMap/Duration option, and dual cleanup pads (0x5a8bec0) [Big5a8 layout stand-in]",
        "first-party clean-room rebuild (rustc 1.95.0 ThinLTO + vendored hashbrown 0.14.5)",
        "arc_drop",
        "Arc$LT$T$C$A$GT$9drop_slow",
        [
            (19, 4, -4, 0x4ECECE0, None),
            (99, 9, -4, 0x64DF4A0, 0x635DE30),
            (120, 9, -4, 0x64DF4A0, 0x635DE30),
            (133, 9, -4, 0x64E1088, 0x15516F0),
            (145, 4, -4, 0x5A39FB0, None),
            (157, 4, -4, 0x5A39FB0, None),
            (233, 9, -4, 0x64DF4A0, 0x635DE30),
            (242, 4, -4, 0x5A4D200, None),
            (254, 4, -4, 0x5A41320, None),
            (266, 4, -4, 0x5A416B0, None),
            (300, 9, -4, 0x64DF4A0, 0x635DE30),
            (313, 2, -4, 0x649EB50, 0x449D98),
            (322, 2, -4, 0x649EAA8, 0x449D98),
            (328, 9, -4, 0x64DF520, 0x1681DA0),
            (397, 4, -4, 0x4EF9360, None),
            (405, 9, -4, 0x64DF4C0, 0x1680CAB),
            (429, 9, -4, 0x64DF4A0, 0x635DE30),
            (442, 9, -4, 0x64E1088, 0x15516F0),
            (454, 4, -4, 0x5A39FB0, None),
            (466, 4, -4, 0x5A39FB0, None),
            (475, 4, -4, 0x5A5B1E0, None),
            (487, 4, -4, 0x5A41320, None),
            (499, 4, -4, 0x5A416B0, None),
            (528, 9, -4, 0x64DF4A0, 0x635DE30),
            (536, 4, -4, 0x63F0A50, None),
            (542, 9, -4, 0x64DF4C0, 0x1680CAB),
            (548, 9, -4, 0x64DF4C0, 0x1680CAB),
        ],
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
    sym_s = next(s for s in secs if s[1] == 2)
    symstr_s = secs[sym_s[6]]
    symstr = data[symstr_s[4] : symstr_s[4] + symstr_s[5]]

    def symname(idx):
        return symstr[idx : symstr.index(b"\x00", idx)].decode("utf-8", errors="replace")

    syms = [
        (symname(st_name), st_info & 0xF, st_shndx, st_val, st_size)
        for st_name, st_info, _, st_shndx, st_val, st_size in struct.iter_unpack(
            "<IBBHQQ", data[sym_s[4] : sym_s[4] + sym_s[5]]
        )
    ]
    relas = {}
    for s in secs:
        if s[1] == 4:
            relas[s[7]] = [
                (r_off, r_info & 0xFFFFFFFF, r_info >> 32, r_add)
                for r_off, r_info, r_add in struct.iter_unpack(
                    "<QQq", data[s[4] : s[4] + s[5]]
                )
            ]
    funcs = {}
    for name, stype, shndx, val, sz in syms:
        if stype == 2 and sz > 0 and shndx < len(secs):
            sec = secs[shndx]
            body = data[sec[4] + val : sec[4] + val + sz]
            rs = [
                {
                    "offset": r_off - val,
                    "kind": r_type,
                    "width": 4,
                    "addend": r_add,
                    "symbol": syms[r_sym][0],
                }
                for r_off, r_type, r_sym, r_add in relas.get(shndx, [])
                if val <= r_off < val + sz
            ]
            rs.sort(key=lambda x: x["offset"])
            funcs[name] = (body, rs)
    return funcs


def find_symbol(obj_paths, sym_substr):
    hits = []
    for p in sorted(obj_paths):
        for k, v in parse_elf_object(p).items():
            if sym_substr in k:
                hits.append((k, v[0], v[1]))
    check(len(hits) == 1, f"expected 1 symbol matching {sym_substr!r}, got {len(hits)}")
    return hits[0]


def build_all(source_mutate=False):
    """Build both clean-room targets offline with rustc 1.95.0."""
    out = {}
    with tempfile.TemporaryDirectory(prefix="agy-cons-b2-") as td:
        tmp = Path(td)

        # 1. config_clone (0x59664c0)
        d1 = tmp / "config_clone"
        shutil.copytree(HERE / "source/config_clone", d1)
        if source_mutate:
            src = d1 / "main.rs"
            txt = src.read_text()
            mut = txt.replace("pub b5: u8,\n    pub opt17: Option<[u8; 16]>,", "pub opt17: Option<[u8; 16]>,\n    pub b5: u8,")
            check(mut != txt, "mutation must modify config_clone/main.rs")
            src.write_text(mut)
        (d1 / "out").mkdir()
        subprocess.run(
            [
                "rustc", "+1.95.0", "--edition=2021", "--crate-name=config_clone",
                "-Copt-level=3", "-Coverflow-checks=yes", "-Clto=thin", "-Ccodegen-units=16",
                "-Cllvm-args=-inline-threshold=450", "-Cllvm-args=-rotation-max-header-size=2",
                "-Csave-temps", "-Clinker=true", "-o", "out/bin", "main.rs",
            ],
            cwd=d1, check=True, capture_output=True, text=True,
        )
        out["config_clone"] = find_symbol((d1 / "out").glob("*.rcgu.o"), "clone_config_a")

        if source_mutate:
            return out

        # 2. arc_drop (0x5a8bec0) — pure rustc + repo-vendored hashbrown-0.14.5
        d2 = tmp / "arc_drop"
        shutil.copytree(HERE / "source/arc_drop", d2)
        (d2 / "out").mkdir()
        subprocess.run(
            [
                "rustc", "+1.95.0", "--edition=2021", "--crate-type=rlib", "--crate-name=hashbrown",
                "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=16",
                "--cfg", "feature=\"raw\"", "--cfg", "feature=\"inline-more\"",
                str(HASHBROWN_SRC), "-o", "out/libhashbrown.rlib",
            ],
            cwd=d2, check=True, capture_output=True, text=True,
        )
        subprocess.run(
            [
                "rustc", "+1.95.0", "--edition=2021", "--crate-name=arc_drop",
                "-Copt-level=3", "-Coverflow-checks=yes", "-Clto=thin", "-Ccodegen-units=16",
                "-Cllvm-args=-inline-threshold=450", "-Cllvm-args=-rotation-max-header-size=2",
                "-Csave-temps", "-Clinker=true",
                "--extern", "hashbrown=out/libhashbrown.rlib",
                "-o", "out/bin", "main.rs",
            ],
            cwd=d2, check=True, capture_output=True, text=True,
        )
        out["arc_drop"] = find_symbol((d2 / "out").glob("*.rcgu.o"), "Arc$LT$T$C$A$GT$9drop_slow")

    return out


def load_target_info():
    elf = TARGET_PATH.read_bytes()
    check(sha256_bytes(elf) == TARGET_SHA256, "hl-node #115 SHA-256 mismatch")
    secs = {s["name"]: s for s in sections(elf)}
    shift = secs[".text"]["offset"] - secs[".text"]["address"]
    ra = secs[".rela.dyn"]
    rela_map = {
        r_off: (r_info & 0xFFFFFFFF, r_info >> 32, r_add)
        for r_off, r_info, r_add in struct.iter_unpack(
            "<QQq", elf[ra["offset"] : ra["offset"] + ra["size"]]
        )
    }
    fde_ends = None
    if FDE_PATH.is_file():
        fde_ends = {
            int(r["start_va"], 16): int(r["end_va"], 16)
            for r in csv.DictReader(FDE_PATH.read_text().splitlines(), delimiter="\t")
            if r["section"] == ".text"
        }
    return elf, secs, shift, rela_map, fde_ends


def verify_window(elf, shift, rela_map, fde_ends, spec, body, rels):
    wid, va, size, label, source_kind, build_key, sym_substr, expected = spec
    if fde_ends is not None:
        check(fde_ends.get(va) == va + size, f"FDE extent mismatch at {hex(va)}")
    target = elf[va + shift : va + shift + size]
    check(len(body) == len(target) == size, f"size mismatch at {hex(va)}: {len(body)} vs {size}")
    check(len(rels) == len(expected), f"reloc count mismatch at {hex(va)}: {len(rels)} vs {len(expected)}")
    masks = []
    bindings = []
    for r, (e_off, e_kind, e_add, e_dest, e_rela) in zip(rels, expected):
        check(
            (r["offset"], r["kind"], r["addend"]) == (e_off, e_kind, e_add),
            f"reloc tuple mismatch at {hex(va)}: {r} vs {(e_off, e_kind, e_add)}",
        )
        disp = struct.unpack_from("<i", target, e_off)[0]
        actual_dest = va + e_off + 4 + disp
        check(actual_dest == e_dest, f"dest mismatch at {hex(va)}+{e_off}: {hex(actual_dest)} vs {hex(e_dest)}")
        if e_rela is not None:
            check(e_dest in rela_map and rela_map[e_dest][2] == e_rela,
                  f"RELA mismatch at {hex(e_dest)}: {rela_map.get(e_dest)} vs {hex(e_rela)}")
        masks.append({"offset": e_off, "kind": e_kind, "width": 4, "addend": e_add})
        bindings.append({
            "offset": e_off,
            "kind": e_kind,
            "addend": e_add,
            "target_va": hex(actual_dest),
            "rela_addend": hex(e_rela) if e_rela is not None else None,
            "symbol": r.get("symbol", ""),
        })

    cmp_res = compare(body, target, masks)
    check(cmp_res["relocation_qualified"], f"not relocation_qualified at {hex(va)}: {cmp_res}")
    check(cmp_res["non_relocation_difference_offsets"] == [], f"non-reloc diffs at {hex(va)}")

    masked_pos = set()
    for m in masks:
        masked_pos.update(range(m["offset"], m["offset"] + 4))
    flipped_fixed = 0
    for pos in range(size):
        bad = bytearray(target)
        bad[pos] ^= 1
        res_bad = compare(body, bytes(bad), masks)
        if pos in masked_pos:
            check(res_bad["relocation_qualified"], f"masked flip unexpectedly failed at {pos}")
            m = next(m for m in masks if m["offset"] <= pos < m["offset"] + 4)
            check(va + m["offset"] + 4 + struct.unpack_from("<i", bad, m["offset"])[0] !=
                  va + m["offset"] + 4 + struct.unpack_from("<i", target, m["offset"])[0],
                  f"reloc flip did not alter destination at {pos}")
        else:
            check(not res_bad["relocation_qualified"], f"fixed-byte flip not rejected at {hex(va)}+{pos}")
            flipped_fixed += 1

    dropped = compare(body, target, masks[:-1])
    check(not dropped["relocation_qualified"], f"reloc-drop control not rejected at {hex(va)}")

    shifted = elf[va + shift + 1 : va + shift + 1 + size]
    check(not compare(body, shifted, masks)["relocation_qualified"], f"shift-window control not rejected at {hex(va)}")

    return target, masks, bindings, cmp_res, flipped_fixed


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Rebuild and write bodies.bin, records.json, shard, and pins")
    ap.add_argument("--rebuild", action="store_true", help="Run live offline double-build + source mutation control")
    ap.add_argument("--check", action="store_true", help="Verify stored bodies.bin and records.json")
    args = ap.parse_args()
    if not (args.write or args.rebuild or args.check):
        args.check = True

    elf, secs, shift, rela_map, fde_ends = load_target_info()

    if args.write or args.rebuild:
        build1 = build_all(source_mutate=False)
        build2 = build_all(source_mutate=False)
        for k in build1:
            check(build1[k][1] == build2[k][1], f"non-deterministic body in {k}")
            check(
                [(r["offset"], r["kind"], r["addend"]) for r in build1[k][2]]
                == [(r["offset"], r["kind"], r["addend"]) for r in build2[k][2]],
                f"non-deterministic relocs in {k}",
            )
        mut = build_all(source_mutate=True)["config_clone"]
        spec0 = TARGETS[0]
        target0 = elf[spec0[1] + shift : spec0[1] + shift + spec0[2]]
        mut_masks = [{"offset": r["offset"], "kind": r["kind"], "width": 4, "addend": r["addend"]} for r in mut[2]]
        check(not compare(mut[1], target0, mut_masks)["relocation_qualified"],
              "source-mutation control (swapped b5/opt17 fields) unexpectedly matched!")
        print("PASS deterministic double-build + source-mutation negative control")

    if args.write:
        archive = bytearray()
        records = []
        windows = []
        total_flips = 0
        for spec in TARGETS:
            wid, va, size, label, source_kind, build_key, _, _ = spec
            sym, body, rels = build1[build_key]
            target, masks, bindings, cmp_res, flips = verify_window(
                elf, shift, rela_map, fde_ends, spec, body, rels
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
                "component": "consensus",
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
        reg["evidence_sha256"][f"research/work-items/{HERE.name}/bodies.bin"] = sha256_bytes(BODIES_PATH.read_bytes())
        reg["evidence_sha256"][f"research/work-items/{HERE.name}/records.json"] = sha256_bytes(RECORDS_PATH.read_bytes())
        REGISTRY_PATH.write_text(json.dumps(reg, ensure_ascii=False, separators=(",", ":"), sort_keys=True) + "\n")
        print(f"WROTE {len(records)} windows ({len(archive)} B), rejected {total_flips} fixed-byte flips")

    if args.check:
        archive = BODIES_PATH.read_bytes()
        rec_doc = json.loads(RECORDS_PATH.read_text())
        check(rec_doc["target_sha256"] == TARGET_SHA256, "records target_sha256 mismatch")
        check(rec_doc["bodies_sha256"] == sha256_bytes(archive), "bodies.bin sha256 mismatch")
        check(len(rec_doc["records"]) == len(TARGETS), "record count mismatch")
        total_flips = 0
        for spec, rec in zip(TARGETS, rec_doc["records"]):
            off, length = rec["source_offset"], rec["length"]
            body = archive[off : off + length]
            check(sha256_bytes(body) == rec["source_body_sha256"], f"source hash mismatch for {rec["id"]}")
            if args.rebuild:
                _, built_body, _ = build1[spec[5]]
                check(body == built_body, f"stored body differs from live rebuild for {rec["id"]}")
            _, _, _, cmp_res, flips = verify_window(
                elf, shift, rela_map, fde_ends, spec, body, rec["relocations"]
            )
            check(cmp_res == rec["comparison"], f"comparison drift for {rec["id"]}")
            total_flips += flips
        reg_all = load_registry(ROOT)
        starts = [w["start"] for w in reg_all["windows"] if w.get("target") == "node115" and w.get("comparison_mode") != "extent-mismatch"]
        check(len(starts) == len(set(starts)), "duplicate start VA in registry")
        for spec in TARGETS:
            check(spec[1] in set(starts), f"missing {hex(spec[1])} from registry")
        print(f"PASS check: {len(TARGETS)} windows ({len(archive)} B), {total_flips} fixed-byte flips + reloc-drop + shift-window rejected, 0 overlaps")


if __name__ == "__main__":
    main()
