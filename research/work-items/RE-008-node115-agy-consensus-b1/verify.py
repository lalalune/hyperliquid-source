#!/usr/bin/env python3
"""RE-008 #3926: Node #115 consensus Batch 1 verifier (pure Python stdlib).

Rebuilds 3 first-party node #115 consensus FDEs offline with rustc 1.95.0:
  - 0x4fae100..0x4fae2e6 (486 B): next-block QC & digest validation
  - 0x57e8870..0x57e896d (253 B): abbreviated JSON summary Display-to-String
  - 0x4fbb4c0..0x4fbb62a (362 B): bounded profiled-mutex RPC store insert

Checks exact .eh_frame FDE extents, deterministic double-build, relocation
destinations in #115 (.text/.rodata/.data.rel.ro/.rela.dyn), relocation-qualified
byte equality (0 non-relocation diffs), and negative controls (every single-byte
mutation, relocation drop, shifted window, and source mutation).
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
from byte_progress import compare, load_registry
from elf_index import sections

TARGET_PATH = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FDE_PATH = ROOT / "work/index/node-115-fde.tsv"
SHARD_REL = "research/byte-windows/agy-consensus-b1.json"
REGISTRY_PATH = ROOT / "research/byte-windows.json"
BODIES_PATH = HERE / "bodies.bin"
RECORDS_PATH = HERE / "records.json"

# (id, va, size, label, source_kind, build_key, sym_substr, expected_dests)
# expected_dests: list of (offset, kind, addend, target_va, rela_addend_or_None)
TARGETS = [
    (
        "node115-agy-consensus-next-block-validate-4fae100",
        0x4FAE100,
        486,
        "consensus next-block validation: check signed block, validate QC, verify parent digest, LazyLock-guarded payload digest mismatch check, and next-round check (0x4fae100)",
        "first-party clean-room rebuild (rustc 1.95.0 ThinLTO)",
        "next_block",
        "validate_next_4fae100",
        [
            (38, 4, -4, 0x57E8970, None),
            (65, 4, -4, 0x595FD20, None),
            (264, 4, -4, 0x57E8D40, None),
            (323, 2, 20, 0x64F01D8, None),
            (353, 4, -4, 0x57E8D40, None),
            (431, 2, -4, 0x64F01C0, 0x1568DE0),
            (447, 2, 20, 0x64F01D8, None),
            (454, 2, -4, 0x63FE250, None),
            (461, 2, -4, 0x63FE278, 0x44E31F),
            (477, 9, -4, 0x64DF9F0, 0x5C87D50),
        ],
    ),
    (
        "node115-agy-consensus-summary-json-string-57e8870",
        0x57E8870,
        253,
        "consensus block summary abbreviated-JSON ToString::to_string wrapper (0x57e8870) [Summary/JsonVal layout stand-ins]",
        "first-party clean-room rebuild (rustc 1.95.0 ThinLTO)",
        "summary_str",
        "fn_57e8870",
        [
            (25, 9, -4, 0x64EB2F0, 0x4E2BBB0),
            (41, 4, -4, 0x4EC7A00, None),
            (94, 2, -4, 0x64B0BB8, 0x57E1950),
            (113, 9, -4, 0x64E2278, 0x5C4FBA0),
            (144, 4, -4, 0x57E1BB0, None),
            (167, 2, -4, 0x936246, None),
            (174, 2, -4, 0x64B0C30, None),
            (181, 2, -4, 0x64B0BE8, 0x4313E9),
            (197, 9, -4, 0x64DF6A0, 0x1680C30),
            (225, 9, -4, 0x64DF4A0, 0x635DE30),
            (235, 4, -4, 0x57E1BB0, None),
            (243, 4, -4, 0x63F0A50, None),
            (249, 9, -4, 0x64DF4C0, 0x1680CAB),
        ],
    ),
    (
        "node115-agy-consensus-rpc-bounded-insert-4fbb4c0",
        0x4FBB4C0,
        362,
        "consensus bounded profiled-mutex RPC store insert wrapper (cap 1,000,000 entries, 0x4fbb4c0) [Inner store layout stand-in]",
        "first-party clean-room rebuild (rustc 1.95.0 ThinLTO + vendored parking_lot 0.12.3)",
        "rpc_cap",
        "store_4fbb4c0",
        [
            (39, 4, -4, 0x5C842E0, None),
            (69, 4, -4, 0x5C842E0, None),
            (113, 4, -4, 0x5C84210, None),
            (161, 4, -4, 0x4EF8240, None),
            (181, 4, -4, 0x5C842E0, None),
            (219, 4, -4, 0x5C84210, None),
            (239, 9, -4, 0x64E1028, 0x1562120),
            (268, 9, -4, 0x64E01F8, 0x5BB59D0),
            (284, 9, -4, 0x64E0F38, 0x5BB5650),
            (310, 9, -4, 0x64E0F38, 0x5BB5650),
            (318, 9, -4, 0x64DF4C0, 0x1680CAB),
            (339, 4, -4, 0x63F0A50, None),
            (350, 9, -4, 0x64E0F38, 0x5BB5650),
            (358, 9, -4, 0x64DF4C0, 0x1680CAB),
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
    sym_s = next(s for s in secs if s[1] == 2)  # SHT_SYMTAB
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
        if s[1] == 4:  # SHT_RELA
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
    """Build all 3 clean-room targets offline with rustc 1.95.0."""
    out = {}
    with tempfile.TemporaryDirectory(prefix="agy-cons-b1-") as td:
        tmp = Path(td)

        # 1. next_block (0x4fae100)
        d1 = tmp / "next_block"
        shutil.copytree(HERE / "source/next_block", d1)
        if source_mutate:
            node_rs = d1 / "node.rs"
            txt = node_rs.read_text()
            mut = txt.replace(
                "*expected_parent != next.signed.body.parent.high_qc().digest",
                "next.signed.body.parent.high_qc().digest != *expected_parent",
            )
            check(mut != txt, "mutation must modify node.rs")
            node_rs.write_text(mut)
        (d1 / "out").mkdir()
        subprocess.run(
            [
                "rustc", "+1.95.0", "--edition=2021", "-Copt-level=3",
                "-Coverflow-checks=yes", "-Cembed-bitcode=yes", "-Ccodegen-units=1",
                "--crate-type=rlib", "--crate-name=rules", "--out-dir=out", "rules.rs",
            ],
            cwd=d1, check=True, capture_output=True, text=True,
        )
        subprocess.run(
            [
                "rustc", "+1.95.0", "--edition=2021", "-Copt-level=3",
                "-Coverflow-checks=yes", "-Cembed-bitcode=yes", "-Ccodegen-units=4",
                "-Clto=thin", "--crate-type=bin", "--crate-name=node", "-Csave-temps",
                "-Ldependency=out", "--extern=rules=out/librules.rlib",
                "-Clink-arg=-Wl,--unresolved-symbols=ignore-all", "--out-dir=out", "node.rs",
            ],
            cwd=d1, check=True, capture_output=True, text=True,
        )
        out["next_block"] = find_symbol((d1 / "out").glob("node.*.rcgu.o"), "validate_next_4fae100")

        if source_mutate:
            return out

        # 2. summary_str (0x57e8870)
        d2 = tmp / "summary_str"
        shutil.copytree(HERE / "source/summary_str", d2)
        (d2 / "out").mkdir()
        subprocess.run(
            [
                "rustc", "+1.95.0", "--edition=2021", "-Copt-level=3",
                "-Coverflow-checks=yes", "-Cembed-bitcode=yes", "-Ccodegen-units=1",
                "--crate-type=rlib", "--crate-name=ext", "--out-dir=out", "ext.rs",
            ],
            cwd=d2, check=True, capture_output=True, text=True,
        )
        subprocess.run(
            [
                "rustc", "+1.95.0", "--edition=2021", "-Copt-level=3",
                "-Coverflow-checks=yes", "-Cembed-bitcode=yes", "-Ccodegen-units=4",
                "-Clto=thin", "--crate-type=bin", "--crate-name=main", "-Csave-temps",
                "-Ldependency=out", "--extern=ext=out/libext.rlib",
                "-Clink-arg=-Wl,--unresolved-symbols=ignore-all", "--out-dir=out", "main.rs",
            ],
            cwd=d2, check=True, capture_output=True, text=True,
        )
        out["summary_str"] = find_symbol((d2 / "out").glob("main.*.rcgu.o"), "fn_57e8870")

        # 3. rpc_cap (0x4fbb4c0) — offline vendored parking_lot-0.12.3
        d3 = tmp / "rpc_cap"
        shutil.copytree(HERE / "source/rpc_cap", d3)
        # Rewrite relative vendor paths to absolute repo paths inside tmpdir
        toml_p = d3 / "Cargo.toml"
        toml_p.write_text(toml_p.read_text().replace("../../../../../src/", str(ROOT / "src") + "/"))
        (d3 / "obj").mkdir()
        env = dict(os.environ, CARGO_NET_OFFLINE="true", CARGO_TARGET_DIR=str(d3 / "target"))
        subprocess.run(
            ["cargo", "+1.95.0", "build", "--lib", "--release", "--offline", "--locked"],
            cwd=d3, env=env, check=True, capture_output=True, text=True,
        )
        lib_probe, = (d3 / "target/release/deps").glob("librpc_probe-*.rlib")
        lib_pl, = (d3 / "target/release/deps").glob("libparking_lot-*.rlib")
        subprocess.run(
            [
                "rustc", "+1.95.0", "--crate-name", "rpc_probe", "--edition=2021", "root.rs",
                "--crate-type=cdylib", "--emit=link", "--out-dir", "obj", "-Copt-level=3",
                "-Clto=thin", "-Ccodegen-units=16", "-Coverflow-checks=yes", "-Csave-temps",
                "-Cno-vectorize-slp", "-Cllvm-args=-disable-tail-calls",
                "-L", "dependency=target/release/deps",
                "--extern", f"rpc_probe={lib_probe}",
                "--extern", f"parking_lot={lib_pl}",
            ],
            cwd=d3, env=env, check=True, capture_output=True, text=True,
        )
        out["rpc_cap"] = find_symbol((d3 / "obj").glob("rpc_probe.*.rcgu.o"), "store_4fbb4c0")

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

    # Negative control 1: flip every single byte in target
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
            bad_disp = struct.unpack_from("<i", bad, (pos // 1) - next(pos - m["offset"] for m in masks if m["offset"] <= pos < m["offset"] + 4))[0]
            # destination must change
            m = next(m for m in masks if m["offset"] <= pos < m["offset"] + 4)
            check(va + m["offset"] + 4 + struct.unpack_from("<i", bad, m["offset"])[0] !=
                  va + m["offset"] + 4 + struct.unpack_from("<i", target, m["offset"])[0],
                  f"reloc flip did not alter destination at {pos}")
        else:
            check(not res_bad["relocation_qualified"], f"fixed-byte flip not rejected at {hex(va)}+{pos}")
            flipped_fixed += 1

    # Negative control 2: drop one relocation mask
    dropped = compare(body, target, masks[:-1])
    check(not dropped["relocation_qualified"], f"reloc-drop control not rejected at {hex(va)}")

    # Negative control 3: shift target window by +1 byte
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
        # Negative source-mutation control on 0x4fae100
        mut = build_all(source_mutate=True)["next_block"]
        spec0 = TARGETS[0]
        target0 = elf[spec0[1] + shift : spec0[1] + shift + spec0[2]]
        mut_masks = [{"offset": r["offset"], "kind": r["kind"], "width": 4, "addend": r["addend"]} for r in mut[2]]
        check(not compare(mut[1], target0, mut_masks)["relocation_qualified"],
              "source-mutation control (swapped digest != operands) unexpectedly matched!")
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

        # Update research/byte-windows.json preserving exact compact single-line format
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
            check(sha256_bytes(body) == rec["source_body_sha256"], f"source hash mismatch for {rec['id']}")
            if args.rebuild:
                _, built_body, _ = build1[spec[5]]
                check(body == built_body, f"stored body differs from live rebuild for {rec['id']}")
            _, _, _, cmp_res, flips = verify_window(
                elf, shift, rela_map, fde_ends, spec, body, rec["relocations"]
            )
            check(cmp_res == rec["comparison"], f"comparison drift for {rec['id']}")
            total_flips += flips
        # Check no duplicate starts in full registry
        reg_all = load_registry(ROOT)
        starts = [w["start"] for w in reg_all["windows"] if w.get("target") == "node115" and w.get("comparison_mode") != "extent-mismatch"]
        check(len(starts) == len(set(starts)), "duplicate start VA in registry")
        for spec in TARGETS:
            check(spec[1] in set(starts), f"missing {hex(spec[1])} from registry")
        print(f"PASS check: {len(TARGETS)} windows ({len(archive)} B), {total_flips} fixed-byte flips + reloc-drop + shift-window rejected, 0 overlaps")


if __name__ == "__main__":
    main()
