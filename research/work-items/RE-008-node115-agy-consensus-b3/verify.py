#!/usr/bin/env python3
"""MIT License. Pure-stdlib static + live-rebuild verifier for RE-008-node115-agy-consensus-b3.

Target: Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static binary analysis + clean-room #![forbid(unsafe_code)] rustc 1.95.0 compilation only;
never executes hl-node.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TOOLCHAIN = "rustc 1.95.0 (59807616e 2026-04-14)"
SHARD_REL = "research/byte-windows/agy-consensus-b3.json"

SPECS = [
    {
        "id": "node115-re008-agy-consensus-b3-595c600",
        "start": 0x595C600,
        "end": 0x595CB29,
        "size": 1321,
        "token": "max_rounds",
        "label": "consensus Tracker::max_rounds across two L1Map<u64, V> tables (0x595c600) [clean-room rustc 1.95.0 reconstruction]",
    },
]

RELOC_KIND_NAMES = {
    2: "pc32_rodata_or_relro",
    4: "call_rel32",
    9: "gotpcrel",
}


def _strict_object_pairs_218_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def load_target_image() -> uc.Image:
    data = (ROOT / TARGET_REL).read_bytes()
    require(sha256_bytes(data) == TARGET_SHA256, "node #115 SHA-256 mismatch")
    return uc.Image(data, uc.TARGET_NAMES)


def section_for_va(target: uc.Image, va: int) -> str:
    for name, s in target.secs.items():
        addr = s.get("addr", 0)
        size = s.get("size", 0)
        if addr and addr <= va < addr + size:
            return name
    return ""


def compile_probes(src_dir: Path, out_root: Path, env: dict[str, str]) -> dict[str, dict]:
    out = out_root / "p595c600"
    out.mkdir(parents=True, exist_ok=True)
    rlib = out / "libl1.rlib"
    subprocess.run(
        [
            "rustc", "+1.95.0", "--edition=2024", "--crate-type=rlib",
            "--crate-name=l1", "-Copt-level=3", "-Coverflow-checks=yes",
            "-Awarnings", "-Ccodegen-units=16", "-o", str(rlib),
            str(src_dir / "l1_map.rs"),
        ],
        check=True, env=env, cwd=ROOT,
    )
    subprocess.run(
        [
            "rustc", "+1.95.0", "--edition=2024", "--crate-name=main_forbid",
            "-Copt-level=3", "-Coverflow-checks=yes", "-Awarnings",
            "-Ccodegen-units=4", "-Clto=thin", "-Cllvm-args=-import-instr-limit=60",
            "--extern", f"l1={rlib}", "--emit=obj", "--out-dir", str(out),
            str(src_dir / "cons_595c600.rs"),
        ],
        check=True, env=env, cwd=ROOT,
    )

    target = load_target_image()
    results: dict[str, dict] = {}
    for spec in SPECS:
        wid = spec["id"]
        va, sz, tok = spec["start"], spec["size"], spec["token"]
        native = target.body(va, sz)
        hits = []
        for p in sorted(out.glob("*.o")):
            try:
                o = uc.Object(p.read_bytes())
            except ValueError:
                continue
            for names, sec, off, size in o.functions():
                if size != sz or not any(tok in n for n in names):
                    continue
                body, fields = o.body(sec, off, size)
                mask = {i for at, w in fields for i in range(at, at + w)}
                diffs = sum(1 for i, (a, b) in enumerate(zip(body, native)) if i not in mask and a != b)
                if diffs != 0:
                    continue
                frame = o.frame(sec, off)
                require(frame is not None, f"{wid}: missing FDE")
                uw = uc.cause(frame, target.frame(va))
                require(uw == "equal", f"{wid}: unwind result {uw!r} != equal")
                rels = o.relocations(sec)
                rel_entries = []
                for at, w in fields:
                    require(w == 4, f"unexpected reloc width {w}")
                    kind, sym_idx, addend = rels[off + at]
                    require(kind in (2, 4, 9) and addend == -4, f"unexpected reloc kind={kind} addend={addend}")
                    sname = o.text(o.syms[sym_idx][0]) or o.section_name(o.syms[sym_idx][2])
                    disp = int.from_bytes(native[at:at + 4], "little", signed=True)
                    eff_va = va + at - addend + disp
                    entry = {
                        "offset": at,
                        "width": 4,
                        "type": kind,
                        "addend": addend,
                        "symbol": sname.split(".llvm.")[0],
                        "operand_kind": RELOC_KIND_NAMES[kind],
                        "target_va": eff_va,
                        "section": section_for_va(target, eff_va),
                    }
                    if eff_va in target.slots:
                        entry["got_destination"] = target.slots[eff_va]
                    rel_entries.append(entry)
                hits.append({
                    "symbol": names[0],
                    "body": body,
                    "native": native,
                    "relocations": rel_entries,
                    "unwind": uw,
                    "rlib": rlib,
                })
        require(len(hits) == 1, f"{wid}: expected 1 unique 0-diff match, got {len(hits)}")
        results[wid] = hits[0]
    return results


def audit_placement(rebuilt: bytes, placed: bytes, native: bytes, start_va: int, rels: list[dict], target: uc.Image) -> None:
    require(len(rebuilt) == len(placed) == len(native), "length mismatch")
    mask = set()
    for r in rels:
        at = r["offset"]
        w = r.get("width", 4)
        require(w == 4 and r["type"] in (2, 4, 9) and r["addend"] == -4, f"bad reloc metadata at {at}")
        require(0 <= at and at + w <= len(native), f"reloc out of range {at}")
        for i in range(at, at + w):
            require(i not in mask, f"overlapping reloc byte {i}")
            mask.add(i)
        disp = int.from_bytes(placed[at:at + 4], "little", signed=True)
        eff = start_va + at - r["addend"] + disp
        tva = r["target_va"]
        require(eff == tva, f"effective VA mismatch at {at}: {hex(eff)} != {hex(tva)}")
        if "got_destination" in r:
            require(target.slots.get(eff) == r["got_destination"], f"GOT destination mismatch at {hex(eff)}")
    for i in range(len(native)):
        if i not in mask:
            require(rebuilt[i] == placed[i] == native[i], f"non-relocation byte mismatch at +{i}")
    require(placed == native, "placed bytes not raw-equal to target")


def run_self_test() -> None:
    target = load_target_image()
    rec_doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_218_2334)
    require(rec_doc["target_sha256"] == TARGET_SHA256, "records target_sha256 mismatch")
    rebuilt_all = (HERE / "rebuilt.bin").read_bytes()
    placed_all = (HERE / "placed.bin").read_bytes()
    require(sha256_bytes(rebuilt_all) == rec_doc["summary"]["rebuilt_bin_sha256"], "rebuilt.bin sha mismatch")
    require(sha256_bytes(placed_all) == rec_doc["summary"]["placed_bin_sha256"], "placed.bin sha mismatch")

    total_bytes = 0
    total_relocs = 0
    for rec in rec_doc["records"]:
        start, end = rec["start"], rec["end"]
        sz = end - start
        require(sz == rec["size"], "size mismatch")
        native = target.body(start, sz)
        require(sha256_bytes(native) == rec["target_body_sha256"], "target_body_sha256 mismatch")
        rebuilt = rebuilt_all[rec["rebuilt_offset"]:rec["rebuilt_offset"] + sz]
        placed = placed_all[rec["placed_offset"]:rec["placed_offset"] + sz]
        require(sha256_bytes(rebuilt) == rec["rebuilt_body_sha256"], "rebuilt_body_sha256 mismatch")
        require(sha256_bytes(placed) == rec["placed_body_sha256"] == rec["target_body_sha256"], "placed_body_sha256 mismatch")
        audit_placement(rebuilt, placed, native, start, rec["relocations"], target)
        total_bytes += sz
        total_relocs += len(rec["relocations"])

    r0 = rec_doc["records"][0]
    n0 = target.body(r0["start"], r0["size"])
    rb0 = rebuilt_all[r0["rebuilt_offset"]:r0["rebuilt_offset"] + r0["size"]]
    pl0 = placed_all[r0["placed_offset"]:r0["placed_offset"] + r0["size"]]
    rels0 = r0["relocations"]
    controls_rejected = 0

    def expect_reject(fn, name: str) -> None:
        nonlocal controls_rejected
        try:
            fn()
        except ValueError:
            controls_rejected += 1
            return
        raise AssertionError(f"negative control not rejected: {name}")

    b1 = bytearray(rb0); b1[0] ^= 1
    expect_reject(lambda: audit_placement(bytes(b1), pl0, n0, r0["start"], rels0, target), "non-reloc flip in rebuilt")
    b2 = bytearray(pl0); b2[0] ^= 1
    expect_reject(lambda: audit_placement(rb0, bytes(b2), n0, r0["start"], rels0, target), "non-reloc flip in placed")
    b3 = bytearray(pl0); b3[rels0[0]["offset"]] ^= 1
    expect_reject(lambda: audit_placement(rb0, bytes(b3), n0, r0["start"], rels0, target), "reloc byte flip in placed")
    bad_r4 = [dict(x) for x in rels0]; bad_r4[0]["offset"] += 1
    expect_reject(lambda: audit_placement(rb0, pl0, n0, r0["start"], bad_r4, target), "reloc offset shift")
    bad_r5 = [dict(x) for x in rels0]; bad_r5[0]["addend"] = 0
    expect_reject(lambda: audit_placement(rb0, pl0, n0, r0["start"], bad_r5, target), "reloc addend mutation")
    expect_reject(lambda: audit_placement(rb0, pl0[:-1], n0, r0["start"], rels0, target), "placed truncation")
    bad_r7 = [dict(x) for x in rels0]; bad_r7[0]["target_va"] += 4
    expect_reject(lambda: audit_placement(rb0, pl0, n0, r0["start"], bad_r7, target), "reloc target_va mutation")

    require(controls_rejected == 7, f"expected 7 controls rejected, got {controls_rejected}")
    n_win = len(rec_doc["records"])
    print(f"SELF-TEST PASS: {n_win} window ({total_bytes}/{total_bytes} B raw-equal, {total_relocs} relocations audited, {controls_rejected}/7 static controls rejected)")


def run_rebuild_check() -> None:
    ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    require(ver == TOOLCHAIN, f"unexpected rustc version: {ver}")

    rec_doc = json.loads((HERE / "records.json").read_text())
    rebuilt_ref = (HERE / "rebuilt.bin").read_bytes()
    placed_ref = (HERE / "placed.bin").read_bytes()
    target = load_target_image()

    with tempfile.TemporaryDirectory(prefix="re008_cons_b3_") as td:
        td_path = Path(td)
        empty_cargo = td_path / "empty_cargo_home"
        empty_cargo.mkdir()
        env = dict(os.environ)
        env["CARGO_HOME"] = str(empty_cargo)

        res1 = compile_probes(HERE / "src", td_path / "b1", env)
        res2 = compile_probes(HERE / "src", td_path / "b2", env)
        for rec in rec_doc["records"]:
            wid = rec["id"]
            b1 = res1[wid]["body"]
            b2 = res2[wid]["body"]
            require(b1 == b2, f"{wid}: non-deterministic double-build")
            expected_rebuilt = rebuilt_ref[rec["rebuilt_offset"]:rec["rebuilt_offset"] + rec["size"]]
            require(b1 == expected_rebuilt, f"{wid}: rebuilt.bin digest mismatch")
            expected_placed = placed_ref[rec["placed_offset"]:rec["placed_offset"] + rec["size"]]
            audit_placement(b1, expected_placed, res1[wid]["native"], rec["start"], res1[wid]["relocations"], target)
            require(res1[wid]["relocations"] == rec["relocations"], f"{wid}: relocation list mismatch")
            require(res1[wid]["unwind"] == "equal", f"{wid}: unwind mismatch")

        # Source-mutation negative control: change .max() -> .min()
        mut_src = td_path / "mut_src"
        shutil.copytree(HERE / "src", mut_src)
        p5 = mut_src / "cons_595c600.rs"
        p5.write_text(p5.read_text().replace(".max()", ".min()"))
        mut_rejected = False
        try:
            compile_probes(mut_src, td_path / "b_mut", env)
        except ValueError:
            mut_rejected = True
        require(mut_rejected, "source-mutation control (.max()->.min()) was not rejected")

        # Compile and execute behavioral unit tests
        rlib_t = td_path / "libl1_test.rlib"
        subprocess.run(
            ["rustc", "+1.95.0", "--edition=2024", "--crate-type=rlib", "--crate-name=l1", "-o", str(rlib_t), str(HERE / "src/l1_map.rs")],
            check=True, env=env, cwd=ROOT,
        )
        test_bin = td_path / "behavior_tests"
        subprocess.run(
            ["rustc", "+1.95.0", "--edition=2024", "--test", "--extern", f"l1={rlib_t}", "-Awarnings", str(HERE / "src/behavior_tests.rs"), "-o", str(test_bin)],
            check=True, env=env, cwd=ROOT,
        )
        t_out = subprocess.check_output([str(test_bin)], text=True)
        require("test result: ok. 2 passed; 0 failed" in t_out, f"behavior tests failed:\n{t_out}")

    print("REBUILD PASS: deterministic double-build + unwind equal (1/1) + source-mutation control rejected + behavior tests (2/2 passed)")


def run_generate() -> None:
    with tempfile.TemporaryDirectory(prefix="re008_gen_") as td:
        td_path = Path(td)
        empty_cargo = td_path / "empty_cargo_home"
        empty_cargo.mkdir()
        env = dict(os.environ)
        env["CARGO_HOME"] = str(empty_cargo)
        res = compile_probes(HERE / "src", td_path / "gen", env)

    rebuilt_buf = bytearray()
    placed_buf = bytearray()
    records = []
    shard_windows = []

    for idx, spec in enumerate(SPECS):
        wid = spec["id"]
        hit = res[wid]
        rb_off = len(rebuilt_buf)
        pl_off = len(placed_buf)
        rebuilt_buf.extend(hit["body"])
        placed_buf.extend(hit["native"])
        rb_sha = sha256_bytes(hit["body"])
        pl_sha = sha256_bytes(hit["native"])
        records.append({
            "id": wid,
            "start": spec["start"],
            "end": spec["end"],
            "size": spec["size"],
            "compiled_symbol": hit["symbol"],
            "label": spec["label"],
            "target_body_sha256": pl_sha,
            "rebuilt_offset": rb_off,
            "rebuilt_body_sha256": rb_sha,
            "placed_offset": pl_off,
            "placed_body_sha256": pl_sha,
            "unwind_result": hit["unwind"],
            "relocation_count": len(hit["relocations"]),
            "relocations": hit["relocations"],
        })
        pkt_rel = "research/work-items/RE-008-node115-agy-consensus-b3"
        shard_windows.append({
            "id": wid,
            "target": "node115",
            "component": "consensus",
            "section": ".text",
            "start": spec["start"],
            "end": spec["end"],
            "target_body_sha256": pl_sha,
            "label": spec["label"],
            "source_kind": "first-party clean-room rustc 1.95.0 rebuild + audited relocation-field placement (RE-008-node115-agy-consensus-b3); zero non-relocation bytes modified",
            "evidence": f"{pkt_rel}/records.json",
            "source": {
                "path": f"{pkt_rel}/placed.bin",
                "encoding": "binary",
                "offset": pl_off,
                "length": spec["size"],
                "body_sha256": pl_sha,
            },
            "relocations": None,
            "prior_candidate": {
                "id": wid,
                "target": "node115",
                "component": "consensus",
                "section": ".text",
                "start": spec["start"],
                "end": spec["end"],
                "target_body_sha256": pl_sha,
                "label": spec["label"],
                "source_kind": "first-party clean-room rustc 1.95.0 rebuild",
                "evidence": f"{pkt_rel}/records.json",
                "source": {
                    "path": f"{pkt_rel}/rebuilt.bin",
                    "encoding": "binary",
                    "offset": rb_off,
                    "length": spec["size"],
                    "body_sha256": rb_sha,
                },
                "relocations": {
                    "path": f"{pkt_rel}/records.json",
                    "pointer": ["records", idx, "relocations"],
                },
            },
        })

    (HERE / "rebuilt.bin").write_bytes(bytes(rebuilt_buf))
    (HERE / "placed.bin").write_bytes(bytes(placed_buf))

    rec_doc = {
        "schema_version": 1,
        "target_sha256": TARGET_SHA256,
        "toolchain": TOOLCHAIN,
        "summary": {
            "windows": len(records),
            "bytes": len(placed_buf),
            "raw_equal_bytes": len(placed_buf),
            "relocations": sum(r["relocation_count"] for r in records),
            "rebuilt_bin_sha256": sha256_bytes(bytes(rebuilt_buf)),
            "placed_bin_sha256": sha256_bytes(bytes(placed_buf)),
        },
        "records": records,
    }
    (HERE / "records.json").write_text(json.dumps(rec_doc, indent=2) + "\n")

    shard_doc = {
        "schema_version": 1,
        "target": "node115",
        "windows": shard_windows,
    }
    (ROOT / SHARD_REL).write_text(json.dumps(shard_doc, indent=2) + "\n")

    bw_path = ROOT / "research/byte-windows.json"
    bw = json.loads(bw_path.read_text())
    if SHARD_REL not in bw["shards"]:
        bw["shards"].append(SHARD_REL)
    ev = bw["evidence_sha256"]
    for rel in (
        SHARD_REL,
        "research/work-items/RE-008-node115-agy-consensus-b3/rebuilt.bin",
        "research/work-items/RE-008-node115-agy-consensus-b3/placed.bin",
        "research/work-items/RE-008-node115-agy-consensus-b3/records.json",
    ):
        ev[rel] = sha256_bytes((ROOT / rel).read_bytes())
    bw_path.write_text(json.dumps(bw, separators=(",", ":"), ensure_ascii=True) + "\n")
    print("GENERATED:", rec_doc["summary"])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    if args.generate:
        run_generate()
    if args.rebuild:
        run_rebuild_check()
    if args.self_test or args.check or not (args.generate or args.rebuild):
        run_self_test()
    return 0


if __name__ == "__main__":
    sys.exit(main())
