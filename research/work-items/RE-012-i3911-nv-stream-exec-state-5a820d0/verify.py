#!/usr/bin/env python3
"""Clean-room rebuild & verification of node #115 nv_stream_apply_execution_state
(0x5a820d0..0x5a82666, 1,430 B, component `transport`, Refs #3911).

Matches the async task future in `node/src/nv_stream.rs:183:93` awaiting
`net_utils/src/channel.rs:97:47` (`Receiver<PeerView>::recv`), merging `PeerView`
round/stake updates into `Arc<parking_lot::Mutex<State>>` and updating monotonic
execution height.

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Usage:
  verify.py                 Check committed bodies.bin & records.json against #115 + byte controls
  verify.py --rebuild       Run empty-CARGO_HOME deterministic double-build, Rust tests, unwind
                            FDE+LSDA check, and 2 compiled source negative controls
  verify.py --write         Run --rebuild and write bodies.bin, records.json, and offline.log
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
HARNESS_DIR = PACKET_DIR / "harness"

sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032

WIN_ID = "node115-fp-transport-nv-stream-exec-state-5a820d0"
WIN_START = 0x5A820D0
WIN_END = 0x5A82666
WIN_SIZE = WIN_END - WIN_START  # 1430 bytes
COMPONENT = "transport"

HASH_SUFFIX_RE = re.compile(r"17h[0-9a-f]{16}E$")


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _strip_sym_hash(sym: str) -> str:
    return HASH_SUFFIX_RE.sub("17h<HASH>E", sym)


def _load_target_slice() -> bytes:
    blob = (REPO_ROOT / TARGET_REL).read_bytes()
    _require(len(blob) == TARGET_SIZE, f"target size mismatch: {len(blob)}")
    _require(_sha256(blob) == TARGET_SHA256, "target SHA-256 mismatch")
    smap = {s["name"]: s for s in sections(blob)}
    ts = smap[".text"]
    off = ts["offset"] + (WIN_START - ts["address"])
    return blob[off : off + WIN_SIZE]


def _extract_from_target_dir(tdir: Path) -> tuple[bytes, list[dict], str, uc.Object, int, int]:
    deps = tdir / "release/deps"
    matches = []
    for obj_path in sorted(deps.glob("nv_stream_exec_state_5a820d0-*.rcgu.o")):
        b = obj_path.read_bytes()
        if b[:4] != b"\x7fELF":
            continue
        obj = uc.Object(b)
        for names, sidx, off, size in obj.functions():
            for name in names:
                if "launch28_" in name:
                    raw = obj.section(sidx)[off : off + size]
                    rels = []
                    for roff, (rtype, _sym_idx, radd) in sorted(obj.relocations(sidx).items()):
                        if off <= roff < off + size:
                            kind = int(rtype)
                            rec = {
                                "offset": roff - off,
                                "width": 4,
                                "kind": kind,
                                "type": kind,
                                "addend": int(radd),
                            }
                            if kind == 22:
                                rec["relaxation"] = "gottpoff-ie-le"
                            rels.append(rec)
                    matches.append((raw, rels, name, obj, sidx, off))
    _require(len(matches) == 1, f"expected 1 launch::{{closure}} symbol, found {len(matches)}")
    return matches[0]


def _build_once(
    stage_dir: Path,
    edits: list[tuple[str, str, str]] = (),
    target_dir: Path | None = None,
) -> tuple[bytes, list[dict], str, uc.Object, int, int]:
    h_copy = stage_dir / "harness"
    shutil.copytree(HARNESS_DIR, h_copy)
    for rel_file, old, new in edits:
        p = h_copy / rel_file
        txt = p.read_text(encoding="utf-8")
        _require(txt.count(old) == 1, f"control edit anchor missing in {rel_file}")
        p.write_text(txt.replace(old, new, 1), encoding="utf-8")

    home = stage_dir / "cargo-home"
    tdir = target_dir if target_dir is not None else (stage_dir / "target")
    home.mkdir(parents=True, exist_ok=True)
    if target_dir is not None:
        deps = tdir / "release/deps"
        if deps.is_dir():
            for old_o in deps.glob("nv_stream_exec_state_5a820d0-*.rcgu.o"):
                old_o.unlink()
    env = dict(
        os.environ,
        CARGO_HOME=str(home),
        CARGO_TARGET_DIR=str(tdir),
        CARGO_INCREMENTAL="0",
    )
    r = subprocess.run(
        [
            "cargo",
            "+1.95.0",
            "rustc",
            "--release",
            "--offline",
            "--locked",
            "--bin",
            "nv_stream_exec_state_5a820d0",
            "--manifest-path",
            str(h_copy / "Cargo.toml"),
            "--",
            "-Csave-temps",
            "-Clinker=true",
            "-Awarnings",
        ],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )
    _require(r.returncode == 0, f"cargo rustc failed ({r.returncode}):\n{r.stderr[-800:]}")
    return _extract_from_target_dir(tdir)


def _run_rust_tests(stage_dir: Path, target_dir: Path | None = None) -> str:
    h_copy = stage_dir / "harness"
    shutil.copytree(HARNESS_DIR, h_copy)
    home = stage_dir / "cargo-home"
    tdir = target_dir if target_dir is not None else (stage_dir / "target")
    home.mkdir(parents=True, exist_ok=True)
    env = dict(
        os.environ,
        CARGO_HOME=str(home),
        CARGO_TARGET_DIR=str(tdir),
        CARGO_INCREMENTAL="0",
    )
    r = subprocess.run(
        [
            "cargo",
            "+1.95.0",
            "test",
            "--release",
            "--offline",
            "--locked",
            "--manifest-path",
            str(h_copy / "Cargo.toml"),
        ],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )
    _require(r.returncode == 0, f"cargo test failed ({r.returncode}):\n{r.stdout}\n{r.stderr}")
    return r.stdout.strip()


def rebuild_and_verify() -> tuple[bytes, dict, str]:
    tgt = _load_target_slice()
    target_u = uc.load_target()
    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    work_root = REPO_ROOT / "work"
    work_root.mkdir(exist_ok=True)

    log_lines = [
        f"target: {TARGET_REL} ({TARGET_SHA256})",
        f"rustc: {rustc_ver}",
    ]

    with tempfile.TemporaryDirectory(prefix="nv5a820d0-", dir=work_root) as tmp:
        tmp_p = Path(tmp)

        # 1. Deterministic double-build with empty CARGO_HOME
        raw_a, rels_a, sym_a, obj_a, sidx_a, off_a = _build_once(tmp_p / "build_a")
        raw_b, rels_b, _sym_b, _obj_b, _sidx_b, _off_b = _build_once(tmp_p / "build_b")
        _require(raw_a == raw_b, "non-deterministic body across double-build")
        _require(rels_a == rels_b, "non-deterministic relocations across double-build")
        _require(len(raw_a) == WIN_SIZE, f"rebuilt extent {len(raw_a)} != {WIN_SIZE}")
        log_lines.append(f"double_build: bit-identical ({len(raw_a)} B, sha256={_sha256(raw_a)})")

        # 2. Byte comparison against #115
        cmp_res = bp.compare(raw_a, tgt, rels_a)
        _require(
            cmp_res["relocation_qualified"] and cmp_res["non_relocation_difference_offsets"] == [],
            f"byte_progress.compare failed: {cmp_res}",
        )
        log_lines.append(
            f"byte_progress.compare: {cmp_res['raw_equal_bytes']}/{cmp_res['bytes']} B raw-equal, "
            f"{len(rels_a)} relocs, 0 non-reloc diffs"
        )

        # 3. Unwind FDE + LSDA verification (all 22 LSDA call sites + filters identical)
        f_obj = obj_a.frame(sidx_a, off_a)
        f_tgt = target_u.frame(WIN_START)
        u_cause = uc.cause(f_tgt, f_obj)
        u_diffs = uc.differences(f_tgt, f_obj)
        _require(
            u_cause in ("equal", "padding")
            and f_tgt["sites"] == f_obj["sites"]
            and f_tgt["filters"] == f_obj["filters"],
            f"unwind mismatch: {u_cause} {u_diffs}",
        )
        log_lines.append(
            f"unwind: cause={u_cause}, differences={u_diffs}, lsda_sites={len(f_tgt['sites'])}/{len(f_obj['sites'])} exact"
        )

        # 4. Rust unit tests (empty CARGO_HOME, release profile)
        test_out = _run_rust_tests(tmp_p / "tests", target_dir=tmp_p / "tests/target")
        log_lines.append("cargo test --release --offline --locked: PASS")
        log_lines.extend(f"  {ln}" for ln in test_out.splitlines() if "test " in ln or "test result:" in ln)

        # 5. Source negative controls
        src_controls = {}
        ctl_specs = [
            (
                "ctl_question_mark_recv",
                [
                    (
                        "net/src/lib.rs",
                        "let item = self.inner.recv().await;\n        if item.is_some() {\n            self.pending.fetch_sub(1, Relaxed);\n        }\n        item",
                        "let item = self.inner.recv().await?;\n        self.pending.fetch_sub(1, Relaxed);\n        Some(item)",
                    )
                ],
            ),
            (
                "ctl_cmov_max",
                [
                    (
                        "src/main.rs",
                        "if update.execution >= state.execution {\n        state.execution = update.execution;\n    }",
                        "state.execution = state.execution.max(update.execution);",
                    )
                ],
            ),
        ]
        for cname, edits in ctl_specs:
            c_raw, c_rels, _, _, _, _ = _build_once(tmp_p / cname, edits=edits, target_dir=tmp_p / "build_a/target")
            if len(c_raw) != WIN_SIZE:
                src_controls[cname] = {"rejected": True, "size": len(c_raw), "non_reloc_diffs": None}
            else:
                c_cmp = bp.compare(c_raw, tgt, c_rels)
                _require(not c_cmp["relocation_qualified"], f"source control {cname} unexpectedly passed!")
                src_controls[cname] = {
                    "rejected": True,
                    "size": len(c_raw),
                    "non_reloc_diffs": len(c_cmp["non_relocation_difference_offsets"]),
                }
            log_lines.append(f"source_control[{cname}]: rejected ({src_controls[cname]})")

        # 6. Binary single-byte mutation controls on 8 spread non-reloc offsets
        rel_mask = set()
        for r in rels_a:
            for b_i in range(r["offset"], r["offset"] + r["width"]):
                rel_mask.add(b_i)
        non_rel_offs = [i for i in range(WIN_SIZE) if i not in rel_mask]
        step = max(1, len(non_rel_offs) // 8)
        mut_offs = [non_rel_offs[i * step] for i in range(8)]
        for mo in mut_offs:
            bad = bytearray(raw_a)
            bad[mo] ^= 0x01
            _require(
                not bp.compare(bytes(bad), tgt, rels_a)["relocation_qualified"],
                f"mutation control at +{mo} failed",
            )
        log_lines.append(f"byte_mutation_controls: {len(mut_offs)}/{len(mut_offs)} rejected")

    record = {
        "id": WIN_ID,
        "label": "nv_stream_apply_execution_state async task future (Receiver<PeerView>::recv, 0x5a820d0)",
        "component": COMPONENT,
        "target": "node115",
        "start": WIN_START,
        "end": WIN_END,
        "target_start": f"0x{WIN_START:x}",
        "target_end": f"0x{WIN_END:x}",
        "size": WIN_SIZE,
        "source_offset": 0,
        "source_length": WIN_SIZE,
        "source_body_sha256": _sha256(raw_a),
        "target_body_sha256": _sha256(tgt),
        "symbol": _strip_sym_hash(sym_a),
        "raw_equal_bytes": cmp_res["raw_equal_bytes"],
        "relocation_bytes": cmp_res["relocation_bytes"],
        "non_relocation_bytes": cmp_res["non_relocation_bytes"],
        "equal_non_relocation_bytes": cmp_res["equal_non_relocation_bytes"],
        "non_relocation_difference_count": 0,
        "relocation_qualified": True,
        "unwind_verdict": u_cause,
        "lsda_call_sites": len(f_tgt["sites"]),
        "relocations": rels_a,
    }

    doc = {
        "schema_version": 1,
        "target_sha256": TARGET_SHA256,
        "target_size": TARGET_SIZE,
        "rustc": rustc_ver,
        "component": COMPONENT,
        "bodies_bin_sha256": _sha256(raw_a),
        "bodies_bin_bytes": len(raw_a),
        "source_controls": src_controls,
        "byte_mutation_control_offsets": mut_offs,
        "records": [record],
    }
    return raw_a, doc, "\n".join(log_lines) + "\n"


def check_committed() -> dict:
    tgt = _load_target_slice()
    bodies = (PACKET_DIR / "bodies.bin").read_bytes()
    doc = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
    _require(doc["target_sha256"] == TARGET_SHA256, "records.json target_sha256 mismatch")
    _require(_sha256(bodies) == doc["bodies_bin_sha256"], "bodies.bin SHA-256 mismatch")
    _require(len(doc["records"]) == 1, "expected 1 record")
    rec = doc["records"][0]
    _require(rec["start"] == WIN_START and rec["end"] == WIN_END, "record start/end mismatch")
    src = bodies[rec["source_offset"] : rec["source_offset"] + rec["source_length"]]
    _require(_sha256(src) == rec["source_body_sha256"], "source_body_sha256 mismatch")
    _require(_sha256(tgt) == rec["target_body_sha256"], "target_body_sha256 mismatch")
    cmp_res = bp.compare(src, tgt, rec["relocations"])
    _require(
        cmp_res["relocation_qualified"] and cmp_res["non_relocation_difference_offsets"] == [],
        f"byte_progress.compare failed: {cmp_res}",
    )
    _require(cmp_res["raw_equal_bytes"] == rec["raw_equal_bytes"], "raw_equal_bytes mismatch")

    mut_offs = doc["byte_mutation_control_offsets"]
    _require(len(mut_offs) >= 8, "expected >= 8 mutation control offsets")
    for mo in mut_offs:
        bad = bytearray(src)
        bad[mo] ^= 0x01
        _require(
            not bp.compare(bytes(bad), tgt, rec["relocations"])["relocation_qualified"],
            f"byte mutation control at +{mo} not rejected",
        )

    reg = bp.load_registry(REPO_ROOT)
    for w in reg["windows"]:
        if w.get("target", "node115") != "node115":
            continue
        ws = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
        we = int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"])
        if not (we <= WIN_START or ws >= WIN_END):
            _require(
                ws == WIN_START and we == WIN_END and w.get("id") == WIN_ID,
                f"unexpected overlap with {w.get('id')} (0x{ws:x}..0x{we:x})",
            )
    return doc


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true", help="Rebuild and write bodies.bin, records.json, offline.log")
    ap.add_argument("--rebuild", action="store_true", help="Rebuild and compare against committed artifacts")
    args = ap.parse_args()

    if args.write:
        raw, doc, log_txt = rebuild_and_verify()
        (PACKET_DIR / "bodies.bin").write_bytes(raw)
        (PACKET_DIR / "records.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        (PACKET_DIR / "offline.log").write_text(log_txt, encoding="utf-8")
        check_committed()
        print(log_txt, end="")
        print("WRITE + CHECK OK")
        return

    if args.rebuild:
        raw, doc, log_txt = rebuild_and_verify()
        committed_raw = (PACKET_DIR / "bodies.bin").read_bytes()
        committed_doc = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        _require(raw == committed_raw, "rebuilt bodies.bin differs from committed bodies.bin")
        _require(doc == committed_doc, "rebuilt records.json differs from committed records.json")
        check_committed()
        print(log_txt, end="")
        print("REBUILD + CHECK OK")
        return

    doc = check_committed()
    rec = doc["records"][0]
    print(
        f"OK: {rec['id']} {rec['target_start']}..{rec['target_end']} "
        f"({rec['raw_equal_bytes']}/{rec['size']} B raw-equal, {len(rec['relocations'])} relocs, "
        f"0 non-reloc diffs, unwind={rec['unwind_verdict']}, lsda_sites={rec['lsda_call_sites']})"
    )


if __name__ == "__main__":
    main()
