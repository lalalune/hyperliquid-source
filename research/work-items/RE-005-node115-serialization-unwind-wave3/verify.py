#!/usr/bin/env python3
"""RE-005: unwind records and exception tables of 13 newly landed node #115 serialization windows (Wave 3).

Covers all 13 windows across RE-005-node115-serialization-forward-frame-encoders (3),
RE-005-node115-serialization-codec-wave4 (3), RE-005-node115-serialization-codec-wave5 (4),
and RE-005-node115-serialization-codec-wave6 (3). Together with the 189 windows in
bincode-fork-unwind-records (65), bincode-fork-container-unwind-records (25),
serialization-unwind-wave1 (48), and serialization-unwind-wave2 (51), this brings
serialization unwind/LSDA coverage to 202/202 (100.00%) of all registered windows.

Target: artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

  verify.py --check     compare committed compiled unwind/LSDA records with the target
  verify.py --rebuild   recompile all 4 source harnesses with rustc 1.95.0 and require identical records
  verify.py --write     --rebuild, then write records.json
  verify.py --self-test --check plus 6 negative corruption controls

Static only; the captured binary is parsed as data, never executed.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import platform
import runpy
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WI = ROOT / "research/work-items"
TARGET = "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

_W2 = runpy.run_path(str(WI / "RE-005-node115-serialization-unwind-wave2/verify.py"))
Target = _W2["Target"]
check = _W2["check"]
extract_frame = _W2["extract_frame"]
collect_objs = _W2["collect_objs"]
mask_body = _W2["mask_body"]
linked_program = _W2["linked_program"]
verify_records = _W2["verify_records"]
run_controls = _W2["run_controls"]

V0_FLAGS = ["--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes", "-Csymbol-mangling-version=v0"]
LEGACY_FLAGS = ["--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes"]
JEM_FLAGS = ["--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes"]

WAVE3_PACKETS = {
    "RE-005-node115-serialization-forward-frame-encoders",
    "RE-005-node115-serialization-codec-wave4",
    "RE-005-node115-serialization-codec-wave5",
    "RE-005-node115-serialization-codec-wave6",
}


def _strict_object_pairs_220_0034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def _rustc_cmd():
    env_rustc = os.environ.get("RUSTC_195")
    if env_rustc and Path(env_rustc).is_file():
        cmd = [env_rustc]
    elif shutil.which("rustup"):
        try:
            p = subprocess.check_output(["rustup", "which", "rustc", "--toolchain", "1.95.0"], text=True).strip()
            cmd = [p]
        except Exception:
            cmd = ["rustc", "+1.95.0"]
    else:
        cmd = ["rustc", "+1.95.0"]
    if sys.platform != "linux" or platform.machine() != "x86_64":
        return cmd, ["--target=x86_64-unknown-linux-gnu"], ["-Clinker=/usr/bin/true"]
    return cmd, [], []


def compile_forward_frame():
    pdir = WI / "RE-005-node115-serialization-forward-frame-encoders"
    rustc_cmd, tgt_flags, link_flags = _rustc_cmd()
    out = []
    for lib_name, prog, units in [("lib_size", "forward_size", 4), ("lib_vec", "forward_vec", 4), ("lib_size", "body9_size", 4)]:
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            def run(*args):
                subprocess.run([*rustc_cmd, *tgt_flags, *V0_FLAGS, *map(str, args)], check=True, capture_output=True, cwd=tmp)
            run("--crate-type=rlib", "--crate-name=bincode_model", "-Cembed-bitcode=yes", "-Ccodegen-units=1",
                "-o", tmp / "libbincode_model.rlib", pdir / f"harness/{lib_name}.rs")
            run("--crate-type=bin", f"--crate-name={prog}", "-Clto=thin", f"-Ccodegen-units={units}", "-Csave-temps",
                *link_flags, "--extern", f"bincode_model={tmp}/libbincode_model.rlib", "--out-dir", tmp,
                pdir / f"harness/{prog}.rs")
            out.extend(collect_objs(tmp))
    return out


def compile_codec_wave4():
    pdir = WI / "RE-005-node115-serialization-codec-wave4"
    rustc_cmd, tgt_flags, link_flags = _rustc_cmd()
    out = []
    specs = [
        ("lib_decode", "bincode_fork", "peer_entry", 4, True, True),
        ("lib_vec", "bincode_model", "enum_two_arcs", 4, False, True),
        ("lib_etv", "bincode_fork", "mainbox_etv", None, True, False),
    ]
    for lib_src, lib_crate, prog, units, use_jem, use_v0 in specs:
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            flags = V0_FLAGS if use_v0 else LEGACY_FLAGS
            def run(ef, *args):
                subprocess.run([*rustc_cmd, *tgt_flags, *ef, *map(str, args)], check=True, capture_output=True, cwd=tmp)
            externs = []
            if use_jem:
                jf = JEM_FLAGS + (["-Csymbol-mangling-version=v0"] if use_v0 else [])
                run(jf, "--crate-type=rlib", "--crate-name=jem_shim", "-Cembed-bitcode=yes", "-Ccodegen-units=1",
                    "-o", tmp / "libjem_shim.rlib", pdir / "harness/jem_shim.rs")
                externs += ["--extern", f"jem_shim={tmp}/libjem_shim.rlib"]
            lib_cgu = 4 if (lib_src == "lib_decode" and units == 4) else 1
            run(flags, "--crate-type=rlib", f"--crate-name={lib_crate}", "-Cembed-bitcode=yes", f"-Ccodegen-units={lib_cgu}",
                "-o", tmp / f"lib{lib_crate}.rlib", pdir / f"harness/{lib_src}.rs")
            externs += ["--extern", f"{lib_crate}={tmp}/lib{lib_crate}.rlib"]
            bargs = ["--crate-type=bin", f"--crate-name={prog}", "-Clto=thin", "-Csave-temps", *link_flags]
            if units is not None:
                bargs.append(f"-Ccodegen-units={units}")
            run(flags, *bargs, *externs, "--out-dir", tmp, pdir / f"harness/{prog}.rs")
            out.extend(collect_objs(tmp))
    return out


def compile_codec_wave5():
    pdir = WI / "RE-005-node115-serialization-codec-wave5"
    rustc_cmd, tgt_flags, link_flags = _rustc_cmd()
    jf = JEM_FLAGS + ["-Csymbol-mangling-version=v0"]
    out = []
    specs = [
        ("map_decode", 4, 16, True),
        ("abci_greeting", 4, 16, False),
        ("gossip_status", 1, 16, False),
    ]
    for prog, lib_cgu, bin_cgu, use_types_map in specs:
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            def run(ef, *args):
                subprocess.run([*rustc_cmd, *tgt_flags, *ef, *map(str, args)], check=True, capture_output=True, cwd=tmp)
            run(jf, "--crate-type=rlib", "--crate-name=jem_shim", "-Cembed-bitcode=yes", "-Ccodegen-units=1",
                "-o", tmp / "libjem_shim.rlib", pdir / "harness/jem_shim.rs")
            if use_types_map:
                run(V0_FLAGS, "--crate-type=rlib", "--crate-name=bincode_fork", "-Clto=thin",
                    "-o", tmp / "libbincode_fork.rlib", pdir / "harness/lib_decode.rs")
                run(V0_FLAGS, "--crate-type=rlib", "--crate-name=types_crate", "-Clto=thin",
                    "--extern", f"bincode_fork={tmp}/libbincode_fork.rlib",
                    "-o", tmp / "libtypes_crate.rlib", pdir / "harness/types_map.rs")
                externs = ["-L", f"dependency={tmp}",
                           "--extern", f"jem_shim={tmp}/libjem_shim.rlib",
                           "--extern", f"bincode_fork={tmp}/libbincode_fork.rlib",
                           "--extern", f"types_crate={tmp}/libtypes_crate.rlib"]
            else:
                run(V0_FLAGS, "--crate-type=rlib", "--crate-name=bincode_fork", "-Cembed-bitcode=yes", f"-Ccodegen-units={lib_cgu}",
                    "-o", tmp / "libbincode_fork.rlib", pdir / "harness/lib_decode.rs")
                externs = ["--extern", f"jem_shim={tmp}/libjem_shim.rlib",
                           "--extern", f"bincode_fork={tmp}/libbincode_fork.rlib"]
            out_dir = tmp / "out"
            out_dir.mkdir()
            run(V0_FLAGS, "--crate-type=bin", "--crate-name=l1", "-Clto=thin", f"-Ccodegen-units={bin_cgu}",
                "-Csave-temps", *link_flags, *externs, "--out-dir", out_dir, pdir / f"harness/{prog}.rs")
            out.extend(collect_objs(out_dir))
    return out


def compile_codec_wave6():
    pdir = WI / "RE-005-node115-serialization-codec-wave6"
    rustc_cmd, tgt_flags, link_flags = _rustc_cmd()
    jf = JEM_FLAGS + ["-Csymbol-mangling-version=v0"]
    out = []
    for prog, bin_cgu in [("gossip_rpc_response", 4), ("commit_block_wire", 16)]:
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            def run(ef, *args):
                subprocess.run([*rustc_cmd, *tgt_flags, *ef, *map(str, args)], check=True, capture_output=True, cwd=tmp)
            run(jf, "--crate-type=rlib", "--crate-name=jem_shim", "-Cembed-bitcode=yes", "-Ccodegen-units=1",
                "-o", tmp / "libjem_shim.rlib", pdir / "harness/jem_shim.rs")
            run(V0_FLAGS, "--crate-type=rlib", "--crate-name=bincode_fork", "-Cembed-bitcode=yes", "-Ccodegen-units=1",
                "-o", tmp / "libbincode_fork.rlib", pdir / "harness/lib_decode.rs")
            run(V0_FLAGS, "--crate-type=rlib", "--crate-name=signed_wrap", "-Cembed-bitcode=yes", "-Ccodegen-units=1",
                "--extern", f"bincode_fork={tmp}/libbincode_fork.rlib",
                "-o", tmp / "libsigned_wrap.rlib", pdir / "harness/signed_wrap.rs")
            out_dir = tmp / "out"
            out_dir.mkdir()
            run(V0_FLAGS, "--crate-type=bin", "--crate-name=node", "-Clto=thin", f"-Ccodegen-units={bin_cgu}",
                "-Csave-temps", *link_flags,
                "--extern", f"jem_shim={tmp}/libjem_shim.rlib",
                "--extern", f"bincode_fork={tmp}/libbincode_fork.rlib",
                "--extern", f"signed_wrap={tmp}/libsigned_wrap.rlib",
                "--out-dir", out_dir, pdir / f"harness/{prog}.rs")
            out.extend(collect_objs(out_dir))
    return out


def origin_packet(w):
    ev = w["evidence"]
    if "relocations-raw-equal" in ev and "prior_candidate" in w:
        ev = w["prior_candidate"]["evidence"]
    return Path(ev).parent.name


def target_windows():
    reg = [w for w in byte_progress.load_registry(ROOT)["windows"]
           if w.get("target") == "node115" and w.get("component") == "serialization"
           and origin_packet(w) in WAVE3_PACKETS]
    return sorted(reg, key=lambda w: w["start"])


def compile_records():
    tgt = Target((ROOT / TARGET).read_bytes())
    ws = target_windows()
    builders = {
        "RE-005-node115-serialization-forward-frame-encoders": compile_forward_frame,
        "RE-005-node115-serialization-codec-wave4": compile_codec_wave4,
        "RE-005-node115-serialization-codec-wave5": compile_codec_wave5,
        "RE-005-node115-serialization-codec-wave6": compile_codec_wave6,
    }
    built = {}
    with ThreadPoolExecutor(max_workers=4) as ex:
        futs = [(pkt, ex.submit(fn)) for pkt, fn in builders.items()]
        for pkt, fut in futs:
            built[pkt] = fut.result()
            print(f"BUILT {pkt}: {len(built[pkt])} funcs", file=sys.stderr, flush=True)

    rows = []
    for w in ws:
        pkt = origin_packet(w)
        start, end = w["start"], w["end"]
        size = end - start
        tbody = tgt.body(start, size)
        hits = []
        for obj, idx, sym in built[pkt]:
            obody = obj.section(idx)
            if len(obody) != size:
                continue
            rel_offs = sorted(r[0] for r in obj.rel[idx])
            if mask_body(obody, rel_offs) == mask_body(tbody, rel_offs):
                hits.append((sym, extract_frame(obj, idx)))
        check(hits, f"no compiled match for {start:#x} ({size} B) in {pkt}")
        first_fr = hits[0][1]
        rows.append(dict(
            id=w["id"],
            start=hex(start),
            size=size,
            packet=pkt,
            **first_fr,
        ))
    return dict(
        target=dict(path=TARGET, sha256=SHA256),
        rustc="1.95.0 (59807616e 2026-04-14)",
        packets=len(WAVE3_PACKETS),
        windows=len(rows),
        rows=rows,
    )


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if not any((args.check, args.rebuild, args.write, args.self_test)):
        args.check = True

    tgt = Target((ROOT / TARGET).read_bytes())
    if args.write:
        rec = compile_records()
        mismatches = []
        for row in rec["rows"]:
            try:
                verify_records(dict(rec, windows=1, rows=[row]), tgt)
            except ValueError as e:
                mismatches.append((row["start"], row["packet"], str(e)))
        if mismatches:
            print("MISMATCHES:", json.dumps(mismatches, indent=2), file=sys.stderr)
            sys.exit(1)
        stats = verify_records(rec, tgt)
        (HERE / "records.json").write_text(json.dumps(rec, indent=1) + "\n")
        print("WROTE records.json:", json.dumps(stats))
        return

    committed = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_220_0034)
    stats = verify_records(committed, tgt)
    if args.rebuild:
        rebuilt = compile_records()
        check(rebuilt == committed, "rebuilt records differ from committed records.json")
    ctrl = run_controls(committed, tgt) if args.self_test else 0
    print(json.dumps(dict(stats, controls_rejected=ctrl, rebuilt=args.rebuild)))


if __name__ == "__main__":
    main()
