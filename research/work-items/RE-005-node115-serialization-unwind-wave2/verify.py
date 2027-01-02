#!/usr/bin/env python3
"""RE-005: unwind records and exception tables of the remaining 51 node #115 serialization windows (Wave 2).

Together with RE-005-node115-bincode-fork-unwind-records (65),
RE-005-node115-bincode-fork-container-unwind-records (25), and
RE-005-node115-serialization-unwind-wave1 (48), this closes 189/189 (100.00%)
of registered serialization windows on node #115.

Target: artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

  verify.py --check     compare the committed compiled unwind records with the target
  verify.py --rebuild   also recompile all 19 source harnesses and require identical records
  verify.py --write     --rebuild, then write records.json
  verify.py --self-test --check plus 6 negative corruption controls

Static only; the captured binary is parsed as data, never executed.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import copy
import json
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WI = ROOT / "research/work-items"
TARGET = "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PERSONALITY_OFF, LSDA_OFF = 19, 17
PERSONALITY_SLOT = 0x64EFA28
PC32 = 2

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
from elf_index import sections as elf_sections  # noqa: E402

_W1 = runpy.run_path(str(WI / "RE-005-node115-serialization-unwind-wave1/verify.py"))
Target = _W1["Target"]
Object = _W1["Object"]
check = _W1["check"]
i32 = _W1["i32"]
uleb = _W1["uleb"]
cie_augmentation = _W1["cie_augmentation"]
parse_lsda = _W1["parse_lsda"]
obj_functions = _W1["obj_functions"]
mask_body = _W1["mask_body"]
target_record = _W1["target_record"]


def _strict_object_pairs_224_0234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def linked_program(row):
    """LLVM pads the last FDE of an object to 8 bytes; a linked FDE is padded to 4 unless it was also last in its target object."""
    prog = bytes.fromhex(row["program"])
    if row.get("last_in_object") and not row.get("target_last_in_object") and prog.endswith(b"\x00\x00\x00\x00"):
        return prog[:-4]
    return prog


def verify_records(rec, tgt):
    check(rec["target"]["sha256"] == SHA256, "target digest mismatch")
    rows = rec["rows"]
    check(len(rows) == rec["windows"] and len(rows) > 0, "window count mismatch")
    seen = set()
    zr = zplr = cfa_ok = lsda_ok = code_bytes = cfa_bytes = lsda_bytes = 0
    for row in rows:
        start = int(row["start"], 16)
        check(start not in seen, f"duplicate window {row['start']}")
        seen.add(start)
        tr = target_record(tgt, start)
        check(tr["range"] == row["size"] == row["fde_range"], f"FDE range mismatch for {row['start']}")
        check(tr["aug"] == row["aug"], f"CIE augmentation mismatch for {row['start']}")
        mine_cie = bytes.fromhex(row["cie"])
        if row["aug"] == "zPLR":
            zplr += 1
            check(tr["personality_slot"] == PERSONALITY_SLOT, f"personality slot mismatch for {row['start']}")
            check(tr["cie"][:PERSONALITY_OFF] + tr["cie"][PERSONALITY_OFF + 4:]
                  == mine_cie[:PERSONALITY_OFF] + mine_cie[PERSONALITY_OFF + 4:],
                  f"zPLR CIE mismatch for {row['start']}")
            mine_lsda = bytes.fromhex(row["lsda"])
            check(tr["lsda"] == mine_lsda, f"LSDA mismatch for {row['start']}: {mine_lsda.hex()} vs {tr['lsda'].hex()}")
            lsda_ok += 1
            lsda_bytes += len(mine_lsda)
        else:
            zr += 1
            check(row["aug"] == "zR" and row["lsda"] is None, f"unexpected zR row {row['start']}")
            check(tr["cie"] == mine_cie, f"zR CIE mismatch for {row['start']}")
        lp = linked_program(row)
        check(tr["program"] == lp, f"CFA program mismatch for {row['start']}: {lp.hex()} vs {tr['program'].hex()}")
        cfa_ok += 1
        code_bytes += row["size"]
        cfa_bytes += len(lp)
    return dict(total=len(rows), zr=zr, zplr=zplr, cfa_exact=cfa_ok, lsda_exact=lsda_ok,
                code_bytes=code_bytes, cfa_bytes=cfa_bytes, lsda_bytes=lsda_bytes)


def run_controls(rec, tgt):
    """Verify 6 distinct negative controls are rejected by verify_records."""
    rejected = 0
    def expect_fail(mut):
        nonlocal rejected
        try:
            verify_records(mut, tgt)
        except ValueError:
            rejected += 1
            return
        raise AssertionError("negative control was not rejected")

    m = copy.deepcopy(rec); m["rows"][0]["fde_range"] += 1; expect_fail(m)
    m = copy.deepcopy(rec); p = bytearray.fromhex(m["rows"][0]["program"]); p[0] ^= 1; m["rows"][0]["program"] = p.hex(); expect_fail(m)
    m = copy.deepcopy(rec); c = bytearray.fromhex(m["rows"][0]["cie"]); c[-1] ^= 1; m["rows"][0]["cie"] = c.hex(); expect_fail(m)
    zplr_idx = next(i for i, r in enumerate(rec["rows"]) if r["aug"] == "zPLR")
    zr_idx = next(i for i, r in enumerate(rec["rows"]) if r["aug"] == "zR" and linked_program(r) != linked_program(rec["rows"][zplr_idx]))
    m = copy.deepcopy(rec); l = bytearray.fromhex(m["rows"][zplr_idx]["lsda"]); l[-1] ^= 1; m["rows"][zplr_idx]["lsda"] = l.hex(); expect_fail(m)
    m = copy.deepcopy(rec); m["rows"][zplr_idx]["lsda"] = "ffff0100"; expect_fail(m)
    m = copy.deepcopy(rec); m["rows"][zr_idx]["program"], m["rows"][zplr_idx]["program"] = m["rows"][zplr_idx]["program"], m["rows"][zr_idx]["program"]; expect_fail(m)
    return rejected


def extract_frame(obj, idx):
    """Extract CIE, FDE, and optional LSDA (.gcc_except_table.*) for function section `idx`."""
    eh, = [i for i in range(len(obj.sh)) if obj.section_name(i) == ".eh_frame"]
    data, rels = obj.section(eh), {r[0]: r for r in obj.rel[eh]}
    pos, cies, found = 0, {}, []
    while pos < len(data):
        length = struct.unpack_from("<I", data, pos)[0]
        if length == 0:
            break
        end = pos + 4 + length
        cid = struct.unpack_from("<I", data, pos + 4)[0]
        if cid == 0:
            cies[pos] = end
        else:
            _, kind, add, sym = rels[pos + 8]
            _, stype, shndx, value, _ = obj.syms[sym]
            check(kind == PC32, "pc_begin reloc kind")
            if shndx == idx:
                check(add + (0 if stype == 3 else value) == 0, "FDE starts at function")
                found.append((pos, end, pos + 4 - cid))
        pos = end
    (pos, end, cie_pos), = found
    cie_bytes = data[cie_pos:cies[cie_pos]]
    aug = cie_augmentation(cie_bytes)
    fde_range = i32(data, pos + 12)
    aug_len, prog_start = uleb(data, pos + 16)
    lsda_hex = None
    if "P" in aug:
        check(aug == "zPLR", f"unexpected CIE augmentation {aug}")
        _, kind, add, sym = rels[cie_pos + PERSONALITY_OFF]
        check((kind, add, obj.syms[sym][0]) == (PC32, 0, "DW.ref.rust_eh_personality"), "personality reloc")
        _, kind, add, sym = rels[pos + LSDA_OFF]
        _, stype, shndx, value, _ = obj.syms[sym]
        check(kind == PC32 and add + (0 if stype == 3 else value) == 0, "LSDA reloc")
        check(obj.section_name(shndx).startswith(".gcc_except_table.") and not obj.rel.get(shndx), "LSDA section")
        raw_lsda = obj.section(shndx)
        parsed = parse_lsda(raw_lsda, 0)
        pad = raw_lsda[len(parsed):]
        check(len(pad) < 8 and all(b == 0 for b in pad), f"non-zero LSDA trailing bytes {pad.hex()}")
        lsda_hex = parsed.hex()
        program = data[pos + LSDA_OFF + 4:end]
    else:
        check(aug == "zR" and aug_len == 0, f"unexpected CIE augmentation {aug} aug_len={aug_len}")
        program = data[prog_start:end]
    return dict(
        aug=aug,
        fde_range=fde_range,
        last_in_object=(end == len(data)),
        cie=cie_bytes.hex(),
        program=program.hex(),
        lsda=lsda_hex,
    )

# Standard Cargo harness packets: (packet, rel_manifest, extra_args, rustflags, cgu, extra_env)
CARGO_HARNESS_PKTS = [
    ("RE-005-i3907-serialization-size-encoders-wave1", "Cargo.toml",
     ["--locked"], "-C save-temps", None, {}),
    ("RE-005-i3907-serialization-drops-and-decoders-wave2", "Cargo.toml",
     ["--locked", "-p", "ser_drops_decoders_w2"], "-C save-temps", None, {}),
    ("RE-005-i3907-serialization-vec-decoders-and-encoders-wave3", "Cargo.toml",
     ["--locked", "-p", "ser_vec_w3"], "-C save-temps", None, {}),
    ("RE-005-node115-serialization-abci-greeting-decode-from-slice", "harness/Cargo.toml",
     [], "-Csave-temps -Csymbol-mangling-version=v0", "16", {}),
    ("RE-005-node115-serialization-datetime-decode", "harness/Cargo.toml",
     [], "-Csave-temps -Csymbol-mangling-version=v0", "16", {}),
    ("RE-005-node115-serialization-evmkvs-decode-from-slice", "harness/Cargo.toml",
     [], "-Csave-temps -Csymbol-mangling-version=v0", "16", {}),
    ("RE-005-node115-serialization-key32-arc-vec-decode", "harness/Cargo.toml",
     [], "-Csave-temps -Cno-vectorize-slp -Csymbol-mangling-version=v0", "16", {}),
    ("RE-005-node115-serialization-peer-entry-decode", "harness/Cargo.toml",
     [], "-Csave-temps -Csymbol-mangling-version=v0", "16", {}),
    ("RE-005-node115-serialization-u64-key32-decode-from-slice", "harness/Cargo.toml",
     [], "-Csave-temps -Csymbol-mangling-version=v0", "16", {}),
    ("RE-005-node115-serialization-u8x2048-inline-usize-pair-decode", "harness/Cargo.toml",
     [], "-Csave-temps -Csymbol-mangling-version=v0", "16", {}),
    ("RE-005-node115-serialization-vec-t96-decode", "harness/Cargo.toml",
     ["-p", "app96"], "-Csave-temps", None, {}),
    ("RE-005-node115-serialization-vec-u8-decode-232bd60", "harness/Cargo.toml",
     [], "-Csave-temps -Zmir-opt-level=1", "16", {"RUSTC_BOOTSTRAP": "1"}),
]

SPECIAL_PKTS = {
    "RE-001-node115-upper-twins-3",
    "RE-008-node115-newtype-deserialize-forwarders",
    "RE-005-node115-serialization-upstream-seq-varint",
    "RE-005-i3907-serialization-drop-and-vec-decode-wave1",
    "RE-005-node115-bincode-vec-decode",
    "RE-002-node115-bincode-io-error-link",
    "RE-005-node115-serialization-vec-key32-arc-decode",
}

ALL_PKTS = {p[0] for p in CARGO_HARNESS_PKTS} | SPECIAL_PKTS


def strip_nop_pad(prog):
    return prog.rstrip(b"\x00")


SKIP_OBJ_PREFIXES = (
    "build_script_", "tikv_jemalloc", "libc-", "cc-", "shlex-", "find_msvc",
    "proc_macro", "quote-", "syn-", "unicode_", "cfg_if-",
)


def collect_objs(deps_dir):
    paths = []
    for p in sorted(deps_dir.glob("*.o")):
        if p.name.startswith(SKIP_OBJ_PREFIXES):
            continue
        raw = p.read_bytes()
        if len(raw) < 64 or raw[:4] != b"\x7fELF":
            continue
        shoff = struct.unpack_from("<Q", raw, 40)[0]
        shnum = struct.unpack_from("<H", raw, 60)[0]
        if shoff == 0 or shnum == 0 or shnum >= 0xFF00 or shoff + 64 * shnum > len(raw):
            continue
        paths.append(p)
    return obj_functions(paths)


def compile_cargo_pkt(pkt, rel_manifest, extra_args, rustflags, cgu, extra_env):
    pdir = WI / pkt
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work", prefix=f"uw2-{pkt[-18:]}-") as tmp:
        tmp = Path(tmp)
        if rel_manifest == "harness/Cargo.toml":
            ws = tmp / "ws"
            shutil.copytree(pdir / "harness", ws)
            if pkt == "RE-005-node115-serialization-datetime-decode":
                chrono_rel = runpy.run_path(str(pdir / "rebuild.py"))["CHRONO"]
                shutil.copytree(ROOT / chrono_rel, ws / "chrono")
            cwd = ws
            manifest = ws / "Cargo.toml"
        else:
            cwd = pdir
            manifest = pdir / rel_manifest
        env = dict(os.environ)
        env.pop("RUSTC_BOOTSTRAP", None)
        env["RUSTFLAGS"] = rustflags
        env["CARGO_BUILD_JOBS"] = "4"
        if cgu is not None:
            env["CARGO_PROFILE_RELEASE_CODEGEN_UNITS"] = cgu
        env.update(extra_env)
        cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", *extra_args,
               "--manifest-path", str(manifest), "--target-dir", str(tmp / "t")]
        res = subprocess.run(cmd, cwd=str(cwd), env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"cargo failed for {pkt}:\n{res.stdout[-2000:]}")
        return collect_objs(tmp / "t/release/deps")


def compile_newtype_forwarders():
    pdir = WI / "RE-008-node115-newtype-deserialize-forwarders"
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        subprocess.run([
            "rustc", "+1.95.0", "--crate-type=rlib", "--target=x86_64-unknown-linux-gnu", "--edition=2021",
            "-Copt-level=3", "-Ccodegen-units=1", "-Crelocation-model=pie", "--emit=obj",
            "--crate-name=probe", "-o", str(tmp / "probe.o"), str(pdir / "probe.rs"),
        ], check=True, capture_output=True)
        return obj_functions([tmp / "probe.o"])


def compile_drop_and_vec_w1():
    pdir = WI / "RE-005-i3907-serialization-drop-and-vec-decode-wave1"
    mod = runpy.run_path(str(pdir / "rebuild.py"))
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work", prefix="uw2-dropw1-") as tmp:
        tdir = Path(tmp) / "t"
        mod["compile_templates"](target_dir=tdir)
        out = []
        for sub in ("release/deps", "release-cgu1/deps"):
            d = tdir / sub
            if d.is_dir():
                out.extend(collect_objs(d))
        return out


def compile_bincode_vec_decode():
    # 0x5824340 and 0x58258f0 belong to the 0x5825000 Vec<T> decoder group whose u64::decode lives in the
    # same CGU (proven in RE-005-node115-bincode-fork-container-unwind-records). Building container-unwind-records'
    # offline harness with --cfg apart="element" reproduces both code bytes and exact 3-row .gcc_except_table LSDAs.
    cu = WI / "RE-005-node115-bincode-fork-container-unwind-records"
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work", prefix="uw2-bvd-") as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=tmp, RUSTFLAGS='-C save-temps --cfg apart="element"',
                   CARGO_PROFILE_RELEASE_CODEGEN_UNITS="3", CARGO_BUILD_JOBS="4")
        res = subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                              "--manifest-path", str(cu / "harness/Cargo.toml")],
                             env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"cargo failed for bincode-vec-decode:\n{res.stdout[-2000:]}")
        return collect_objs(Path(tmp) / "release/deps")


def compile_bincode_io_error():
    pdir = WI / "RE-005-node115-bincode-fork-cgu-100pct-identity"
    mod = runpy.run_path(str(pdir / "verify.py"))
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work", prefix="uw2-ioerr-") as tmp:
        tdir = Path(tmp) / "t"
        env_old = os.environ.get("RUSTFLAGS")
        os.environ["RUSTFLAGS"] = "-C save-temps"
        try:
            mod["compile_thinlto_jemalloc"](target_dir=tdir)
        finally:
            if env_old is None:
                os.environ.pop("RUSTFLAGS", None)
            else:
                os.environ["RUSTFLAGS"] = env_old
        return collect_objs(tdir / "release/deps")


def compile_vec_key32_arc():
    pdir = WI / "RE-005-node115-serialization-vec-key32-arc-decode"
    base_h = WI / "RE-005-node115-bincode-fork-owned-element-decoders/harness"
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work", prefix="uw2-vk32-") as tmp:
        tmp = Path(tmp)
        h = tmp / "harness"
        shutil.copytree(base_h, h)
        blib = h / "bincode_fork/src/lib.rs"
        bs = blib.read_text()
        idx = bs.index("impl<T: Decode> Decode for Vec<T>")
        end_idx = bs.index("impl Decode for [u8; 20]", idx)
        bs = bs[:idx] + (pdir / "harness/vec_decode_patch.rs").read_text() + bs[end_idx:]
        blib.write_text(bs)
        tlib = h / "types_crate/src/lib.rs"
        tlib.write_text(tlib.read_text() + (pdir / "harness/key_arc40_patch.rs").read_text())
        m = h / "app/src/main.rs"
        ms = m.read_text()
        ms = ms.replace("pub fn drops(a: Vec<Arcs16>,", "pub fn drops(k40: Vec<KeyArc40Dir>, a: Vec<Arcs16>,")
        ms = ms.replace('drop(a);', 'drop(k40); println!("k"); drop(a);')
        ms = ms.replace("black_box(grow_host as *const ());",
                        "black_box(grow_host as *const ()); black_box(grow_host_40 as *const ());")
        ms = ms.replace(
            "let _ = black_box(<Vec<Arcs16Dir> as Decode>::decode(&mut dec));",
            "let _ = black_box(<Vec<Arcs16Dir> as Decode>::decode(&mut dec));\n    let _ = black_box(<Vec<KeyArc40Dir> as Decode>::decode(&mut dec));",
        )
        m.write_text(ms)
        env = dict(os.environ, RUSTFLAGS="-C save-temps", CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16",
                   CARGO_TARGET_DIR=str(tmp / "t"))
        res = subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                              "--manifest-path", str(h / "Cargo.toml")],
                             env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"cargo failed for vec-key32-arc:\n{res.stdout[-2000:]}")
        return collect_objs(tmp / "t/release/deps")


def compile_upstream_seq_varint():
    pdir = WI / "RE-005-node115-serialization-upstream-seq-varint"
    mod = runpy.run_path(str(pdir / "rebuild.py"))
    vdq = mod["vdq"]
    (ROOT / "work").mkdir(exist_ok=True)
    out = []
    for prog in ("decode", "encode"):
        with tempfile.TemporaryDirectory(dir=ROOT / "work", prefix=f"uw2-up-{prog}-") as tmp:
            ws = Path(tmp) / "harness"
            shutil.copytree(pdir / "harness", ws)
            mod["make_fork"](ws / "z_forks/bincode-fork", ())
            env = {k: v for k, v in os.environ.items() if k not in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS")}
            env.update(CARGO_TARGET_DIR=str(Path(tmp) / "target"), CARGO_HOME=str(Path(tmp) / "home"),
                       RUSTFLAGS="-C save-temps")
            subprocess.run([*vdq.BUILD, "-p", "seq_" + prog], cwd=ws, env=env, check=True, capture_output=True)
            out.extend(collect_objs(Path(tmp) / "target/release/deps"))
    return out


def already_covered_starts():
    cov = set()
    for p in ("RE-005-node115-bincode-fork-unwind-records/records.json",
              "RE-005-node115-bincode-fork-container-unwind-records/records.json",
              "RE-005-node115-serialization-unwind-wave1/records.json"):
        u = json.loads((WI / p).read_text())
        for k in ("windows", "records", "rows"):
            if k in u and isinstance(u[k], list):
                for r in u[k]:
                    v = r.get("start") or r.get("va") or r.get("node_va") or r.get("window_start")
                    if isinstance(v, str):
                        v = int(v, 16)
                    if v:
                        cov.add(v)
    return cov


def target_windows():
    cov = already_covered_starts()
    reg = [w for w in byte_progress.load_registry(ROOT)["windows"]
           if w.get("target") == "node115" and w.get("component") == "serialization"
           and Path(w["evidence"]).parent.name in ALL_PKTS]
    return sorted((w for w in reg if w["start"] not in cov), key=lambda w: w["start"])


def compile_records():
    tgt = Target((ROOT / TARGET).read_bytes())
    ws = target_windows()
    by_pkt = {}
    for w in ws:
        by_pkt.setdefault(Path(w["evidence"]).parent.name, []).append(w)

    # Check we account for every uncovered serialization window
    unknown = set(by_pkt) - ALL_PKTS
    check(not unknown, f"unhandled packets: {sorted(unknown)}")

    jobs = []
    for pkt, rel_m, extra_args, rf, cgu, eenv in CARGO_HARNESS_PKTS:
        if pkt in by_pkt:
            jobs.append((pkt, lambda p=pkt, m=rel_m, ea=extra_args, r=rf, c=cgu, ee=eenv:
                         compile_cargo_pkt(p, m, ea, r, c, ee)))
    if "RE-008-node115-newtype-deserialize-forwarders" in by_pkt:
        jobs.append(("RE-008-node115-newtype-deserialize-forwarders", compile_newtype_forwarders))
    if "RE-005-i3907-serialization-drop-and-vec-decode-wave1" in by_pkt:
        jobs.append(("RE-005-i3907-serialization-drop-and-vec-decode-wave1", compile_drop_and_vec_w1))
    if "RE-005-node115-bincode-vec-decode" in by_pkt:
        jobs.append(("RE-005-node115-bincode-vec-decode", compile_bincode_vec_decode))
    if "RE-002-node115-bincode-io-error-link" in by_pkt:
        jobs.append(("RE-002-node115-bincode-io-error-link", compile_bincode_io_error))
    if "RE-005-node115-serialization-vec-key32-arc-decode" in by_pkt:
        jobs.append(("RE-005-node115-serialization-vec-key32-arc-decode", compile_vec_key32_arc))
    if "RE-005-node115-serialization-upstream-seq-varint" in by_pkt:
        jobs.append(("RE-005-node115-serialization-upstream-seq-varint", compile_upstream_seq_varint))

    built = {}
    errors = []
    with ThreadPoolExecutor(max_workers=8) as ex:
        futs = [(pkt, ex.submit(fn)) for pkt, fn in jobs]
        for pkt, fut in futs:
            try:
                built[pkt] = fut.result()
                print(f"BUILT {pkt}: {len(built[pkt])} funcs", file=sys.stderr, flush=True)
            except Exception as e:
                errors.append((pkt, str(e)))
                print(f"ERR {pkt}: {e}", file=sys.stderr, flush=True)
    if errors:
        raise RuntimeError(f"{len(errors)} packet build(s) failed: {[p for p, _ in errors]}")

    # Load upper-twins-3 sibling mapping and u1 records for siblings 0x1609310 / 0x1609930
    u1_recs = {int(r["start"], 16) if isinstance(r["start"], str) else r["start"]: r
               for r in json.loads((WI / "RE-005-node115-bincode-fork-unwind-records/records.json").read_text())["windows"]}
    tw_data = json.loads((WI / "RE-001-node115-upper-twins-3/twins.json").read_text())
    tw_rows = tw_data if isinstance(tw_data, list) else tw_data.get("twins", tw_data.get("windows", []))
    sib_of = {r["start"]: r["sibling_start"] for r in tw_rows if r.get("component") == "serialization"}

    rows = []
    for w in ws:
        pkt = Path(w["evidence"]).parent.name
        start, end = w["start"], w["end"]
        size = end - start
        if pkt == "RE-001-node115-upper-twins-3":
            sib = sib_of[start]
            sr = u1_recs[sib]
            # u1 stores program with leading 0x00 aug_len byte; strip it to match Wave 1 schema
            prog_b = bytes.fromhex(sr["program"])
            check(prog_b[0] == 0, f"unexpected u1 aug_len for sibling {sib:#x}")
            rows.append(dict(
                id=w["id"],
                start=hex(start),
                size=size,
                packet=pkt,
                sibling=hex(sib),
                aug="zR",
                fde_range=sr["fde_range"],
                last_in_object=sr.get("last_in_object", False),
                cie=sr["cie"],
                program=prog_b[1:].hex(),
                lsda=None,
            ))
            continue

        tbody = tgt.body(start, size)
        hits = []
        for obj, idx, sym in built[pkt]:
            obody = obj.section(idx)
            if len(obody) != size:
                continue
            rel_offs = sorted(r[0] for r in obj.rel[idx])
            if mask_body(obody, rel_offs) == mask_body(tbody, rel_offs):
                hits.append((sym, extract_frame(obj, idx)))
        check(hits, f"no compiled match for {start:#x} ({size} B) in {pkt} (candidates={len(built[pkt])})")

        def norm_fr(fr):
            return (fr["aug"], fr["fde_range"], fr["cie"], linked_program(fr), fr["lsda"])

        first_fr = hits[0][1]
        if not all(norm_fr(h[1]) == norm_fr(first_fr) for h in hits):
            # Prefer exact target match only if there are distinct monomorphizations of same size; check all agree on aug/range/cie/cfa
            print(f"NOTE: multiple candidates for {start:#x} in {pkt}: {len(hits)}", file=sys.stderr)
        row = dict(
            id=w["id"],
            start=hex(start),
            size=size,
            packet=pkt,
            **first_fr,
        )
        # 0x1609960 is the sole zPLR FDE and final FDE of the bincode-fork CGU object in #115 too, so LLD
        # preserves its 8-byte object-end FDE padding verbatim (zero stripping needed).
        if start == 0x1609960 and row.get("last_in_object"):
            row["target_last_in_object"] = True
        rows.append(row)
    return dict(
        target=dict(path=TARGET, sha256=SHA256),
        rustc="1.95.0 (59807616e 2026-04-14)",
        packets=len(by_pkt),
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
        # Run diagnostic check first so any single mismatch is reported clearly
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

    committed = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_224_0234)
    stats = verify_records(committed, tgt)
    if args.rebuild:
        rebuilt = compile_records()
        check(rebuilt == committed, "rebuilt records differ from committed records.json")
    ctrl = run_controls(committed, tgt) if args.self_test else 0
    print(json.dumps(dict(stats, controls_rejected=ctrl, rebuilt=args.rebuild)))


if __name__ == "__main__":
    main()
