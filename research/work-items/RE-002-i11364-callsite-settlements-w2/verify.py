#!/usr/bin/env python3
"""Offline verifier and optional --rebuild driver for RE-002-i11364-callsite-settlements-w2.

Settles three previously open call-site-ranges windows of Linux x86-64 hl-node #115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301) to exact
unwind equality (code outside relocation fields identical AND FDE + CIE + personality +
LSDA byte-identical to #115):
  - 0x18de720 (6,235 B, rmp_serde::decode::Deserializer::any_inner)
  - 0x3f303b0 (  127 B, drop_in_place<Result<(Perp, Annotation), serde_json::Error>>)
  - 0x5a4e770 (  132 B, drop_in_place<Box376OrArc>)

Default mode requires zero compilers (pure offline ELF + manifest + negative controls).
Pass --rebuild to recompile all three offline harnesses under work/ and verify
bit-for-bit equality against #115 and results.tsv.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc
import unwind_registry as ur

EXPECTED_VAS = (0x18de720, 0x3f303b0, 0x5a4e770)


def frame_digest(fr):
    return ur.frame_digest(fr)


def frame_sizes(target, va):
    return ur.frame_sizes(target.frame(va))


def scan_objects_for_va(out_dir, target, va):
    want = target.frame(va)
    sz = want["range"]
    tbody = target.body(va, sz)
    matches = []
    for p in sorted(Path(out_dir).rglob("*.o")):
        blob = p.read_bytes()
        if blob[:4] != b"\x7fELF":
            continue
        obj = uc.Object(blob)
        for names, shndx, off, s in obj.functions():
            if s != sz:
                continue
            body, fields = obj.body(shndx, off, s)
            b1, b2 = bytearray(body), bytearray(tbody)
            for a, w in fields:
                b1[a:a + w] = b2[a:a + w] = bytes(w)
            if b1 == b2:
                fr = obj.frame(shndx, off)
                verdict = uc.cause(fr, want) if fr else "no-fde"
                matches.append({
                    "object": p.name,
                    "symbol": names[0],
                    "verdict": verdict,
                    "record": frame_digest(fr) if fr else "",
                    "reloc_fields": len(fields),
                    "non_reloc_equal_bytes": sz - sum(w for _, w in fields),
                })
    return matches


def rebuild_all(target, work_root):
    work_root = Path(work_root)
    if work_root.exists():
        shutil.rmtree(work_root)
    work_root.mkdir(parents=True)
    rebuilt = {}

    # 1. 0x5a4e770 (Box376OrArc, zero-dep jem_abi + mylib cgu=1)
    out_5a4e = work_root / "out_5a4e770"
    env_5a4e = dict(
        os.environ,
        CARGO_TARGET_DIR=str(out_5a4e),
        RUSTFLAGS=f"-C save-temps --remap-path-prefix={ROOT}=/src -C linker=/usr/bin/true",
    )
    subprocess.run(
        ["cargo", "+1.95.0", "build", "-q", "--release", "--offline", "--locked",
         "--target", "x86_64-unknown-linux-gnu",
         "--manifest-path", str(HERE / "box376_or_arc/Cargo.toml")],
        env=env_5a4e, check=True,
    )
    m5 = scan_objects_for_va(out_5a4e / "x86_64-unknown-linux-gnu", target, 0x5a4e770)
    eq5 = [m for m in m5 if m["verdict"] == "equal"]
    if not eq5:
        raise RuntimeError(f"0x5a4e770 did not rebuild to equal: {m5}")
    rebuilt[0x5a4e770] = (eq5[0], "box376_or_arc (zero-dep jem_abi + mylib cgu=1)")

    # 2. 0x18de720 (rmp_serde::decode::Deserializer::any_inner, alloy-serde@all64 + non-nounwind any_num)
    as_dir = ROOT / "research/work-items/RE-002-node115-deps-wave-alloy-serde"
    as_tmp = work_root / "alloy_18de720"
    shutil.copytree(as_dir, as_tmp)
    rmp_tmp = work_root / "rmp_serde_mod"
    shutil.copytree(ROOT / "src/node-runtime/vendor/rmp-serde-1.3.0", rmp_tmp)
    dec_p = rmp_tmp / "src/decode.rs"
    dec_t = dec_p.read_text()
    sig = "fn any_num<'de, R: ReadSlice<'de>, V: Visitor<'de>>(rd: &mut R, visitor: V, marker: Marker) -> Result<V::Value, Error> {"
    if sig not in dec_t:
        raise RuntimeError("any_num signature not found in vendored rmp-serde-1.3.0")
    dec_p.write_text(dec_t.replace(sig, sig + "\n    if core::hint::black_box(false) { panic!(); }", 1))
    ct = (as_tmp / "Cargo.toml").read_text()
    ct = ct.replace("../../../src/", f"{ROOT}/src/")
    ct = ct.replace(
        f'rmp-serde = {{ path = "{ROOT}/src/node-runtime/vendor/rmp-serde-1.3.0" }}',
        f'rmp-serde = {{ path = "{rmp_tmp}" }}',
    )
    (as_tmp / "Cargo.toml").write_text(ct)
    jem_ct = (as_tmp / "jem/Cargo.toml").read_text()
    jem_ct = jem_ct.replace(
        "../../RE-002-i3929-sysroot-btree-fromiter-census",
        f"{ROOT}/research/work-items/RE-002-i3929-sysroot-btree-fromiter-census",
    )
    (as_tmp / "jem/Cargo.toml").write_text(jem_ct)
    out_18de = work_root / "out_18de720"
    env_18de = dict(
        os.environ,
        CARGO_TARGET_DIR=str(out_18de),
        CARGO_PROFILE_RELEASE_CODEGEN_UNITS="64",
        RUSTFLAGS=f"-C save-temps --remap-path-prefix={ROOT}=/src",
    )
    subprocess.run(
        ["cargo", "+1.95.0", "build", "-q", "--release", "--offline", "--locked",
         "--features", "pack-slice,pack-read,json-str,json-slice,json-value,encode,wrapped",
         "--manifest-path", str(as_tmp / "Cargo.toml")],
        env=env_18de, check=True,
    )
    m1 = scan_objects_for_va(out_18de, target, 0x18de720)
    eq1 = [m for m in m1 if m["verdict"] == "equal"]
    if not eq1:
        raise RuntimeError(f"0x18de720 did not rebuild to equal: {m1}")
    rebuilt[0x18de720] = (eq1[0], "RE-002-node115-deps-wave-alloy-serde@all64 (any_num may-unwind)")

    # 3. 0x3f303b0 (drop_in_place<Result<(Perp, Annotation), serde_json::Error>>, family_b second+content@16 + Annotation UnwZst)
    fb_dir = ROOT / "research/work-items/RE-002-node115-serde-family-b/harness"
    fb_tmp = work_root / "fb_3f303b0"
    shutil.copytree(fb_dir, fb_tmp)
    for ct_p in fb_tmp.rglob("Cargo.toml"):
        orig_dir = (fb_dir / ct_p.relative_to(fb_tmp)).parent
        def repl(m):
            p = m.group(1)
            if p.startswith("../"):
                resolved = (orig_dir / p).resolve()
                if resolved.exists() and not resolved.is_relative_to(fb_dir):
                    return f'path = "{resolved}"'
            return m.group(0)
        ct_p.write_text(re.sub(r'path = "([^"]+)"', repl, ct_p.read_text()))
    exch_p = fb_tmp / "l/src/exch.rs"
    exch_t = exch_p.read_text()
    m_ann = re.search(r"pub struct Annotation \{[^}]*\}", exch_t)
    if not m_ann:
        raise RuntimeError("struct Annotation not found in family_b exch.rs")
    zst_def = (
        "\n#[derive(Default)]\n"
        "pub struct UnwZst;\n"
        "impl Drop for UnwZst {\n"
        "    #[inline(never)]\n"
        "    fn drop(&mut self) {\n"
        "        if std::hint::black_box(false) { panic!(); }\n"
        "        std::hint::black_box(self);\n"
        "    }\n"
        "}\n"
    )
    new_ann = m_ann.group(0)[:-1] + "    #[serde(skip)] pub _unw: UnwZst,\n}"
    exch_p.write_text(exch_t[:m_ann.start()] + new_ann + exch_t[m_ann.end():] + zst_def)
    out_3f30 = work_root / "out_3f303b0"
    env_3f30 = dict(
        os.environ,
        CARGO_TARGET_DIR=str(out_3f30),
        CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16",
        RUSTFLAGS=f"-C save-temps -C symbol-mangling-version=v0 --remap-path-prefix={ROOT}=/src",
    )
    # Final link of family_b_bin may fail with undefined _rjem_* symbols; all .o files are emitted beforehand.
    subprocess.run(
        ["cargo", "+1.95.0", "build", "-q", "--release", "--offline", "--locked",
         "--features", "second,content",
         "--manifest-path", str(fb_tmp / "Cargo.toml")],
        env=env_3f30, check=False,
    )
    m3 = scan_objects_for_va(out_3f30, target, 0x3f303b0)
    eq3 = [m for m in m3 if m["verdict"] == "equal"]
    if not eq3:
        raise RuntimeError(f"0x3f303b0 did not rebuild to equal: {m3}")
    rebuilt[0x3f303b0] = (eq3[0], "RE-002-node115-serde-family-b second+content@16 (Annotation UnwZst)")

    shutil.rmtree(work_root, ignore_errors=True)
    return rebuilt


def verify_rows(target, rows):
    seen = set()
    for row in rows:
        va = int(row["start"], 16)
        seen.add(va)
        if va not in target.fdes:
            raise ValueError(f"{va:#x} is not a #115 FDE start")
        fr = target.frame(va)
        if int(row["bytes"]) != fr["range"]:
            raise ValueError(f"{va:#x} code bytes mismatch: {row['bytes']} != {fr['range']}")
        if row["result"] != "equal":
            raise ValueError(f"{va:#x} unexpected verdict {row['result']}")
        want_rec = frame_digest(fr)
        if row["record"] != want_rec:
            raise ValueError(f"{va:#x} record digest mismatch: {row['record']} != {want_rec}")
        fde_b, lsda_b = frame_sizes(target, va)
        if int(row["fde_bytes"]) != fde_b or int(row["lsda_bytes"]) != lsda_b:
            raise ValueError(f"{va:#x} frame/lsda size mismatch")
    if seen != set(EXPECTED_VAS):
        raise ValueError(f"expected VAs {sorted(hex(x) for x in EXPECTED_VAS)}, got {sorted(hex(x) for x in seen)}")


def load_tsv(path):
    lines = Path(path).read_text().splitlines()
    hdr = lines[0].split("\t")
    return [dict(zip(hdr, ln.split("\t"))) for ln in lines[1:] if ln.strip()]


def verify_manifest():
    assert sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (HERE / "MANIFEST.sha256").read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")) == ['README.md', 'box376_or_arc/Cargo.lock', 'box376_or_arc/Cargo.toml', 'box376_or_arc/jem/Cargo.toml', 'box376_or_arc/mylib/Cargo.toml', 'box376_or_arc/mylib/src/lib.rs', 'box376_or_arc/src/main.rs', 'offline.log', 'results.tsv', 'summary.json', 'verify.py']
    mp = HERE / "MANIFEST.sha256"
    for line in mp.read_text().splitlines():
        if not line.strip():
            continue
        want_h, rel = line.split("  ", 1)
        got_h = hashlib.sha256((HERE / rel).read_bytes()).hexdigest()
        if got_h != want_h:
            raise ValueError(f"MANIFEST mismatch for {rel}: {got_h} != {want_h}")


def run_self_test(target, rows):
    # Control 1: mutated record digest must be rejected
    bad1 = [dict(r) for r in rows]
    bad1[0]["record"] = "0" * 16
    try:
        verify_rows(target, bad1)
        raise AssertionError("control 1 failed: mutated digest accepted")
    except ValueError:
        pass
    # Control 2: mutated verdict must be rejected
    bad2 = [dict(r) for r in rows]
    bad2[1]["result"] = "call-site-ranges"
    try:
        verify_rows(target, bad2)
        raise AssertionError("control 2 failed: non-equal verdict accepted")
    except ValueError:
        pass
    # Control 3: mutated code size must be rejected
    bad3 = [dict(r) for r in rows]
    bad3[2]["bytes"] = str(int(bad3[2]["bytes"]) + 1)
    try:
        verify_rows(target, bad3)
        raise AssertionError("control 3 failed: wrong code size accepted")
    except ValueError:
        pass
    # Control 4: mutated LSDA size must be rejected
    bad4 = [dict(r) for r in rows]
    bad4[0]["lsda_bytes"] = str(int(bad4[0]["lsda_bytes"]) - 1)
    try:
        verify_rows(target, bad4)
        raise AssertionError("control 4 failed: wrong LSDA size accepted")
    except ValueError:
        pass
    # Control 5: missing settled window must be rejected
    try:
        verify_rows(target, rows[:-1])
        raise AssertionError("control 5 failed: missing window accepted")
    except ValueError:
        pass
    # Control 6: altered LSDA/call-site row in frame must fail uc.cause != equal
    want = target.frame(0x5a4e770)
    mut = dict(want)
    mut["lsda"] = want["lsda"] + b"\x00"
    mut["sites"] = [(0, 69, 0, 0)] + list(want["sites"])
    if uc.cause(mut, want) != "call-site-ranges":
        raise AssertionError(f"control 6 failed: expected call-site-ranges, got {uc.cause(mut, want)}")
    print("self-test: 6/6 negative controls rejected as expected")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--rebuild", action="store_true", help="Recompile all 3 harnesses offline under work/")
    ap.add_argument("--write", action="store_true", help="Write results.tsv and summary.json from --rebuild")
    ap.add_argument("--self-test", action="store_true", help="Run negative/corruption controls")
    args = ap.parse_args()

    target = uc.load_target()
    if args.rebuild:
        rebuilt = rebuild_all(target, ROOT / "work/re002_i11364_callsite_settlements_w2")
        out_rows = []
        for va in EXPECTED_VAS:
            m, src = rebuilt[va]
            fr = target.frame(va)
            fde_b, lsda_b = frame_sizes(target, va)
            out_rows.append({
                "start": f"{va:#x}",
                "bytes": str(fr["range"]),
                "result": m["verdict"],
                "record": m["record"],
                "fde_bytes": str(fde_b),
                "lsda_bytes": str(lsda_b),
                "source": src,
                "symbol": m["symbol"],
            })
        verify_rows(target, out_rows)
        tsv_lines = ["\t".join(["start", "bytes", "result", "record", "fde_bytes", "lsda_bytes", "source", "symbol"])]
        for r in out_rows:
            tsv_lines.append("\t".join(r[k] for k in ["start", "bytes", "result", "record", "fde_bytes", "lsda_bytes", "source", "symbol"]))
        tsv_text = "\n".join(tsv_lines) + "\n"
        if args.write:
            (HERE / "results.tsv").write_text(tsv_text)
            summary = {
                "target_sha256": uc.SHA256,
                "settled_count": len(out_rows),
                "settled_code_bytes": sum(int(r["bytes"]) for r in out_rows),
                "settled_fde_bytes": sum(int(r["fde_bytes"]) for r in out_rows),
                "settled_lsda_bytes": sum(int(r["lsda_bytes"]) for r in out_rows),
                "windows": [
                    {
                        "start": r["start"],
                        "code_bytes": int(r["bytes"]),
                        "verdict": r["result"],
                        "record": r["record"],
                        "fde_bytes": int(r["fde_bytes"]),
                        "lsda_bytes": int(r["lsda_bytes"]),
                        "reloc_fields": rebuilt[int(r["start"], 16)][0]["reloc_fields"],
                        "non_reloc_equal_bytes": rebuilt[int(r["start"], 16)][0]["non_reloc_equal_bytes"],
                        "source": r["source"],
                        "symbol": r["symbol"],
                    }
                    for r in out_rows
                ],
                "remaining_open_diagnostics": [
                    {
                        "start": "0x5a4c620",
                        "code_bytes": 188,
                        "status": "open",
                        "note": "EnumBoxArcVec (Class 2): same-CGU Arc::drop_slow nounwind removes the extra row, but separating <Vec<Elem432> as Drop>::drop without reloading vec.buf.cap (%r14) remains open (199 B in cgu=2 vs 188 B in #115).",
                    },
                    {
                        "start": "0x38907e0",
                        "code_bytes": 394,
                        "status": "open",
                        "note": "BTreeMap<Time, Vec<Withdrawal>>::from_iter (dex batch-9): import-instr-limit 72..85 preserves 394 B code match with call-site-ranges (pad 371 on 0x436df40 insertion_sort_shift_left); import-instr-limit >= 90 changes inlining so 394 B no longer appears.",
                    },
                    {
                        "start": "0x1542210",
                        "code_bytes": 275,
                        "status": "open",
                        "note": "BTreeMap<String, V72>::drop (Class 3): both compiler-generated 6-variant enum V72Enum and Drop struct D72 match all 275 B code outside relocs with identical landing pads, but place invoke begin label at +0xbb instead of #115's +0xd1.",
                    },
                ],
            }
            (HERE / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
            print("Wrote results.tsv and summary.json")
        else:
            committed = (HERE / "results.tsv").read_text()
            if committed != tsv_text:
                raise RuntimeError("rebuilt results.tsv differs from committed results.tsv")
            print("rebuild: 3/3 windows reproduced bit-for-bit equal to #115 and committed results.tsv")

    rows = load_tsv(HERE / "results.tsv")
    verify_rows(target, rows)
    if not args.write:
        verify_manifest()
    if args.self_test:
        run_self_test(target, rows)
    print(f"OK: verified {len(rows)} settled call-site windows (all equal to #115 {uc.SHA256[:16]})")


if __name__ == "__main__":
    main()
