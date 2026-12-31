#!/usr/bin/env python3
"""RE-010 #3924: exact-extent rebuild and relocation-qualified comparison of the five remaining
timed/recording outer routers and shared admission helpers in Linux x86-64 node #115:

  1. 0x54a3a00..0x54a4468 (2,664 B): timed outer 92-arm action router (jump table 0x92688c, 100 relocs)
  2. 0x54a2f90..0x54a39f8 (2,664 B): recording outer 92-arm action router (jump table 0x92671c, 100 relocs)
  3. 0x5551140..0x555153b (1,019 B): timed/recording freeze admission helper (jump table 0x926b2c, 8 relocs)
  4. 0x5551540..0x5551914 (  980 B): timed user-class admission helper (jump table 0x926b40, 14 relocs)
  5. 0x5551920..0x5551cf4 (  980 B): recording user-class admission helper (jump table 0x926b54, +0xb70 shift, 14 relocs)

All five compile offline from independently authored Rust with rustc 1.95.0 using the locked harness,
and match 100.0% of non-relocation bytes plus 100.0% of jump-table entries and relocation targets in node #115.

    python3 research/work-items/RE-010-node115-timed-recording-routers-and-admission/verify.py          # verify
    python3 research/work-items/RE-010-node115-timed-recording-routers-and-admission/verify.py --write  # regenerate
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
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
import x86_115 as X  # noqa: E402

DSA_DIR = ROOT / "research/work-items/RE-010-node115-dispatch-switches-aligned"
AF_DIR = ROOT / "research/work-items/RE-010-node115-admission-freeze"
AUC_DIR = ROOT / "research/work-items/RE-010-node115-admission-user-class"
ENTRIES = ROOT / "research/work-items/RE-010-node115-action-entry-inventory/entries.tsv"

RECORDS = HERE / "records.json"
REBUILT = HERE / "rebuilt.hex"
OFFLINE_LOG = HERE / "offline.log"
MANIFEST = HERE / "MANIFEST.sha256"

OUTER_INFRA = {
    "feature": 0x64E1028,
    "clock": 0x5C842E0,
    "elapsed": 0x5C84210,
    "drop_in_place": 0x5620AA0,
    "_Unwind_Resume": 0x63F0A50,
    "panic_in_cleanup": 0x64DF4C0,
}

FREEZE_DESTS = [
    0x926B2C, 0x926B2C, 0x64E7A88, 0x64DFB50,
    0x64768D8, 0x64DF830, 0x64A3718, 0x64DF830,
]

ADM2_DESTS_TIMED = [
    0x926B40, 0x64E4EC8, 0x51E4C80, 0x64E7A08, 0x64E7A90, 0x64E7A90,
    0x51E4C80, 0x64E7A98, 0x4EF4C00, 0x5630000, 0x51E4C80, 0x51E4C80,
    0x63F0A50, 0x64DF4C0,
]
ADM2_DESTS_RECORDING = [0x926B54] + ADM2_DESTS_TIMED[1:]


def load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def load_entries() -> dict[tuple[str, str], int]:
    out = {}
    for line in ENTRIES.read_text().splitlines()[1:]:
        r = line.split("\t")
        if r[0] in ("timed", "recording"):
            out[(r[0], r[2])] = int(r[3], 16)
    return out


def compiled_arms(meta: dict) -> list[int]:
    """Block offsets from the compiled function start, read from its .rodata jump-table relocations."""
    arms = []
    for off, kind, symbol, addend in meta["table_relocations"]:
        if (off, kind, symbol) != (4 * len(arms), 2, ".text." + meta["symbol"]):
            raise ValueError("unexpected compiled table relocation")
        arms.append(addend - off)
    return arms


def compile_outer_router(dsa) -> tuple[str, bytes, list[int], list[dict]]:
    """Build timed/recording outer router from dispatch_aligned.rs with arm 28 SpotUser by-ref (&u32)."""
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as td_s:
        td = Path(td_s)
        for fname in ("dispatch_aligned.rs", "roots.rs", "slots.rs"):
            shutil.copy(DSA_DIR / fname, td / fname)
        (td / "dispatch_aligned.rs").write_text(
            (td / "dispatch_aligned.rs").read_text().replace(
                "28 SpotUser(u32) => spot_user(arg0: u32) |v| (*v),",
                "28 SpotUser(u32) => spot_user(arg0: &u32) |v| (v),",
            )
        )
        (td / "slots.rs").write_text(
            (td / "slots.rs").read_text().replace("fn spot_user(arg0: u32,", "fn spot_user(arg0: &u32,")
        )
        (td / "roots.rs").write_text(
            (td / "roots.rs").read_text().replace("28 spot_user(arg0: u32),", "28 spot_user(arg0: &u32),")
        )
        lib = str(td / "libslots.rlib")
        obj_p = str(td / "roots.o")
        subprocess.run(
            ["rustc", "+1.95.0", "--crate-type=rlib", *dsa.FLAGS, str(td / "slots.rs"), "-o", lib],
            check=True,
        )
        subprocess.run(
            ["rustc", "+1.95.0", "--extern", "slots=" + lib, *dsa.FLAGS, str(td / "roots.rs"),
             "--crate-type=bin", "--emit=obj", "-o", obj_p],
            check=True,
        )
        obj = dsa.Object(Path(obj_p).read_bytes())
        return obj.function("central")


def verify_body(img: X.Image, start: int, end: int, body: bytes, relocs: list[dict], expected_targets: list[int],
                table_va: int, expected_arms: list[int] | None = None) -> dict:
    fde_s, fde_e = img.exact_fde(start)
    if (fde_s, fde_e) != (start, end):
        raise ValueError(f"FDE mismatch for {start:#x}: got {fde_s:#x}..{fde_e:#x}")
    target = bytes(img.blob[img.offset(start):img.offset(end)])
    if len(body) != len(target):
        raise ValueError(f"size mismatch at {start:#x}: src {len(body)} != target {len(target)}")
    if len(relocs) != len(expected_targets):
        raise ValueError(f"reloc count mismatch at {start:#x}: {len(relocs)} != {len(expected_targets)}")

    rel_map = img.relative()
    rmask = set()
    bound = []
    for r, want_va in zip(relocs, expected_targets):
        off, width = r["offset"], r["width"]
        for b in range(off, off + width):
            rmask.add(b)
        disp = struct.unpack_from("<i", img.blob, img.offset(start + off))[0]
        actual_va = start + off + 4 + disp
        if actual_va != want_va:
            raise ValueError(
                f"reloc target mismatch at {start:#x}+{off:#x} ({r.get('method') or r.get('symbol')}): "
                f"actual {actual_va:#x} != expected {want_va:#x}"
            )
        entry = {
            "offset": off,
            "width": width,
            "kind": r["kind"],
            "addend": r["addend"],
            "symbol": r["symbol"],
            "target_va": actual_va,
        }
        if actual_va in rel_map:
            entry["got_target_va"] = rel_map[actual_va]
        bound.append(entry)

    nonrel = [i for i in range(len(target)) if i not in rmask]
    mism = [i for i in nonrel if body[i] != target[i]]
    if mism:
        raise ValueError(f"non-relocation mismatch at {start:#x}: {len(mism)} bytes, first={mism[:10]}")

    # Verify jump table entries in .rodata when expected_arms is provided.
    table_arms_verified = 0
    if expected_arms is not None:
        for idx, want_off in enumerate(expected_arms):
            rel_val = struct.unpack_from("<i", img.blob, img.offset(table_va + 4 * idx))[0]
            actual_off = (table_va + rel_val) - start
            if actual_off != want_off:
                raise ValueError(
                    f"jump table {table_va:#x}[{idx}] mismatch for {start:#x}: "
                    f"actual {actual_off:#x} != src {want_off:#x}"
                )
        table_arms_verified = len(expected_arms)

    raw_eq = sum(a == b for a, b in zip(body, target))
    return {
        "start": start,
        "end": end,
        "size": len(target),
        "table_va": table_va,
        "table_arms_verified": table_arms_verified,
        "target_body_sha256": sha256_bytes(target),
        "source_body_sha256": sha256_bytes(body),
        "raw_equal_bytes": raw_eq,
        "non_reloc_equal_bytes": len(nonrel),
        "non_reloc_total_bytes": len(nonrel),
        "relocations": bound,
    }


def build_all(img: X.Image) -> tuple[bytes, dict, list[str]]:
    dsa = load_mod("dsa_aligned", DSA_DIR / "verify.py")
    af = load_mod("af_freeze", AF_DIR / "verify.py")
    auc = load_mod("auc_class", AUC_DIR / "verify.py")
    entries = load_entries()

    # 1 & 2. Timed & recording outer routers (compiled from clean safe Rust, arm 28 by-ref).
    outer_sym, outer_body, outer_arms, outer_rels = compile_outer_router(dsa)

    def outer_targets(copy: str, table_va: int) -> list[int]:
        out = []
        for r in outer_rels:
            m = r["method"]
            if m == "jump_table":
                out.append(table_va)
            elif m in OUTER_INFRA:
                out.append(OUTER_INFRA[m])
            elif (copy, m) in entries:
                out.append(entries[(copy, m)])
            else:
                raise ValueError(f"unknown outer reloc method {m}")
        return out

    # 3. Freeze admission helper 0x5551140 (compiled from admission-freeze/main.rs).
    freeze_body, freeze_meta = af.build(af.FLAGS)
    freeze_arms = compiled_arms(freeze_meta)
    if freeze_arms != [0x70, 0x268, 0x2C2, 0x70, 0x70]:
        raise ValueError("compiled freeze table differs from the admission-freeze arms")

    # 4. Timed user-class admission helper 0x5551540 (compiled from admission-user-class/main.rs).
    adm_t_body, adm_t_meta = auc.build()
    adm_arms = compiled_arms(adm_t_meta)
    if adm_arms != [0x17B, 0x156, 0xF0, 0x203, 0x16E]:
        raise ValueError("compiled user-class table differs from the admission-user-class arms")

    # 5. Recording user-class admission helper 0x5551920 (+0xb70 layout shift: dexes=0x1330, users=0x14d8).
    orig_inputs = auc.inputs

    def rec_inputs():
        d = orig_inputs()
        src = d["main.rs"].decode()
        src = src.replace("0x7c0 - 0xd8", "0x1330 - 0xd8")
        src = src.replace("0x968 - 0x7c0", "0x14d8 - 0x1330")
        src = src.replace("assert!(std::mem::offset_of!(Exchange, users) == 0x968);",
                          "assert!(std::mem::offset_of!(Exchange, users) == 0x14d8);")
        d["main.rs"] = src.encode()
        return d

    auc.inputs = rec_inputs
    try:
        adm_r_body, adm_r_meta = auc.build()
    finally:
        auc.inputs = orig_inputs

    specs = [
        ("node115-fp-action-dispatch-timed-outer-54a3a00",
         "Action dispatch timed outer 92-arm router at 0x54a3a00",
         0x54A3A00, 0x54A4468, outer_body, outer_rels, outer_targets("timed", 0x92688C), 0x92688C, outer_arms, outer_sym),
        ("node115-fp-action-dispatch-recording-outer-54a2f90",
         "Action dispatch recording outer 92-arm router at 0x54a2f90",
         0x54A2F90, 0x54A39F8, outer_body, outer_rels, outer_targets("recording", 0x92671C), 0x92671C, outer_arms, outer_sym),
        ("node115-fp-action-dispatch-timed-freeze-5551140",
         "Action dispatch timed/recording token and pair freeze check at 0x5551140",
         0x5551140, 0x555153B, freeze_body, freeze_meta["relocations"], FREEZE_DESTS, 0x926B2C, freeze_arms, freeze_meta["symbol"]),
        ("node115-fp-action-dispatch-timed-user-class-5551540",
         "Action dispatch timed user-class admission check at 0x5551540",
         0x5551540, 0x5551914, adm_t_body, adm_t_meta["relocations"], ADM2_DESTS_TIMED, 0x926B40, adm_arms, adm_t_meta["symbol"]),
        ("node115-fp-action-dispatch-recording-user-class-5551920",
         "Action dispatch recording user-class admission check at 0x5551920",
         0x5551920, 0x5551CF4, adm_r_body, adm_r_meta["relocations"], ADM2_DESTS_RECORDING, 0x926B54,
         compiled_arms(adm_r_meta), adm_r_meta["symbol"]),
    ]

    blob = bytearray()
    recs = []
    lines = [f"node115 {X.SHA256}"]
    for wid, label, start, end, body, relocs, want_targets, table_va, arms, sym in specs:
        rec = verify_body(img, start, end, body, relocs, want_targets, table_va, arms)
        rec["id"] = wid
        rec["label"] = label
        rec["symbol"] = sym
        rec["compiled_table_offsets"] = list(arms)
        rec["source_offset"] = len(blob)
        rec["rebuilt_offset"] = len(blob)
        rec["rebuilt_length"] = len(body)
        blob.extend(body)
        recs.append(rec)
        lines.append(
            f"{wid} {start:#x}..{end:#x} {rec['size']} B nonrel={rec['non_reloc_equal_bytes']}/{rec['non_reloc_total_bytes']} "
            f"relocs={len(rec['relocations'])} table={table_va:#x} ({rec['table_arms_verified']} arms)"
        )
    total_b = sum(r["size"] for r in recs)
    lines.append(f"5 FDEs {total_b} bytes verified (100% non-reloc + 100% reloc + 100% jump-table)")

    doc = {
        "schema_version": 1,
        "target_sha256": X.SHA256,
        "rustc": subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
        "rebuilt_sha256": sha256_bytes(bytes(blob)),
        "records": recs,
    }
    return bytes(blob), doc, lines


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    img = X.load_image()
    blob, doc, lines = build_all(img)
    hex_text = blob.hex() + "\n"
    rec_text = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    log_text = "\n".join(lines) + "\n"

    if args.write:
        REBUILT.write_text(hex_text)
        RECORDS.write_text(rec_text)
        OFFLINE_LOG.write_text(log_text)
        print(log_text, end="")
        return

    if not REBUILT.is_file() or REBUILT.read_text() != hex_text:
        raise SystemExit("rebuilt.hex mismatch vs fresh offline rustc 1.95.0 build")
    if not RECORDS.is_file() or json.loads(RECORDS.read_text()) != doc:
        raise SystemExit("records.json mismatch vs fresh offline rustc 1.95.0 build")
    print(log_text, end="")


if __name__ == "__main__":
    main()
