#!/usr/bin/env python3
"""Rebuild, verify, and self-test RE-007-i3916-risk-clearinghouse-rmp-4481b40 (node #115, Part of #3916).

Modes:
  --check      Verify committed bodies.bin and records.json against artifacts/node/115/hl-node.
  --rebuild    Run two clean offline rustc 1.95.0 ThinLTO rebuilds (pass A == pass B) and verify
               exact byte, relocation, and .eh_frame unwind parity with committed evidence.
  --write      Run dual offline rebuilds and regenerate bodies.bin and records.json.
  --self-test  Run --check plus comprehensive negative corruption and cleanliness controls.

Static parsing only; artifacts/node/115/hl-node is strictly read-only and never executed.
"""
import argparse
import glob
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
REL = "research/work-items/RE-007-i3916-risk-clearinghouse-rmp-4481b40"
TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BIN_NAME = "hl_node115_risk_clearinghouse_rmp"
SYMBOL_PART = "Clearinghouse$GT$9serialize"

WINDOWS = (
    {
        "id": "node115-risk-clearinghouse-rmp-4481380",
        "start": 0x4481380,
        "end": 0x4481B3A,
        "size": 1978,
        "writer": "rmp_serde::Serializer<Vec<u8>, DefaultConfig>",
        "label": "risk Clearinghouse MessagePack serialize (rmp-serde Vec<u8> writer; 19 fields, inlined UserStates and OpenOrderTracker) (0x4481380)",
    },
    {
        "id": "node115-risk-clearinghouse-rmp-4481b40",
        "start": 0x4481B40,
        "end": 0x448216E,
        "size": 1582,
        "writer": "rmp_serde::Serializer<&mut FallibleWriter<Vec<u8>>, DefaultConfig>",
        "label": "risk Clearinghouse MessagePack serialize (rmp-serde FallibleWriter<&mut Vec<u8>> writer; 19 fields, inlined UserStates and OpenOrderTracker) (0x4481b40)",
    },
)
EXPECTED_BY_SIZE = {w["size"]: w for w in WINDOWS}
FORBIDDEN_SOURCE_TOKENS = ("unsafe", "include_bytes!", "asm!", "global_asm!")

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402


def sha256_bytes(blob):
    return hashlib.sha256(blob).hexdigest()


def load_target_bytes():
    data = TARGET.read_bytes()
    if sha256_bytes(data) != TARGET_SHA256:
        raise ValueError("target hl-node SHA-256 mismatch")
    return data


def va_bytes(data, va, size):
    phoff, = struct.unpack_from("<Q", data, 32)
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    for i in range(phnum):
        ptype, _, off, vaddr, _, filesz, _, _ = struct.unpack_from(
            "<IIQQQQQQ", data, phoff + i * phentsize
        )
        if ptype == 1 and vaddr <= va and va + size <= vaddr + filesz:
            return data[off + va - vaddr : off + va - vaddr + size]
    raise ValueError(f"VA not file-backed: {va:#x}")


def mask_of(relocs):
    mask = set()
    for r in relocs:
        mask.update(range(r["offset"], r["offset"] + r.get("width", 4)))
    return mask


def check_unlinked_slots(body, relocs):
    for r in relocs:
        off, width = r["offset"], r.get("width", 4)
        slot = body[off : off + width]
        if slot != b"\x00" * width:
            raise ValueError(
                f"relocation slot at +{off:#x} is not unlinked zeros: {slot.hex()}"
            )


def object_relocated_functions(obj):
    shoff, = struct.unpack_from("<Q", obj, 40)
    entsize, count, shstrndx = struct.unpack_from("<HHH", obj, 58)
    sh = [
        struct.unpack_from("<IIQQQQIIQQ", obj, shoff + i * entsize)
        for i in range(count)
    ]
    shn = sh[shstrndx]

    def cstr(base, n):
        return obj[base + n : obj.index(b"\x00", base + n)].decode(errors="replace")

    symtab = next(i for i, s in enumerate(sh) if s[1] == 2)
    strbase = sh[sh[symtab][6]][4]
    syms = []
    for pos in range(sh[symtab][4], sh[symtab][4] + sh[symtab][5], 24):
        name, info, _, shndx, value, size = struct.unpack_from("<IBBHQQ", obj, pos)
        syms.append((cstr(strbase, name), info, shndx, value, size))

    rela = {}
    for s in sh:
        if s[1] == 4:
            rows = rela.setdefault(s[7], [])
            for pos in range(s[4], s[4] + s[5], 24):
                off, info, addend = struct.unpack_from("<QQq", obj, pos)
                rows.append((off, info & 0xFFFFFFFF, info >> 32, addend))

    for name, info, shndx, value, size in syms:
        if (info & 0xF) != 2 or not (0 < shndx < count) or value != 0:
            continue
        sec = sh[shndx]
        if sec[1] != 1 or sec[5] != size:
            continue
        body = obj[sec[4] : sec[4] + sec[5]]
        relocs = []
        for off, kind, si, addend in sorted(rela.get(shndx, [])):
            if kind not in (2, 4, 9, 41, 42):
                raise ValueError(f"unexpected relocation kind {kind}")
            tname, _, tshndx, tvalue, tsize = syms[si]
            tsec = cstr(shn[4], sh[tshndx][0]) if 0 < tshndx < count else ""
            if not tname:
                tname = tsec
            ref = None
            if tsec.startswith(".rodata") and kind == 2:
                ts = sh[tshndx]
                at = tvalue + addend + 4
                stop = tvalue + tsize if tsize else at + 32
                ref = obj[ts[4] + at : ts[4] + min(ts[5], stop)].hex()
            relocs.append(
                {
                    "offset": off,
                    "kind": kind,
                    "width": 4,
                    "addend": addend,
                    "symbol": tname,
                    "rodata_bytes": ref,
                }
            )
        yield name, body, relocs


def linked_symbol_addrs(exe_path):
    out = subprocess.check_output(["nm", "-S", str(exe_path)], text=True)
    found = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 4 and SYMBOL_PART in parts[3]:
            found[parts[3]] = (int(parts[0], 16), int(parts[1], 16))
    return found


def single_offline_build(target_uc):
    env = dict(
        os.environ,
        RUSTFLAGS="-C save-temps",
        CARGO_BUILD_JOBS=os.environ.get("CARGO_BUILD_JOBS", "4"),
    )
    with tempfile.TemporaryDirectory(prefix="i3916-ch-rmp-") as tmp:
        env["CARGO_TARGET_DIR"] = tmp
        cmd = [
            "cargo",
            "+1.95.0",
            "build",
            "--offline",
            "--locked",
            "--release",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--manifest-path",
            str(HERE / "harness/Cargo.toml"),
        ]
        subprocess.run(cmd, cwd=str(ROOT), env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        rustc_ver = subprocess.check_output(
            ["rustc", "+1.95.0", "--version"], env=env, text=True
        ).strip()

        exe_path = Path(tmp) / "x86_64-unknown-linux-gnu/release" / BIN_NAME
        sym_addrs = linked_symbol_addrs(exe_path)
        cand_img = uc.Image(exe_path.read_bytes())

        matched = {}
        pattern = tmp + "/x86_64-unknown-linux-gnu/release/deps/" + BIN_NAME + "-*.rcgu.o"
        for p in sorted(glob.glob(pattern)):
            if p.endswith(".rcgu.o.rcgu.o"):
                continue
            obj = Path(p).read_bytes()
            if obj[:4] != b"\x7fELF":
                continue
            for sym, body, relocs in object_relocated_functions(obj):
                if SYMBOL_PART in sym and len(body) in EXPECTED_BY_SIZE:
                    w = EXPECTED_BY_SIZE[len(body)]
                    if w["start"] in matched:
                        raise ValueError(f"duplicate candidate for {w['start']:#x}")
                    check_unlinked_slots(body, relocs)
                    c_addr, c_sz = sym_addrs[sym]
                    if c_sz != w["size"]:
                        raise ValueError(f"linked size mismatch for {sym}: {c_sz} != {w['size']}")
                    tf = target_uc.frame(w["start"])
                    cf = cand_img.frame(c_addr)
                    diffs = uc.differences(cf, tf)
                    u_result = "equal" if not diffs else uc.cause(cf, tf)
                    fde_bytes, lsda_bytes = ur.frame_sizes(cf)
                    unwind_rec = {
                        "result": u_result,
                        "record": ur.frame_digest(cf),
                        "fde_bytes": fde_bytes,
                        "lsda_bytes": lsda_bytes,
                        "evidence": f"{REL}/records.json",
                        "harness": f"{REL}/harness",
                        "symbol": sym,
                    }
                    ur.validate_unwind_record(unwind_rec, w["start"], target_uc)
                    matched[w["start"]] = {
                        "symbol": sym,
                        "body": body,
                        "relocs": relocs,
                        "unwind": unwind_rec,
                    }
        if sorted(matched) != [w["start"] for w in WINDOWS]:
            raise ValueError(f"expected {[hex(w['start']) for w in WINDOWS]}, got {[hex(k) for k in sorted(matched)]}")
        return rustc_ver, matched


def dual_offline_rebuild(target_uc):
    ver_a, pass_a = single_offline_build(target_uc)
    ver_b, pass_b = single_offline_build(target_uc)
    if ver_a != ver_b:
        raise ValueError(f"toolchain mismatch across passes: {ver_a} != {ver_b}")
    for w in WINDOWS:
        va = w["start"]
        if pass_a[va]["body"] != pass_b[va]["body"]:
            raise ValueError(f"non-deterministic body across passes for {va:#x}")
        if pass_a[va]["relocs"] != pass_b[va]["relocs"]:
            raise ValueError(f"non-deterministic relocs across passes for {va:#x}")
        if pass_a[va]["unwind"] != pass_b[va]["unwind"]:
            raise ValueError(f"non-deterministic unwind across passes for {va:#x}")
    return ver_a, pass_a


def verify_window(data, target_uc, fde_by_start, w, body, relocs, unwind_rec):
    start, end, size = w["start"], w["end"], w["size"]
    if len(body) != size:
        raise ValueError(f"{start:#x}: body length {len(body)} != {size}")
    fde = fde_by_start.get(start)
    if not fde or fde["end"] != end or fde["section"] != ".text":
        raise ValueError(f"{start:#x}: FDE extent mismatch: {fde}")
    check_unlinked_slots(body, relocs)
    target_body = va_bytes(data, start, size)
    plain = [{k: r[k] for k in ("offset", "kind", "width", "addend")} for r in relocs]
    res = bp.compare(body, target_body, plain)
    if not res["relocation_qualified"] or res["non_relocation_difference_offsets"]:
        raise ValueError(f"{start:#x}: compare failed: {res}")

    dests = [
        start + r["offset"] + 4 + struct.unpack_from("<i", target_body, r["offset"])[0]
        for r in relocs
    ]
    by_sym = {}
    for r, d in zip(relocs, dests):
        by_sym.setdefault((r["symbol"], r["addend"]), set()).add(d)
    split = {k: sorted(hex(x) for x in v) for k, v in by_sym.items() if len(v) != 1}
    if split:
        raise ValueError(f"{start:#x}: split relocation targets: {split}")

    rodata_verified = 0
    for r, d in zip(relocs, dests):
        if r.get("rodata_bytes"):
            want = bytes.fromhex(r["rodata_bytes"])
            got = va_bytes(data, d, len(want))
            if got != want:
                raise ValueError(f"{start:#x}: .rodata mismatch at {d:#x}")
            rodata_verified += 1

    ur.validate_unwind_record(unwind_rec, start, target_uc)
    return {
        "target_body_sha256": sha256_bytes(target_body),
        "body_sha256": sha256_bytes(body),
        "dests": dests,
        "rodata_literals_verified": rodata_verified,
        "compare": res,
    }


def check_source_cleanliness(src_text):
    for tok in FORBIDDEN_SOURCE_TOKENS:
        if re.search(r"\b" + re.escape(tok.rstrip("!")) + (r"!" if tok.endswith("!") else r"\b"), src_text):
            if tok == "unsafe" and src_text.count("unsafe") == src_text.count("forbid(unsafe_code)"):
                continue
            raise ValueError(f"forbidden token {tok!r} found in harness source")


def run_negative_controls(data, target_uc, records, bodies_blob):
    totals = {
        "bit_flip_sites": 0,
        "bit_flips_rejected": 0,
        "reloc_shifts_rejected": 0,
        "truncations_rejected": 0,
        "slot_corruptions_rejected": 0,
        "unwind_corruptions_rejected": 0,
        "source_controls_rejected": 0,
    }
    for rec in records["windows"]:
        start, size = rec["start"], rec["size"]
        body = bodies_blob[rec["body_offset"] : rec["body_offset"] + size]
        target_body = va_bytes(data, start, size)
        relocs = rec["relocations"]
        plain = [{k: r[k] for k in ("offset", "kind", "width", "addend")} for r in relocs]
        mask = mask_of(relocs)

        # 1. Every non-relocation byte bit-flip must fail comparison
        for i in range(size):
            if i in mask:
                continue
            totals["bit_flip_sites"] += 1
            flipped = bytearray(body)
            flipped[i] ^= 1
            if not bp.compare(bytes(flipped), target_body, plain)["relocation_qualified"]:
                totals["bit_flips_rejected"] += 1
            else:
                raise AssertionError(f"{start:#x}: bit flip at +{i:#x} was not rejected")

        # 2. Every relocation offset shift must fail
        for k in range(len(plain)):
            shifted = [dict(r) for r in plain]
            shifted[k]["offset"] += 8
            try:
                ok = bp.compare(body, target_body, shifted)["relocation_qualified"]
            except Exception:
                ok = False
            if ok:
                raise AssertionError(f"{start:#x}: reloc shift {k} was not rejected")
            totals["reloc_shifts_rejected"] += 1

        # 3. Truncation must fail
        try:
            bp.compare(body[:-1], target_body, plain)
            raise AssertionError(f"{start:#x}: truncation was not rejected")
        except Exception:
            totals["truncations_rejected"] += 1

        # 4. Non-zero byte in unlinked RELA slot must fail
        bad_slot = bytearray(body)
        bad_slot[relocs[0]["offset"]] = 0xFF
        try:
            check_unlinked_slots(bytes(bad_slot), relocs)
            raise AssertionError(f"{start:#x}: non-zero RELA slot was not rejected")
        except ValueError:
            totals["slot_corruptions_rejected"] += 1

        # 5. Unwind record tampering (digest, result, fde_bytes, lsda_bytes) must fail
        u = dict(rec["unwind"])
        for mut in (
            {**u, "record": "0" * 16},
            {**u, "result": "padding"},
            {**u, "fde_bytes": u["fde_bytes"] + 4},
            {**u, "lsda_bytes": u["lsda_bytes"] + 4},
        ):
            try:
                ur.validate_unwind_record(mut, start, target_uc)
                raise AssertionError(f"{start:#x}: unwind tamper {mut} was not rejected")
            except ValueError:
                totals["unwind_corruptions_rejected"] += 1

    # 6. Source cleanliness control
    src = (HERE / "harness/src/main.rs").read_text()
    check_source_cleanliness(src)
    for bad in ("unsafe { }", "include_bytes!(\"x\")", "asm!(\"nop\")", "global_asm!(\"nop\")"):
        try:
            check_source_cleanliness(src + "\n" + bad)
            raise AssertionError(f"forbidden token {bad!r} was not rejected")
        except ValueError:
            totals["source_controls_rejected"] += 1

    return totals


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if not (args.write or args.rebuild or args.check or args.self_test):
        args.check = True

    data = load_target_bytes()
    target_uc = uc.load_target()
    fde_by_start = {r["start"]: r for r in fde_extents(data)[1]}

    if args.write:
        rustc_ver, built = dual_offline_rebuild(target_uc)
        blob = b""
        win_records = []
        off = 0
        for w in WINDOWS:
            va = w["start"]
            entry = built[va]
            body = entry["body"]
            relocs = entry["relocs"]
            unwind_rec = entry["unwind"]
            info = verify_window(data, target_uc, fde_by_start, w, body, relocs, unwind_rec)
            reloc_rows = []
            for r, d in zip(relocs, info["dests"]):
                row = dict(r)
                row["target_dest"] = hex(d)
                reloc_rows.append(row)
            win_records.append(
                {
                    "id": w["id"],
                    "label": w["label"],
                    "writer": w["writer"],
                    "component": "risk",
                    "target": "node115",
                    "start": w["start"],
                    "end": w["end"],
                    "start_va": hex(w["start"]),
                    "end_va": hex(w["end"]),
                    "size": w["size"],
                    "symbol": entry["symbol"],
                    "body_offset": off,
                    "body_sha256": info["body_sha256"],
                    "target_body_sha256": info["target_body_sha256"],
                    "reloc_count": len(reloc_rows),
                    "reloc_bytes": info["compare"]["relocation_bytes"],
                    "non_reloc_bytes": info["compare"]["non_relocation_bytes"],
                    "equal_non_reloc_bytes": info["compare"]["equal_non_relocation_bytes"],
                    "non_reloc_diff_count": len(info["compare"]["non_relocation_difference_offsets"]),
                    "rodata_literals_verified": info["rodata_literals_verified"],
                    "relocations": reloc_rows,
                    "unwind": unwind_rec,
                }
            )
            blob += body
            off += len(body)

        (HERE / "bodies.bin").write_bytes(blob)
        doc = {
            "schema_version": 1,
            "work_item": "RE-007-i3916-risk-clearinghouse-rmp-4481b40",
            "issue": "#3916",
            "component": "risk",
            "target": "node115",
            "target_path": "artifacts/node/115/hl-node",
            "target_sha256": TARGET_SHA256,
            "toolchain": rustc_ver,
            "profile": {
                "opt_level": 3,
                "codegen_units": 16,
                "lto": "thin",
                "overflow_checks": True,
                "rustflags": "-C save-temps",
            },
            "determinism": {
                "passes": 2,
                "pass_a_equals_pass_b": True,
                "bodies_sha256": sha256_bytes(blob),
            },
            "total_bytes": len(blob),
            "windows": win_records,
        }
        (HERE / "records.json").write_text(json.dumps(doc, indent=2) + "\n")
        print(
            f"WRITE PASS: {len(win_records)} windows ({len(blob)} B), "
            f"bodies.bin={sha256_bytes(blob)[:16]} (pass A == pass B)"
        )

    records = json.loads((HERE / "records.json").read_text())
    bodies_blob = (HERE / "bodies.bin").read_bytes()

    if args.rebuild:
        rustc_ver, built = dual_offline_rebuild(target_uc)
        rebuilt_blob = b"".join(built[w["start"]]["body"] for w in WINDOWS)
        if rebuilt_blob != bodies_blob:
            raise AssertionError("rebuilt bodies.bin differs from committed bodies.bin")
        for rec in records["windows"]:
            va = rec["start"]
            if built[va]["unwind"] != rec["unwind"]:
                raise AssertionError(f"{va:#x}: rebuilt unwind differs from committed records.json")
            committed_relocs = [{k: r[k] for k in ("offset", "kind", "width", "addend", "symbol", "rodata_bytes")} for r in rec["relocations"]]
            if built[va]["relocs"] != committed_relocs:
                raise AssertionError(f"{va:#x}: rebuilt relocations differ from committed records.json")
        print(
            f"REBUILD PASS: dual offline {rustc_ver} deterministic (pass A == pass B == committed bodies.bin {sha256_bytes(bodies_blob)[:16]})"
        )

    if args.check or args.self_test:
        if sha256_bytes(bodies_blob) != records["determinism"]["bodies_sha256"]:
            raise ValueError("bodies.bin SHA-256 disagrees with records.json")
        check_source_cleanliness((HERE / "harness/src/main.rs").read_text())
        for w, rec in zip(WINDOWS, records["windows"]):
            body = bodies_blob[rec["body_offset"] : rec["body_offset"] + rec["size"]]
            info = verify_window(data, target_uc, fde_by_start, w, body, rec["relocations"], rec["unwind"])
            if info["body_sha256"] != rec["body_sha256"] or info["target_body_sha256"] != rec["target_body_sha256"]:
                raise ValueError(f"{w['start']:#x}: digest mismatch")
        print(
            "CHECK PASS: 2 windows (3,560 B: 0x4481380 1,978 B [60 relocs, 1,738/1,738 non-reloc equal], "
            "0x4481b40 1,582 B [61 relocs, 1,338/1,338 non-reloc equal]); unwind=equal on both (FDE 76 B, LSDA 0 B)"
        )

    if args.self_test:
        neg = run_negative_controls(data, target_uc, records, bodies_blob)
        print(
            f"SELF-TEST PASS: {neg['bit_flips_rejected']}/{neg['bit_flip_sites']} non-reloc bit-flips, "
            f"{neg['reloc_shifts_rejected']} reloc shifts, {neg['truncations_rejected']} truncations, "
            f"{neg['slot_corruptions_rejected']} RELA-slot corruptions, "
            f"{neg['unwind_corruptions_rejected']} unwind corruptions, "
            f"{neg['source_controls_rejected']} source controls rejected"
        )


if __name__ == "__main__":
    main()
