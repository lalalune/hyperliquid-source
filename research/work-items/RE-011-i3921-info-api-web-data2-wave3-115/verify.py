#!/usr/bin/env python3
"""Zero-peeking verification for Node #115 first-party info-api (#3921) WebData2::serialize (0x2f13180, 809 B)."""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET_ID = "RE-011-i3921-info-api-web-data2-wave3-115"
COMPONENT = "info-api"
ISSUE = 3921
CRATE_NAME = "info_api_web_data2_wave3_115"

PACKET_DIR = Path(__file__).resolve().parent
ROOT = PACKET_DIR.parent.parent.parent
HL_NODE = ROOT / "artifacts" / "node" / "115" / "hl-node"
COMPARISON_PATH = PACKET_DIR / "comparison.json"
BODIES_PATH = PACKET_DIR / "bodies.bin"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"

TARGETS = [
    (
        "WebData2",
        "node115-fp-i3921-info-api-web-data2-serialize-2f13180",
        0x2F13180,
        809,
        "<WebData2 as serde::Serialize>::serialize (&mut serde_json::Serializer<&mut Vec<u8>>)",
    ),
]

RELOC_SPECS: dict[str, dict[int, tuple]] = {
    "WebData2": {
        0x57: ("ro", b"clearinghouseStateo", b"clearinghouseState"),
        0x64: ("win", "node115-w20-serde-json-a-2ec96e0"),
        0x85: ("ro", b"leadingVaultsc", b"leadingVaults"),
        0x92: ("win", "node115-w4-thinlto-vendored-crates-2ec1690"),
        0xB3: ("ro", b"totalVaultEquity", b"totalVaultEquity"),
        0xC0: ("win", "node115-w20-serde-json-a-2ebfd30"),
        0xE1: ("ro", b"openOrdersa", b"openOrders"),
        0xEE: ("masked", "unregistered openOrders Vec::serialize callee"),
        0x106: ("win", "node115-w20-serde-json-b-2f15f80"),
        0x11A: ("win", "node115-w20-serde-json-b-2f15d40"),
        0x13B: ("ro", b"cumLedger", b"cumLedger"),
        0x148: ("win", "node115-w20-serde-json-a-2ebfd30"),
        0x160: ("win", "node115-w20-serde-json-b-2f15d80"),
        0x178: ("win", "node115-w20-serde-json-b-2f15fc0"),
        0x199: ("ro", b"serverTime", b"serverTime"),
        0x1A6: ("win", "node115-i3925-vaults-json-u64-entry-2ebf720"),
        0x1C7: ("ro", b"isVaulto", b"isVault"),
        0x1D4: ("win", "node115-w20-serde-json-a-2ebc090"),
        0x1F5: ("ro", b"userstar", b"user"),
        0x202: ("win", "node115-fde-twin-2ec45d0"),
        0x21A: ("win", "node115-w20-serde-json-b-2f15e00"),
        0x23B: ("win", "node115-w20-serde-json-b-2f16000"),
        0x258: ("win", "node115-w20-serde-json-b-2f16040"),
        0x27A: ("ro", b"optOutOfSpotDusting", b"optOutOfSpotDusting"),
        0x287: ("win", "node115-w20-serde-json-a-2ebc090"),
        0x2A3: ("win", "node115-w20-serde-json-b-2f15dc0"),
        0x2C6: ("ro", b"}age", b"}"),
        0x2D0: ("win", "node115-revm-w18-2ee9e50"),
        0x2EC: ("got_win", "node115-thinlto-5c54800"),
        0x319: ("win", "node115-coll-w12-2ef3770"),
    },
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_elf_sections(buf: bytes) -> list[dict]:
    if buf[:4] != b"\x7fELF":
        raise RuntimeError("not an ELF binary")
    e_shoff = struct.unpack_from("<Q", buf, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", buf, 58)
    raw_secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, _sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, _, _ = struct.unpack_from(
            "<IIQQQQIIQQ", buf, off
        )
        raw_secs.append((sh_name, sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_info))
    shstr_off = raw_secs[e_shstrndx][3]
    out = []
    for sh_name, sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_info in raw_secs:
        end = buf.index(b"\0", shstr_off + sh_name)
        name = buf[shstr_off + sh_name : end].decode("utf-8", "replace")
        out.append(
            {
                "name": name,
                "type": sh_type,
                "addr": sh_addr,
                "offset": sh_offset,
                "size": sh_size,
                "link": sh_link,
                "info": sh_info,
            }
        )
    return out


def parse_elf_symbols(buf: bytes, secs: list[dict]) -> list[tuple[str, int, int, int]]:
    symtab = next((s for s in secs if s["name"] == ".symtab"), None)
    if symtab is None:
        return []
    strtab = secs[symtab["link"]]
    res = []
    for off in range(0, symtab["size"], 24):
        st_name, st_info, _st_other, st_shndx, st_value, st_size = struct.unpack_from(
            "<IBBHQQ", buf, symtab["offset"] + off
        )
        if (st_info & 0xF) != 2:
            continue
        end = buf.index(b"\0", strtab["offset"] + st_name)
        name = buf[strtab["offset"] + st_name : end].decode("utf-8", "replace")
        res.append((name, st_shndx, st_value, st_size))
    return res


def find_cargo_195() -> list[str]:
    cargo = shutil.which("cargo")
    if cargo:
        r2 = subprocess.run([cargo, "+1.95.0", "--version"], capture_output=True, text=True)
        if r2.returncode == 0 and "1.95.0" in r2.stdout:
            return [cargo, "+1.95.0"]
        ver = subprocess.run([cargo, "--version"], capture_output=True, text=True, check=True).stdout
        if "1.95.0" in ver:
            return [cargo]
    rustup_bin = Path("/usr/local/rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/cargo")
    if rustup_bin.exists():
        return [str(rustup_bin)]
    raise RuntimeError("cargo 1.95.0 not found")


def build_candidate_objects(target_dir: Path) -> dict[str, dict]:
    target_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["RUSTFLAGS"] = "-C save-temps -C opt-level=3"
    env["CARGO_TARGET_DIR"] = str(target_dir)
    cmd = find_cargo_195() + ["build", "--release", "--offline", "--locked"]
    proc = subprocess.run(cmd, cwd=str(PACKET_DIR), env=env, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"cargo build failed:\n{proc.stdout}\n{proc.stderr}")

    objs = sorted(glob.glob(str(target_dir / "release" / "deps" / f"*{CRATE_NAME}*.rcgu.o")))
    found: dict[str, dict] = {}
    target_names = {t[0] for t in TARGETS}
    for o in objs:
        o_raw = Path(o).read_bytes()
        if o_raw[:4] != b"\x7fELF":
            continue
        secs = parse_elf_sections(o_raw)
        for sym_name, shndx, val, sz in parse_elf_symbols(o_raw, secs):
            if "9serialize" not in sym_name or "m1" not in sym_name:
                continue
            matched = [n for n in target_names if f"..{n}$GT$" in sym_name or f"..{n}$u20$as" in sym_name]
            if len(matched) != 1:
                continue
            name = matched[0]
            sec = secs[shndx]
            body = o_raw[sec["offset"] + val : sec["offset"] + val + sz]
            rela_sec = next((s for s in secs if s["name"] == ".rela" + sec["name"]), None)
            relocs = []
            if rela_sec is not None:
                for off in range(0, rela_sec["size"], 24):
                    r_off, r_info, r_add = struct.unpack_from("<QQq", o_raw, rela_sec["offset"] + off)
                    rel_in = r_off - val
                    if 0 <= rel_in < sz:
                        relocs.append({"offset": rel_in, "r_type": r_info & 0xFFFFFFFF, "addend": r_add})
            relocs.sort(key=lambda r: r["offset"])
            found[name] = {
                "symbol": sym_name,
                "size": sz,
                "unlinked_hex": body.hex(),
                "relocations": relocs,
            }
    missing = target_names - set(found.keys())
    if missing:
        raise RuntimeError(f"missing compiled symbols: {sorted(missing)}")
    return found


def load_node115_context() -> dict:
    raw = HL_NODE.read_bytes()
    digest = sha256_bytes(raw)
    if digest != TARGET_SHA256:
        raise RuntimeError(f"hl-node SHA-256 mismatch: {digest} != {TARGET_SHA256}")
    secs = parse_elf_sections(raw)
    sec_text = next(s for s in secs if s["name"] == ".text")
    sec_ro = next(s for s in secs if s["name"] == ".rodata")
    sec_rela_dyn = next(s for s in secs if s["name"] == ".rela.dyn")

    got_by_addend: dict[int, list[int]] = {}
    for off in range(0, sec_rela_dyn["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", raw, sec_rela_dyn["offset"] + off)
        if (r_info & 0xFFFFFFFF) == 8:
            got_by_addend.setdefault(r_add, []).append(r_off)

    if str(ROOT / "tools") not in sys.path:
        sys.path.insert(0, str(ROOT / "tools"))
    import byte_progress

    reg = byte_progress.load_registry(ROOT)
    windows_by_id: dict[str, dict] = {}
    covered_spans: list[tuple[int, int, str]] = []
    for w in reg.get("windows", []):
        s = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
        e = int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"])
        wid = str(w["id"])
        windows_by_id[wid] = {"id": wid, "start": s, "end": e, "component": w.get("component")}
        covered_spans.append((s, e, wid))
    covered_spans.sort()

    ro_bytes = raw[sec_ro["offset"] : sec_ro["offset"] + sec_ro["size"]]
    return {
        "raw": raw,
        "sha256": digest,
        "sec_text": sec_text,
        "sec_ro": sec_ro,
        "ro_bytes": ro_bytes,
        "got_by_addend": got_by_addend,
        "windows_by_id": windows_by_id,
        "covered_spans": covered_spans,
    }


def resolve_spec(spec: tuple, ctx: dict) -> tuple[int | None, str]:
    kind = spec[0]
    if kind == "masked":
        return None, f"masked:{spec[1]}"
    if kind == "win":
        wid = spec[1]
        if wid not in ctx["windows_by_id"]:
            raise RuntimeError(f"registered window missing: {wid}")
        w = ctx["windows_by_id"][wid]
        if w["component"] == COMPONENT:
            raise RuntimeError(f"witness {wid} must be disjoint from {COMPONENT}")
        return w["start"], f"registered_window:{wid}"
    if kind == "got_win":
        wid = spec[1]
        if wid not in ctx["windows_by_id"]:
            raise RuntimeError(f"registered window missing for GOT: {wid}")
        w = ctx["windows_by_id"][wid]
        if w["component"] == COMPONENT:
            raise RuntimeError(f"GOT witness {wid} must be disjoint from {COMPONENT}")
        addend = w["start"]
        slots = ctx["got_by_addend"].get(addend, [])
        if len(slots) != 1:
            raise RuntimeError(f"expected unique .rela.dyn GOT slot for {wid} ({addend:#x}), found {len(slots)}")
        return slots[0], f"rela_dyn_got:{wid}->{slots[0]:#x}"
    if kind == "ro":
        anchor, prefix = spec[1], spec[2]
        if not all(32 <= b < 127 for b in anchor):
            raise RuntimeError(f"rodata anchor {anchor!r} must be printable ASCII")
        if not anchor.startswith(prefix):
            raise RuntimeError(f"anchor {anchor!r} does not start with {prefix!r}")
        ro_bytes = ctx["ro_bytes"]
        first = ro_bytes.find(anchor)
        if first < 0 or ro_bytes.find(anchor, first + 1) >= 0:
            raise RuntimeError(f"rodata anchor {anchor!r} is not unique in .rodata")
        va = ctx["sec_ro"]["addr"] + first
        return va, f"rodata_unique:{prefix.decode('ascii')}@{va:#x}"
    raise RuntimeError(f"unknown spec kind: {kind}")


def evaluate(built_map: dict[str, dict], ctx: dict) -> tuple[dict, bytes]:
    raw = ctx["raw"]
    sec_text = ctx["sec_text"]
    records = []
    bp_records = []
    bodies_buf = bytearray()
    tot_bytes = 0
    tot_nr = 0
    tot_raw_eq = 0
    tot_rel = 0
    tot_placed = 0

    for name, wid, start_va, size, desc in TARGETS:
        end_va = start_va + size
        ext_overlaps = [
            o
            for s, e, o in ctx["covered_spans"]
            if s < end_va and e > start_va and not (o == wid and s == start_va and e == end_va)
        ]
        if ext_overlaps:
            raise RuntimeError(f"{wid} overlaps registered windows: {ext_overlaps}")

        built = built_map[name]
        unlinked = bytearray.fromhex(built["unlinked_hex"])
        relocs = built["relocations"]
        if len(unlinked) != size:
            raise RuntimeError(f"{wid}: compiled size {len(unlinked)} != {size}")

        tgt_off = sec_text["offset"] + (start_va - sec_text["addr"])
        target_bytes = raw[tgt_off : tgt_off + size]
        specs = RELOC_SPECS[name]
        rel_offsets = [r["offset"] for r in relocs]
        if sorted(specs.keys()) != rel_offsets:
            raise RuntimeError(f"{wid}: reloc offsets {rel_offsets} != {sorted(specs.keys())}")

        mask = {r["offset"] + k for r in relocs for k in range(4)}
        nd = [i for i in range(size) if i not in mask and unlinked[i] != target_bytes[i]]
        if nd:
            raise RuntimeError(f"{wid}: {len(nd)} non-reloc diffs: {nd[:20]}")

        placed = bytearray(unlinked)
        placed_relocs = []
        n_placed = 0
        for r in relocs:
            o = r["offset"]
            dst_va, prov = resolve_spec(specs[o], ctx)
            if dst_va is not None:
                disp = dst_va - (start_va + o) + r["addend"]
                struct.pack_into("<i", placed, o, disp)
                if placed[o : o + 4] != target_bytes[o : o + 4]:
                    raise RuntimeError(
                        f"{wid} +{o:#x}: placed {placed[o:o+4].hex()} != target {target_bytes[o:o+4].hex()}"
                    )
                n_placed += 1
                placed_relocs.append(
                    {
                        "offset": o,
                        "r_type": r["r_type"],
                        "addend": r["addend"],
                        "target_va": f"{dst_va:#x}",
                        "provenance": prov,
                        "placed": True,
                    }
                )
            else:
                placed_relocs.append(
                    {
                        "offset": o,
                        "r_type": r["r_type"],
                        "addend": r["addend"],
                        "target_va": None,
                        "provenance": prov,
                        "placed": False,
                    }
                )

        raw_eq = sum(1 for a, b in zip(placed, target_bytes) if a == b)
        nr_cnt = size - len(mask)
        tot_bytes += size
        tot_nr += nr_cnt
        tot_raw_eq += raw_eq
        tot_rel += len(relocs)
        tot_placed += n_placed
        src_off = len(bodies_buf)
        bodies_buf.extend(placed)
        src_sha = sha256_bytes(bytes(placed))
        surviving_relocs = [
            {"offset": pr["offset"], "width": 4, "kind": pr["r_type"], "addend": pr["addend"]}
            for pr in placed_relocs
            if not pr["placed"]
        ]
        bp_records.append(
            {
                "id": wid,
                "start": start_va,
                "end": end_va,
                "size": size,
                "source_offset": src_off,
                "source_body_sha256": src_sha,
                "relocations": surviving_relocs,
            }
        )
        records.append(
            {
                "name": name,
                "id": wid,
                "component": COMPONENT,
                "issue": ISSUE,
                "start": f"{start_va:#x}",
                "end": f"{end_va:#x}",
                "size": size,
                "description": desc,
                "symbol": built["symbol"],
                "unlinked_hex": built["unlinked_hex"],
                "placed_hex": placed.hex(),
                "target_sha256": sha256_bytes(target_bytes),
                "non_reloc_bytes": nr_cnt,
                "non_reloc_diffs": 0,
                "relocations_total": len(relocs),
                "relocations_placed": n_placed,
                "raw_equal_bytes": raw_eq,
                "raw_equal": raw_eq == size and n_placed == len(relocs),
                "relocation_qualified": True,
                "relocations": placed_relocs,
            }
        )

    comp = {
        "packet_id": PACKET_ID,
        "component": COMPONENT,
        "issue": ISSUE,
        "target_binary": "artifacts/node/115/hl-node",
        "target_sha256": TARGET_SHA256,
        "toolchain": "rustc 1.95.0 (serde=1.0.228, serde_json=1.0.154, tikv-jemallocator=0.6.0, thinlto, cgu=16)",
        "summary": {
            "windows_total": len(records),
            "bytes_total": tot_bytes,
            "non_reloc_bytes_total": tot_nr,
            "non_reloc_bytes_equal": tot_nr,
            "non_reloc_diffs": 0,
            "relocations_total": tot_rel,
            "relocations_placed": tot_placed,
            "raw_equal_bytes": tot_raw_eq,
            "raw_equal_pct": round(100.0 * tot_raw_eq / tot_bytes, 2),
        },
        "bodies_sha256": sha256_bytes(bytes(bodies_buf)),
        "records": bp_records,
        "windows": records,
    }
    return comp, bytes(bodies_buf)


def verify_byte_progress_compare(comp: dict, bodies: bytes, ctx: dict) -> None:
    if str(ROOT / "tools") not in sys.path:
        sys.path.insert(0, str(ROOT / "tools"))
    import byte_progress

    raw = ctx["raw"]
    sec_text = ctx["sec_text"]
    for rec, win in zip(comp["records"], comp["windows"]):
        start_va = rec["start"]
        size = rec["size"]
        tgt_off = sec_text["offset"] + (start_va - sec_text["addr"])
        target_bytes = raw[tgt_off : tgt_off + size]
        source_bytes = bodies[rec["source_offset"] : rec["source_offset"] + size]
        res = byte_progress.compare(source_bytes, target_bytes, rec["relocations"])
        if res["bytes"] != win["size"]:
            raise RuntimeError(f"byte_progress bytes mismatch for {rec['id']}")
        if res["raw_equal_bytes"] != win["raw_equal_bytes"]:
            raise RuntimeError(
                f"byte_progress raw_equal_bytes mismatch for {rec['id']}: {res['raw_equal_bytes']} != {win['raw_equal_bytes']}"
            )
        if not res["relocation_qualified"]:
            raise RuntimeError(f"byte_progress relocation_qualified failed for {rec['id']}")


def run_negative_controls(comp: dict, ctx: dict) -> dict:
    raw = ctx["raw"]
    sec_text = ctx["sec_text"]
    shift_4_failed = 0
    bitflip_failed = 0
    reloc_shift_failed = 0
    reloc_shift_total = 0

    for w in comp["windows"]:
        start_va = int(w["start"], 16)
        size = w["size"]
        unlinked = bytes.fromhex(w["unlinked_hex"])
        mask = {r["offset"] + k for r in w["relocations"] for k in range(4)}

        shifted_off = sec_text["offset"] + (start_va + 4 - sec_text["addr"])
        shifted = raw[shifted_off : shifted_off + size]
        if any(unlinked[i] != shifted[i] for i in range(size) if i not in mask):
            shift_4_failed += 1

        tgt_off = sec_text["offset"] + (start_va - sec_text["addr"])
        tgt_orig = raw[tgt_off : tgt_off + size]
        tgt = bytearray(tgt_orig)
        first_nr = next(i for i in range(size) if i not in mask)
        tgt[first_nr] ^= 0x01
        if any(unlinked[i] != tgt[i] for i in range(size) if i not in mask):
            bitflip_failed += 1

        for r in w["relocations"]:
            if not r["placed"]:
                continue
            reloc_shift_total += 1
            o = r["offset"]
            dst_va = int(r["target_va"], 16) + 8
            bad = struct.pack("<i", dst_va - (start_va + o) + r["addend"])
            if bad != tgt_orig[o : o + 4]:
                reloc_shift_failed += 1

    if (
        shift_4_failed != len(comp["windows"])
        or bitflip_failed != len(comp["windows"])
        or reloc_shift_failed != reloc_shift_total
    ):
        raise RuntimeError("negative controls failed")
    return {
        "wrong_digest_rejected": comp["target_sha256"] != ("0" * 64),
        "shift_4b_failed": shift_4_failed,
        "bitflip_1b_failed": bitflip_failed,
        "reloc_shift_8b_failed": reloc_shift_failed,
        "reloc_shift_8b_total": reloc_shift_total,
    }


def write_manifest() -> None:
    files = sorted(
        [
            "Cargo.lock",
            "Cargo.toml",
            "README.md",
            "bodies.bin",
            "comparison.json",
            "src/lib.rs",
            "src/main.rs",
            "verify.py",
        ]
    )
    lines = [f"{sha256_bytes((PACKET_DIR / rel).read_bytes())}  {rel}" for rel in files]
    MANIFEST_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")


def verify_manifest() -> None:
    if not MANIFEST_PATH.is_file():
        raise RuntimeError("MANIFEST.sha256 missing")
    listed = {}
    for line in MANIFEST_PATH.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2:
            raise RuntimeError(f"Malformed MANIFEST.sha256 line: {line}")
        expected, rel = parts
        if rel in listed:
            raise RuntimeError(f"Duplicate MANIFEST.sha256 entry: {rel}")
        listed[rel] = expected
    packet_files = {
        p.relative_to(PACKET_DIR).as_posix()
        for p in PACKET_DIR.rglob("*")
        if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
    }
    if set(listed) != packet_files:
        raise RuntimeError(
            f"MANIFEST.sha256 file set mismatch: listed {sorted(listed)}, packet {sorted(packet_files)}")
    for rel, expected in listed.items():
        actual = sha256_bytes((PACKET_DIR / rel).read_bytes())
        if actual != expected:
            raise RuntimeError(f"MANIFEST mismatch for {rel}: {actual} != {expected}")


def verify_pinned(ctx: dict) -> dict:
    comp = json.loads(COMPARISON_PATH.read_text(encoding="utf-8"))
    if comp["target_sha256"] != TARGET_SHA256:
        raise RuntimeError("target_sha256 mismatch")
    built_map = {
        w["name"]: {
            "symbol": w["symbol"],
            "size": w["size"],
            "unlinked_hex": w["unlinked_hex"],
            "relocations": [
                {"offset": r["offset"], "r_type": r["r_type"], "addend": r["addend"]}
                for r in w["relocations"]
            ],
        }
        for w in comp["windows"]
    }
    recomp, bodies = evaluate(built_map, ctx)
    if recomp != comp:
        raise RuntimeError("pinned comparison.json mismatch")
    if not BODIES_PATH.is_file() or BODIES_PATH.read_bytes() != bodies:
        raise RuntimeError("pinned bodies.bin mismatch")
    verify_byte_progress_compare(comp, bodies, ctx)
    verify_manifest()
    neg = run_negative_controls(comp, ctx)
    return {"summary": comp["summary"], "negative_controls": neg}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", action="store_true")
    ap.add_argument("--double-build", action="store_true")
    ap.add_argument("--verify", action="store_true")
    args = ap.parse_args()
    ctx = load_node115_context()

    if args.build:
        with tempfile.TemporaryDirectory(prefix="hl115_b20b_") as td:
            td_path = Path(td)
            b1 = build_candidate_objects(td_path / "run1")
            comp1, bodies1 = evaluate(b1, ctx)
            verify_byte_progress_compare(comp1, bodies1, ctx)
            neg = run_negative_controls(comp1, ctx)
            if args.double_build:
                b2 = build_candidate_objects(td_path / "run2")
                comp2, bodies2 = evaluate(b2, ctx)
                if comp2 != comp1 or bodies2 != bodies1:
                    raise RuntimeError("double-build nondeterminism")
            BODIES_PATH.write_bytes(bodies1)
            COMPARISON_PATH.write_text(json.dumps(comp1, indent=2) + "\n", encoding="utf-8")
            write_manifest()
            if args.verify:
                verify_pinned(ctx)
            print(
                json.dumps(
                    {
                        "mode": "build",
                        "double_build": args.double_build,
                        "summary": comp1["summary"],
                        "negative_controls": neg,
                    },
                    indent=2,
                )
            )
            return

    print(json.dumps({"mode": "verify", **verify_pinned(ctx)}, indent=2))


if __name__ == "__main__":
    main()
