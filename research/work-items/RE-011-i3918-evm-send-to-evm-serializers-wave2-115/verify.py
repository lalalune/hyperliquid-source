#!/usr/bin/env python3
"""Zero-peeking verification for 4 first-party evm (#3918) SendToEvmData/DestinationCall serializers in Node #115."""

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
PACKET_ID = "RE-011-i3918-evm-send-to-evm-serializers-wave2-115"
COMPONENT = "evm"
ISSUE = 3918
CRATE_NAME = "node115_evm_send_to_evm_serializers_w2"

PACKET_DIR = Path(__file__).resolve().parent
ROOT = PACKET_DIR.parent.parent.parent
HL_NODE = ROOT / "artifacts" / "node" / "115" / "hl-node"
DEST_CALL_RS = PACKET_DIR / "destination_call.rs"
COMPARISON_PATH = PACKET_DIR / "comparison.json"
BODIES_PATH = PACKET_DIR / "bodies.bin"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"

# 4 uncovered first-party evm serializers (501 + 278 * 3 = 1,335 B).
# (window_id, start_va, size, builder_key, description)
TARGETS = [
    (
        "node115-fp-i3918-evm-destination-call-write-5b05540",
        0x5B05540,
        501,
        "destination_call_serialize_write",
        "CGU3 DestinationCall::serialize (ThinWriteSerializer)",
    ),
    (
        "node115-fp-i3918-evm-send-to-evm-data-field-233aa80",
        0x233AA80,
        278,
        "sf_send_to_evm_data",
        "CGU1 SerializeStruct::serialize_field::<Option<SendToEvmData>> (VecSerializer)",
    ),
    (
        "node115-fp-i3918-evm-send-to-evm-data-field-391ae30",
        0x391AE30,
        278,
        "sf_send_to_evm_data",
        "CGU2 SerializeStruct::serialize_field::<Option<SendToEvmData>> (VecSerializer)",
    ),
    (
        "node115-fp-i3918-evm-send-to-evm-data-field-5b688a0",
        0x5B688A0,
        278,
        "sf_send_to_evm_data",
        "CGU3 SerializeStruct::serialize_field::<Option<SendToEvmData>> (VecSerializer)",
    ),
]

# Zero-peeking relocation specs keyed by (start_va, rel_offset_in_func).
RELOC_SPECS: dict[int, dict[int, tuple]] = {
    0x5B05540: {
        0x33: ("win", "node115-rmp-encode-57ce100"),
        0x62: ("win", "node115-rmp-encode-57ceba0"),
        0x7A: ("ro", b"destination_recipientdestination_chain_idp", b"destination_recipient"),
        0x87: ("win", "node115-rmp-encode-57cf860"),
        0xA0: ("masked", "unregistered B256::serialize callee"),
        0xBC: ("ro", b"destination_chain_idp", b"destination_chain_id"),
        0xC9: ("win", "node115-rmp-encode-57cf860"),
        0xE2: ("win", "node115-zforks-w4-vendored-crates-57d00b0"),
        0x102: ("ro", b"gas_limitblock", b"gas_limit"),
        0x10F: ("win", "node115-rmp-encode-57cf860"),
        0x127: ("win", "node115-zforks-w4-vendored-crates-57d00b0"),
        0x143: ("ro", b"noncevLegacy", b"nonce"),
        0x150: ("win", "node115-rmp-encode-57cf860"),
        0x165: ("win", "node115-zforks-w4-vendored-crates-57d00b0"),
        0x176: ("ro", b"datacboe", b"data"),
        0x189: ("masked", "unregistered SerializeStruct::serialize_field<Bytes> callee"),
    },
    0x233AA80: {
        0x39: ("ro", b"send_to_evm_data", b"send_to_evm_data"),
        0x5B: ("masked", "unregistered SendToEvmData::serialize CGU1 callee"),
        0xA8: ("win", "node115-coll-w12-231e050"),
        0xD8: ("win", "node115-coll-w12-231e050"),
        0x106: ("win", "node115-coll-w12-231e050"),
    },
    0x391AE30: {
        0x39: ("ro", b"send_to_evm_data", b"send_to_evm_data"),
        0x5B: ("masked", "unregistered SendToEvmData::serialize CGU2 callee"),
        0xA8: ("win", "node115-coll-w12-43bd910"),
        0xD8: ("win", "node115-coll-w12-43bd910"),
        0x106: ("win", "node115-coll-w12-43bd910"),
    },
    0x5B688A0: {
        0x39: ("ro", b"send_to_evm_data", b"send_to_evm_data"),
        0x5B: ("masked", "unregistered SendToEvmData::serialize CGU3 callee"),
        0xA8: ("win", "node115-coll-w12-5963a10"),
        0xD8: ("win", "node115-coll-w12-5963a10"),
        0x106: ("win", "node115-coll-w12-5963a10"),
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


def extract_symbol_entry(buf: bytes, secs: list[dict], sym_name: str, shndx: int, val: int, sz: int) -> dict:
    sec = secs[shndx]
    body = buf[sec["offset"] + val : sec["offset"] + val + sz]
    rela_sec = next((s for s in secs if s["name"] == ".rela" + sec["name"]), None)
    relocs = []
    if rela_sec is not None:
        for off in range(0, rela_sec["size"], 24):
            r_off, r_info, r_add = struct.unpack_from("<QQq", buf, rela_sec["offset"] + off)
            rel_in = r_off - val
            if 0 <= rel_in < sz:
                relocs.append({"offset": rel_in, "r_type": r_info & 0xFFFFFFFF, "addend": r_add})
    relocs.sort(key=lambda r: r["offset"])
    return {"symbol": sym_name, "size": sz, "unlinked_hex": body.hex(), "relocations": relocs}


def find_rustc_195() -> list[str]:
    rustup_bin = Path("/usr/local/rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustc")
    if rustup_bin.exists():
        return [str(rustup_bin)]
    rustc = shutil.which("rustc")
    if rustc:
        ver = subprocess.run([rustc, "--version"], capture_output=True, text=True, check=True).stdout
        if "1.95.0" in ver:
            return [rustc]
        r2 = subprocess.run([rustc, "+1.95.0", "--version"], capture_output=True, text=True)
        if r2.returncode == 0 and "1.95.0" in r2.stdout:
            return [rustc, "+1.95.0"]
    raise RuntimeError("rustc 1.95.0 not found")


def find_cargo_195() -> list[str]:
    rustup_bin = Path("/usr/local/rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/cargo")
    if rustup_bin.exists():
        return [str(rustup_bin)]
    cargo = shutil.which("cargo")
    if cargo:
        r2 = subprocess.run([cargo, "+1.95.0", "--version"], capture_output=True, text=True)
        if r2.returncode == 0 and "1.95.0" in r2.stdout:
            return [cargo, "+1.95.0"]
        ver = subprocess.run([cargo, "--version"], capture_output=True, text=True, check=True).stdout
        if "1.95.0" in ver:
            return [cargo]
    raise RuntimeError("cargo 1.95.0 not found")


def compile_destination_call(out_obj: Path) -> dict:
    cmd = find_rustc_195() + [
        "--crate-type=bin",
        "--edition=2021",
        "-C",
        "opt-level=3",
        "-C",
        "codegen-units=1",
        "--emit=obj",
        "-o",
        str(out_obj),
        str(DEST_CALL_RS),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0 or proc.stderr.strip():
        raise RuntimeError(f"rustc failed or warned:\n{proc.stdout}\n{proc.stderr}")
    buf = out_obj.read_bytes()
    secs = parse_elf_sections(buf)
    for sym_name, shndx, val, sz in parse_elf_symbols(buf, secs):
        if "destination_call_serialize_write" in sym_name:
            return extract_symbol_entry(buf, secs, sym_name, shndx, val, sz)
    raise RuntimeError("destination_call_serialize_write symbol not found")


def compile_send_to_evm_data(target_dir: Path) -> dict:
    env = os.environ.copy()
    env["RUSTFLAGS"] = "-C save-temps -C opt-level=3"
    env["CARGO_TARGET_DIR"] = str(target_dir)
    cmd = find_cargo_195() + ["build", "--release", "--offline", "--locked"]
    proc = subprocess.run(cmd, cwd=str(PACKET_DIR), env=env, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"cargo build failed:\n{proc.stdout}\n{proc.stderr}")

    objs = sorted(glob.glob(str(target_dir / "release" / "deps" / f"*{CRATE_NAME}*.rcgu.o")))
    matches = []
    for o in objs:
        buf = Path(o).read_bytes()
        if buf[:4] != b"\x7fELF":
            continue
        secs = parse_elf_sections(buf)
        for sym_name, shndx, val, sz in parse_elf_symbols(buf, secs):
            if "sf_send_to_evm_data" in sym_name and "m1" in sym_name:
                matches.append(extract_symbol_entry(buf, secs, sym_name, shndx, val, sz))
    if len(matches) != 1:
        raise RuntimeError(f"expected unique sf_send_to_evm_data symbol, found {len(matches)}")
    return matches[0]


def build_all(work_dir: Path) -> dict[str, dict]:
    work_dir.mkdir(parents=True, exist_ok=True)
    return {
        "destination_call_serialize_write": compile_destination_call(work_dir / "destination_call.o"),
        "sf_send_to_evm_data": compile_send_to_evm_data(work_dir / "cargo_target"),
    }


def load_node115_context() -> dict:
    raw = HL_NODE.read_bytes()
    digest = sha256_bytes(raw)
    if digest != TARGET_SHA256:
        raise RuntimeError(f"hl-node SHA-256 mismatch: {digest} != {TARGET_SHA256}")
    secs = parse_elf_sections(raw)
    sec_text = next(s for s in secs if s["name"] == ".text")
    sec_ro = next(s for s in secs if s["name"] == ".rodata")
    ro_bytes = raw[sec_ro["offset"] : sec_ro["offset"] + sec_ro["size"]]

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
    return {
        "raw": raw,
        "sha256": digest,
        "sec_text": sec_text,
        "sec_ro": sec_ro,
        "ro_bytes": ro_bytes,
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

    for wid, start_va, size, builder_key, desc in TARGETS:
        end_va = start_va + size
        ext_overlaps = [
            o
            for s, e, o in ctx["covered_spans"]
            if s < end_va and e > start_va and not (o == wid and s == start_va and e == end_va)
        ]
        if ext_overlaps:
            raise RuntimeError(f"{wid} overlaps registered windows: {ext_overlaps}")

        built = built_map[builder_key]
        unlinked = bytearray.fromhex(built["unlinked_hex"])
        relocs = built["relocations"]
        if len(unlinked) != size:
            raise RuntimeError(f"{wid}: compiled size {len(unlinked)} != {size}")

        tgt_off = sec_text["offset"] + (start_va - sec_text["addr"])
        target_bytes = raw[tgt_off : tgt_off + size]
        specs = RELOC_SPECS[start_va]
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
                "id": wid,
                "component": COMPONENT,
                "issue": ISSUE,
                "builder_key": builder_key,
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
        "toolchain": "rustc 1.95.0 (destination_call: std-only opt=3 cgu=1; sf_send_to_evm_data: tikv-jemallocator=0.6.0 thinlto cgu=16 overflow-checks=true)",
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
            "destination_call.rs",
            "src/main.rs",
            "verify.py",
        ]
    )
    lines = [f"{sha256_bytes((PACKET_DIR / rel).read_bytes())}  {rel}" for rel in files]
    MANIFEST_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")


def verify_manifest() -> None:
    if not MANIFEST_PATH.is_file():
        raise RuntimeError("MANIFEST.sha256 missing")
    for line in MANIFEST_PATH.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        expected, rel = line.split("  ", 1)
        actual = sha256_bytes((PACKET_DIR / rel).read_bytes())
        if actual != expected:
            raise RuntimeError(f"MANIFEST mismatch for {rel}: {actual} != {expected}")


def verify_pinned(ctx: dict) -> dict:
    comp = json.loads(COMPARISON_PATH.read_text(encoding="utf-8"))
    if comp["target_sha256"] != TARGET_SHA256:
        raise RuntimeError("target_sha256 mismatch")
    built_map: dict[str, dict] = {}
    for w in comp["windows"]:
        bk = w["builder_key"]
        entry = {
            "symbol": w["symbol"],
            "size": w["size"],
            "unlinked_hex": w["unlinked_hex"],
            "relocations": [
                {"offset": r["offset"], "r_type": r["r_type"], "addend": r["addend"]}
                for r in w["relocations"]
            ],
        }
        if bk in built_map and built_map[bk] != entry:
            raise RuntimeError(f"inconsistent pinned builder_key {bk}")
        built_map[bk] = entry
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
        with tempfile.TemporaryDirectory(prefix="hl115_b20a_") as td:
            td_path = Path(td)
            b1 = build_all(td_path / "run1")
            comp1, bodies1 = evaluate(b1, ctx)
            verify_byte_progress_compare(comp1, bodies1, ctx)
            neg = run_negative_controls(comp1, ctx)
            if args.double_build:
                b2 = build_all(td_path / "run2")
                comp2, bodies2 = evaluate(b2, ctx)
                if comp2 != comp1 or bodies2 != bodies1:
                    raise RuntimeError("double-build nondeterminism")
            BODIES_PATH.write_bytes(bodies1)
            COMPARISON_PATH.write_text(json.dumps(comp1, indent=2, sort_keys=True) + "\n", encoding="utf-8")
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
                 sort_keys=True)
            )
            return

    print(json.dumps({"mode": "verify", **verify_pinned(ctx)}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
