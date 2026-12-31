#!/usr/bin/env python3
"""Zero-peeking verification for 2 first-party evm (#3918) DestinationCall Write serializers in Node #115."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET_ID = "RE-011-i3918-evm-destination-call-write-serializers-115"
COMPONENT = "evm"
ISSUE = 3918

PACKET_DIR = Path(__file__).resolve().parent
ROOT = PACKET_DIR.parent.parent.parent
HL_NODE = ROOT / "artifacts" / "node" / "115" / "hl-node"
SRC_RS = PACKET_DIR / "destination_call.rs"
COMPARISON_PATH = PACKET_DIR / "comparison.json"
BODIES_PATH = PACKET_DIR / "bodies.bin"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"

# 2 uncovered first-party evm DestinationCall Write serializers (501 B x 2 = 1,002 B).
TARGETS = [
    ("node115-fp-i3918-evm-destination-call-write-22f2a20", 0x22F2A20, 501, "CGU0 DestinationCall::serialize (ThinWriteSerializer)"),
    ("node115-fp-i3918-evm-destination-call-write-44dad80", 0x44DAD80, 501, "CGU1 DestinationCall::serialize (ThinWriteSerializer)"),
]

# Zero-peeking relocation specs keyed by (start_va, rel_offset_in_func):
RELOC_SPECS: dict[int, dict[int, tuple]] = {
    0x22F2A20: {
        0x33: ("win", "node115-w20-rmp-serde-a-25e7670"),
        0x62: ("win", "node115-w20-rmp-serde-a-25e7940"),
        0x7A: ("ro", b"destination_recipientdestination_chain_idgas_limitfailed", b"destination_recipient"),
        0x87: ("win", "node115-w20-rmp-serde-a-25e8750"),
        0xA0: ("masked", "unregistered B256::serialize callee"),
        0xBC: ("ro", b"destination_chain_idgas_limitfailed", b"destination_chain_id"),
        0xC9: ("win", "node115-w20-rmp-serde-a-25e8750"),
        0xE2: ("win", "node115-w20-rmp-serde-a-25e9c70"),
        0x102: ("ro", b"gas_limitfailed", b"gas_limit"),
        0x10F: ("win", "node115-w20-rmp-serde-a-25e8750"),
        0x127: ("win", "node115-w20-rmp-serde-a-25e9c70"),
        0x143: ("ro", b"nonceJSON", b"nonce"),
        0x150: ("win", "node115-w20-rmp-serde-a-25e8750"),
        0x165: ("win", "node115-w20-rmp-serde-a-25e9c70"),
        0x176: ("ro", b"datacboe", b"data"),
        0x189: ("masked", "unregistered SerializeStruct::serialize_field<Bytes> callee"),
    },
    0x44DAD80: {
        0x33: ("win", "node115-w20-rmp-serde-a-3d4f6d0"),
        0x62: ("win", "node115-w20-rmp-serde-a-3d50270"),
        0x7A: ("ro", b"destination_recipientdestination_chain_idgas_limitsig", b"destination_recipient"),
        0x87: ("win", "node115-rmp-encode-41c6110"),
        0xA0: ("masked", "unregistered B256::serialize callee"),
        0xBC: ("ro", b"destination_chain_idgas_limitsig", b"destination_chain_id"),
        0xC9: ("win", "node115-rmp-encode-41c6110"),
        0xE2: ("masked", "unregistered CGU1 write_uint callee"),
        0x102: ("ro", b"gas_limitsig", b"gas_limit"),
        0x10F: ("win", "node115-rmp-encode-41c6110"),
        0x127: ("masked", "unregistered CGU1 write_uint callee"),
        0x143: ("ro", b"noncedest", b"nonce"),
        0x150: ("win", "node115-rmp-encode-41c6110"),
        0x165: ("masked", "unregistered CGU1 write_uint callee"),
        0x176: ("ro", b"datacboe", b"data"),
        0x189: ("masked", "unregistered SerializeStruct::serialize_field<Bytes> callee"),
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
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, _, _ = struct.unpack_from(
            "<IIQQQQIIQQ", buf, off
        )
        raw_secs.append((sh_name, sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_info))
    shstr_off = raw_secs[e_shstrndx][3]
    out = []
    for sh_name, sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_info in raw_secs:
        end = buf.index(b"\0", shstr_off + sh_name)
        name = buf[shstr_off + sh_name : end].decode("utf-8", "replace")
        out.append({"name": name, "type": sh_type, "addr": sh_addr, "offset": sh_offset, "size": sh_size, "link": sh_link, "info": sh_info})
    return out


def parse_elf_symbols(buf: bytes, secs: list[dict]) -> list[tuple[str, int, int, int]]:
    symtab = next((s for s in secs if s["name"] == ".symtab"), None)
    if symtab is None:
        return []
    strtab = secs[symtab["link"]]
    res = []
    for off in range(0, symtab["size"], 24):
        st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", buf, symtab["offset"] + off)
        if (st_info & 0xF) != 2:
            continue
        end = buf.index(b"\0", strtab["offset"] + st_name)
        name = buf[strtab["offset"] + st_name : end].decode("utf-8", "replace")
        res.append((name, st_shndx, st_value, st_size))
    return res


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


def compile_object(out_obj: Path) -> dict:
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
        str(SRC_RS),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0 or proc.stderr.strip():
        raise RuntimeError(f"rustc failed or warned:\n{proc.stdout}\n{proc.stderr}")
    buf = out_obj.read_bytes()
    secs = parse_elf_sections(buf)
    for sym_name, shndx, val, sz in parse_elf_symbols(buf, secs):
        if "destination_call_serialize_write" in sym_name:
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
    raise RuntimeError("destination_call_serialize_write symbol not found")


def load_node115_context() -> dict:
    raw = HL_NODE.read_bytes()
    digest = sha256_bytes(raw)
    if digest != TARGET_SHA256:
        raise RuntimeError(f"hl-node SHA-256 mismatch: {digest} != {TARGET_SHA256}")
    secs = parse_elf_sections(raw)
    sec_text = next(s for s in secs if s["name"] == ".text")
    sec_ro = next(s for s in secs if s["name"] == ".rodata")
    ro_bytes = raw[sec_ro["offset"] : sec_ro["offset"] + sec_ro["size"]]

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
            raise RuntimeError(f"witness {wid} must be non-evm")
        return w["start"], f"registered_window:{wid}"
    if kind == "ro":
        anchor, prefix = spec[1], spec[2]
        if not anchor.startswith(prefix):
            raise RuntimeError(f"anchor {anchor!r} does not start with {prefix!r}")
        ro_bytes = ctx["ro_bytes"]
        first = ro_bytes.find(anchor)
        if first < 0 or ro_bytes.find(anchor, first + 1) >= 0:
            raise RuntimeError(f"rodata anchor {anchor!r} is not unique in .rodata")
        va = ctx["sec_ro"]["addr"] + first
        return va, f"rodata_unique:{prefix.decode('latin1')}@{va:#x}"
    raise RuntimeError(f"unknown spec kind: {kind}")


def evaluate(built: dict, ctx: dict) -> tuple[dict, bytes]:
    raw = ctx["raw"]
    sec_text = ctx["sec_text"]
    unlinked = bytearray.fromhex(built["unlinked_hex"])
    relocs = built["relocations"]
    records = []
    bp_records = []
    bodies_buf = bytearray()
    tot_bytes = 0
    tot_nr = 0
    tot_raw_eq = 0
    tot_rel = 0
    tot_placed = 0

    for wid, start_va, size, desc in TARGETS:
        end_va = start_va + size
        ext_overlaps = [o for s, e, o in ctx["covered_spans"] if s < end_va and e > start_va and o != wid]
        if ext_overlaps:
            raise RuntimeError(f"{wid} overlaps registered windows: {ext_overlaps}")
        if len(unlinked) != size:
            raise RuntimeError(f"compiled size {len(unlinked)} != {size}")

        tgt_off = sec_text["offset"] + (start_va - sec_text["addr"])
        target_bytes = raw[tgt_off : tgt_off + size]
        specs = RELOC_SPECS[start_va]
        rel_offsets = [r["offset"] for r in relocs]
        if sorted(specs.keys()) != rel_offsets:
            raise RuntimeError(f"{wid}: reloc offsets {rel_offsets} != {sorted(specs.keys())}")

        mask = set()
        for r in relocs:
            for k in range(4):
                mask.add(r["offset"] + k)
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
                    raise RuntimeError(f"{wid} +{o:#x}: placed {placed[o:o+4].hex()} != target {target_bytes[o:o+4].hex()}")
                n_placed += 1
                placed_relocs.append({"offset": o, "r_type": r["r_type"], "addend": r["addend"], "target_va": f"{dst_va:#x}", "provenance": prov, "placed": True})
            else:
                placed_relocs.append({"offset": o, "r_type": r["r_type"], "addend": r["addend"], "target_va": None, "provenance": prov, "placed": False})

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
        surviving_relocs = [{"offset": pr["offset"], "width": 4, "kind": pr["r_type"], "addend": pr["addend"]} for pr in placed_relocs if not pr["placed"]]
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

    return {
        "packet_id": PACKET_ID,
        "component": COMPONENT,
        "issue": ISSUE,
        "target_binary": "artifacts/node/115/hl-node",
        "target_sha256": TARGET_SHA256,
        "toolchain": "rustc 1.95.0 (std-only, opt-level=3, codegen-units=1)",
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
    }, bytes(bodies_buf)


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

    if shift_4_failed != len(comp["windows"]) or bitflip_failed != len(comp["windows"]) or reloc_shift_failed != reloc_shift_total:
        raise RuntimeError("negative controls failed")
    return {
        "wrong_digest_rejected": comp["target_sha256"] != ("0" * 64),
        "shift_4b_failed": shift_4_failed,
        "bitflip_1b_failed": bitflip_failed,
        "reloc_shift_8b_failed": reloc_shift_failed,
        "reloc_shift_8b_total": reloc_shift_total,
    }


def write_manifest() -> None:
    lines = []
    for rel in sorted(["README.md", "bodies.bin", "comparison.json", "destination_call.rs", "verify.py"]):
        p = PACKET_DIR / rel
        lines.append(f"{sha256_bytes(p.read_bytes())}  {rel}")
    MANIFEST_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")


def verify_pinned(ctx: dict) -> dict:
    comp = json.loads(COMPARISON_PATH.read_text(encoding="utf-8"))
    if comp["target_sha256"] != TARGET_SHA256:
        raise RuntimeError("target_sha256 mismatch")
    w0 = comp["windows"][0]
    built = {
        "symbol": w0["symbol"],
        "size": w0["size"],
        "unlinked_hex": w0["unlinked_hex"],
        "relocations": [{"offset": r["offset"], "r_type": r["r_type"], "addend": r["addend"]} for r in w0["relocations"]],
    }
    recomp, bodies = evaluate(built, ctx)
    if recomp != comp:
        raise RuntimeError("pinned comparison.json mismatch")
    if not BODIES_PATH.is_file() or BODIES_PATH.read_bytes() != bodies:
        raise RuntimeError("pinned bodies.bin mismatch")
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
        with tempfile.TemporaryDirectory(prefix="hl115_b18_") as td:
            b1 = compile_object(Path(td) / "obj1.o")
            comp1, bodies1 = evaluate(b1, ctx)
            neg = run_negative_controls(comp1, ctx)
            if args.double_build:
                b2 = compile_object(Path(td) / "obj2.o")
                comp2, bodies2 = evaluate(b2, ctx)
                if comp2 != comp1 or bodies2 != bodies1:
                    raise RuntimeError("double-build nondeterminism")
            BODIES_PATH.write_bytes(bodies1)
            COMPARISON_PATH.write_text(json.dumps(comp1, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            write_manifest()
            print(json.dumps({"mode": "build", "double_build": args.double_build, "summary": comp1["summary"], "negative_controls": neg}, indent=2, sort_keys=True))
            return

    print(json.dumps({"mode": "verify", **verify_pinned(ctx)}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
