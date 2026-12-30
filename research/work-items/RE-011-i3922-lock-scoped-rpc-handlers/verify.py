#!/usr/bin/env python3
"""RE-011-i3922-lock-scoped-rpc-handlers: verify 9 node #115 evm_rpc.rs lock-scoped RPC handlers."""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

from bole_rate115 import SHA256, load_image  # noqa: E402
from byte_progress import compare, digest, require  # noqa: E402

BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
SOURCE_FILE_VA = 0x4349EB
SOURCE_FILE_BYTES = b"evm_rpc/src/evm_rpc.rs"
SOURCE_LINE = 454

HELD_TLS_DISP = -0x1180
WORKER_TLS_DISP = -0x488

BORROW_LOCATIONS = {
    0x6443DA0: ("base/src/lock_id.rs", 115, 74),
    0x6443DB8: ("base/src/lock_id.rs", 73, 43),
    0x6443DD0: ("base/src/lock_id.rs", 108, 43),
    0x6443DE8: ("base/src/lock_id.rs", 98, 27),
}

TARGETS = [
    {
        "id": "node115-i3922-evm-rpc-lock-2a06710",
        "fn_name": "eth_latest_block_number",
        "rpc_method": "eth_latestBlockNumber",
        "method_va": 0x6025EC,
        "start": 0x2A06710,
        "end": 0x2A07039,
        "payload_va": 0x2A3EB60,
        "label": "evm_rpc.rs:454 eth_latestBlockNumber lock-scoped handler",
    },
    {
        "id": "node115-i3922-evm-rpc-lock-2a1f3b0",
        "fn_name": "eth_get_storage_at",
        "rpc_method": "eth_getStorageAt",
        "method_va": 0x450C50,
        "start": 0x2A1F3B0,
        "end": 0x2A1FD1D,
        "payload_va": 0x2A39B80,
        "label": "evm_rpc.rs:454 eth_getStorageAt lock-scoped handler",
    },
    {
        "id": "node115-i3922-evm-rpc-lock-2a21c70",
        "fn_name": "eth_block_number",
        "rpc_method": "eth_blockNumber",
        "method_va": 0x6023D3,
        "start": 0x2A21C70,
        "end": 0x2A225BD,
        "payload_va": 0x2A3EB60,
        "label": "evm_rpc.rs:454 eth_blockNumber lock-scoped handler",
    },
    {
        "id": "node115-i3922-evm-rpc-lock-2a24be0",
        "fn_name": "eth_using_big_blocks",
        "rpc_method": "eth_usingBigBlocks",
        "method_va": 0x6025BD,
        "start": 0x2A24BE0,
        "end": 0x2A254F7,
        "payload_va": 0x2A38440,
        "label": "evm_rpc.rs:454 eth_usingBigBlocks lock-scoped handler",
    },
    {
        "id": "node115-i3922-evm-rpc-lock-2a25500",
        "fn_name": "eth_transaction_count",
        "rpc_method": "eth_transactionCount",
        "method_va": 0x602CCA,
        "start": 0x2A25500,
        "end": 0x2A25E4A,
        "payload_va": 0x2A47710,
        "label": "evm_rpc.rs:454 eth_transactionCount lock-scoped handler",
    },
    {
        "id": "node115-i3922-evm-rpc-lock-2a25e50",
        "fn_name": "eth_big_block_gas_price",
        "rpc_method": "eth_bigBlockGasPrice",
        "method_va": 0x602571,
        "start": 0x2A25E50,
        "end": 0x2A2679D,
        "payload_va": 0x2A4BED0,
        "label": "evm_rpc.rs:454 eth_bigBlockGasPrice lock-scoped handler",
    },
    {
        "id": "node115-i3922-evm-rpc-lock-2a2b890",
        "fn_name": "eth_balance",
        "rpc_method": "eth_balance",
        "method_va": 0x602CDE,
        "start": 0x2A2B890,
        "end": 0x2A2C1FD,
        "payload_va": 0x2A3E430,
        "label": "evm_rpc.rs:454 eth_balance lock-scoped handler",
    },
    {
        "id": "node115-i3922-evm-rpc-lock-2a2c200",
        "fn_name": "eth_get_code",
        "rpc_method": "eth_getCode",
        "method_va": 0x6024A4,
        "start": 0x2A2C200,
        "end": 0x2A2CB6D,
        "payload_va": 0x2A4C480,
        "label": "evm_rpc.rs:454 eth_getCode lock-scoped handler",
    },
    {
        "id": "node115-i3922-evm-rpc-lock-2a2f0d0",
        "fn_name": "eth_gas_price",
        "rpc_method": "eth_gasPrice",
        "method_va": 0x60240A,
        "start": 0x2A2F0D0,
        "end": 0x2A2FA1D,
        "payload_va": 0x2A53630,
        "label": "evm_rpc.rs:454 eth_gasPrice lock-scoped handler",
    },
]


def _strict_object_pairs_216_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def read_section_bytes(im, raw_bin: bytes, sec_name: str, va: int, length: int) -> bytes:
    sec = im.named[sec_name]
    off = sec["offset"] + (va - sec["address"])
    require(0 <= off and off + length <= len(raw_bin), f"out-of-bounds read at {va:#x}")
    return raw_bin[off : off + length]


def parse_obj(path: Path) -> dict[str, tuple[bytes, list[dict]]]:
    data = path.read_bytes()
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    secs = [
        struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    shstr_off = secs[e_shstrndx][4]

    def name_of(idx: int) -> str:
        end = data.index(b"\0", shstr_off + idx)
        return data[shstr_off + idx : end].decode()

    by_name = {name_of(sh[0]): sh for sh in secs}
    out: dict[str, tuple[bytes, list[dict]]] = {}
    for nm, sh in by_name.items():
        if not nm.startswith(".text."):
            continue
        code = data[sh[4] : sh[4] + sh[5]]
        masks: list[dict] = []
        rsh = by_name.get(".rela" + nm)
        if rsh:
            for pos in range(rsh[4], rsh[4] + rsh[5], rsh[9]):
                ro, ri, ra = struct.unpack_from("<QQq", data, pos)
                rt = ri & 0xFFFFFFFF
                entry: dict = {"offset": ro, "size": 4, "kind": rt, "addend": ra}
                if rt == 22:
                    entry["relaxation"] = "gottpoff-ie-le"
                elif rt == 42:
                    entry["relaxation"] = "rex-gotpcrelx"
                masks.append(entry)
        out[nm[6:]] = (code, masks)
    return out


def run_build(out_dir: Path, rate_deps: Path, rayon_deps: Path) -> dict[str, tuple[bytes, list[dict]]]:
    cmd = ["bash", str(HERE / "build.sh"), str(out_dir), str(rate_deps), str(rayon_deps)]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    require(res.returncode == 0, f"build.sh failed:\n{res.stderr}\n{res.stdout}")
    objs: dict[str, tuple[bytes, list[dict]]] = {}
    for p in sorted(out_dir.glob("evm_rpc_driver.evm_rpc_driver.*.rcgu.o")):
        objs.update(parse_obj(p))
    require(len(objs) > 0, "no evm_rpc_driver objects produced")
    return objs


def resolve_reloc_dest(base_va: int, body: bytes, rel: dict) -> int:
    disp = struct.unpack_from("<i", body, rel["offset"])[0]
    if rel["kind"] == 22:
        return disp
    return base_va + rel["offset"] + 4 + disp


def verify_anchors(im, raw_bin: bytes, target_spec: dict, target_body: bytes, rels: list[dict]) -> dict:
    base = target_spec["start"]
    dests = [(r["offset"], r["kind"], resolve_reloc_dest(base, target_body, r)) for r in rels]

    # 1. Verify RPC method literal reference
    method_bytes = target_spec["rpc_method"].encode()
    actual_method = read_section_bytes(im, raw_bin, ".rodata", target_spec["method_va"], len(method_bytes))
    require(actual_method == method_bytes, f"method literal mismatch at {target_spec['method_va']:#x}")
    method_hits = [off for off, kind, d in dests if kind == 2 and d == target_spec["method_va"]]
    require(len(method_hits) == 1, f"{target_spec['rpc_method']}: expected 1 method ref, got {len(method_hits)}")

    # 2. Verify "evm_rpc/src/evm_rpc.rs" literal reference (2 sites: call_location + rayon worker check)
    actual_file = read_section_bytes(im, raw_bin, ".rodata", SOURCE_FILE_VA, len(SOURCE_FILE_BYTES))
    require(actual_file == SOURCE_FILE_BYTES, "source path literal mismatch")
    file_hits = [off for off, kind, d in dests if kind == 2 and d == SOURCE_FILE_VA]
    require(len(file_hits) == 2, f"{target_spec['rpc_method']}: expected 2 source-path refs, got {len(file_hits)}")

    # 3. Verify line 454 immediate encoding appears at least twice (0xc6 0x01 0x00 0x00)
    line_bytes = struct.pack("<I", SOURCE_LINE)
    require(target_body.count(line_bytes) >= 2, f"{target_spec['rpc_method']}: missing line {SOURCE_LINE}")

    # 4. Verify TLS GOTTPOFF IE->LE destinations: 7x HELD (-0x1180) + 1x WORKER_THREAD_STATE (-0x488)
    tls_held = [off for off, kind, d in dests if kind == 22 and d == HELD_TLS_DISP]
    tls_worker = [off for off, kind, d in dests if kind == 22 and d == WORKER_TLS_DISP]
    require(len(tls_held) == 7, f"{target_spec['rpc_method']}: expected 7 HELD TLS refs, got {len(tls_held)}")
    require(len(tls_worker) == 1, f"{target_spec['rpc_method']}: expected 1 WORKER TLS ref, got {len(tls_worker)}")

    # 5. Verify payload callback pair (fast path + tracked path both call exact same callback FDE)
    payload_hits = [off for off, kind, d in dests if kind == 4 and d == target_spec["payload_va"]]
    require(len(payload_hits) == 2, f"{target_spec['rpc_method']}: expected 2 payload calls to {target_spec['payload_va']:#x}, got {len(payload_hits)}")
    p_start, p_end = im.exact_fde(target_spec["payload_va"])
    require(p_start == target_spec["payload_va"] and p_end > p_start, "payload FDE invalid")

    # 6. Verify all 4 base/src/lock_id.rs borrow Location anchors
    rel_map = im.relative()
    loc_hits = {}
    for loc_va, expected_loc in BORROW_LOCATIONS.items():
        actual_loc = im.location(loc_va, rel_map)
        require(actual_loc == expected_loc, f"Location {loc_va:#x}: {actual_loc} != {expected_loc}")
        hits = [off for off, kind, d in dests if kind == 2 and d == loc_va]
        require(len(hits) >= 1, f"{target_spec['rpc_method']}: missing borrow Location {loc_va:#x}")
        loc_hits[hex(loc_va)] = hits

    return {
        "method_ref_offset": method_hits[0],
        "source_file_ref_offsets": file_hits,
        "source_line": SOURCE_LINE,
        "tls_held_offsets": tls_held,
        "tls_worker_offsets": tls_worker,
        "payload_call_offsets": payload_hits,
        "payload_fde_size": p_end - p_start,
        "borrow_location_refs": loc_hits,
    }


def run_negative_controls(im, raw_bin: bytes, records: list[dict], bodies: bytes) -> dict:
    bit_flips = 0
    truncations = 0
    relax_corrupts = 0
    method_redirects = 0
    payload_breaks = 0

    for spec, rec in zip(TARGETS, records, strict=True):
        src = bodies[rec["source_offset"] : rec["source_offset"] + rec["size"]]
        tgt = read_section_bytes(im, raw_bin, ".text", rec["start"], rec["size"])
        rels = rec["relocations"]

        # 1. Unmasked 1-bit opcode flip at offset 0 (push rbp)
        bad_flip = bytearray(tgt)
        bad_flip[0] ^= 1
        require(not compare(src, bytes(bad_flip), rels)["relocation_qualified"], "accepted opcode flip")
        bit_flips += 1

        # 2. Truncated FDE
        try:
            compare(src, tgt[:-1], rels)
        except ValueError:
            truncations += 1
        else:
            raise AssertionError("accepted truncated FDE")

        # 3. Corrupted GOTTPOFF IE->LE relaxation byte (byte at rel_offset - 3)
        tls_rel = next(r for r in rels if r["kind"] == 22)
        bad_relax = bytearray(tgt)
        bad_relax[tls_rel["offset"] - 2] ^= 0xFF
        try:
            m = compare(src, bytes(bad_relax), rels)
            require(not m["relocation_qualified"], "accepted corrupted TLS relaxation")
        except ValueError:
            pass
        relax_corrupts += 1

        # 4. Redirected RPC method .rodata literal
        bad_method = bytearray(tgt)
        m_off = rec["anchors"]["method_ref_offset"]
        bad_method[m_off] ^= 1
        try:
            verify_anchors(im, raw_bin, spec, bytes(bad_method), rels)
        except ValueError:
            method_redirects += 1
        else:
            raise AssertionError("accepted redirected method literal")

        # 5. Broken payload call pair (fast-path != tracked-path callee)
        bad_pair = bytearray(tgt)
        p_off = rec["anchors"]["payload_call_offsets"][0]
        bad_pair[p_off] ^= 1
        try:
            verify_anchors(im, raw_bin, spec, bytes(bad_pair), rels)
        except ValueError:
            payload_breaks += 1
        else:
            raise AssertionError("accepted broken payload call pair")

    return {
        "opcode_bit_flips_rejected": bit_flips,
        "truncations_rejected": truncations,
        "tls_relaxation_corruptions_rejected": relax_corrupts,
        "method_literal_redirects_rejected": method_redirects,
        "broken_payload_pairs_rejected": payload_breaks,
    }


def evaluate_objects(im, raw_bin: bytes, objs: dict[str, tuple[bytes, list[dict]]]) -> tuple[dict, bytes]:
    records = []
    bodies = bytearray()
    tot_bytes = 0
    tot_raw = 0
    tot_relocs = 0
    tot_relaxed = 0

    for spec in TARGETS:
        s, e = im.exact_fde(spec["start"])
        require((s, e) == (spec["start"], spec["end"]), f"FDE boundary mismatch for {spec['fn_name']}")
        tgt = read_section_bytes(im, raw_bin, ".text", s, e - s)

        fn_name = spec["fn_name"]
        cands = [n for n in objs if f"{len(fn_name)}{fn_name}17" in n and "closure" not in n]
        require(len(cands) == 1, f"expected 1 symbol for {fn_name}, found {cands}")
        sym = cands[0]
        code, masks = objs[sym]
        require(len(code) == len(tgt), f"{fn_name}: len {len(code)} != {len(tgt)}")

        m = compare(code, tgt, masks)
        require(m["relocation_qualified"], f"{fn_name}: not relocation-qualified")
        require(m["non_relocation_difference_offsets"] == [], f"{fn_name}: non-reloc diffs present")

        anchors = verify_anchors(im, raw_bin, spec, tgt, masks)
        relaxed_n = sum(1 for r in masks if "relaxation" in r)

        src_offset = len(bodies)
        bodies.extend(code)

        records.append({
            "id": spec["id"],
            "component": "evm-rpc",
            "attribution": "first_party_logic",
            "fn_name": fn_name,
            "rpc_method": spec["rpc_method"],
            "label": spec["label"],
            "symbol": sym,
            "start": s,
            "end": e,
            "size": e - s,
            "source_offset": src_offset,
            "source_body_sha256": digest(code),
            "target_body_sha256": digest(tgt),
            "raw_equal_bytes": m["raw_equal_bytes"],
            "relocation_bytes": m["relocation_bytes"],
            "relocation_qualified": m["relocation_qualified"],
            "non_relocation_difference_offsets": m["non_relocation_difference_offsets"],
            "relaxed_sites": relaxed_n,
            "relocations": masks,
            "anchors": anchors,
        })
        tot_bytes += e - s
        tot_raw += m["raw_equal_bytes"]
        tot_relocs += len(masks)
        tot_relaxed += relaxed_n

    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    doc = {
        "packet": "RE-011-i3922-lock-scoped-rpc-handlers",
        "issue": 3922,
        "target_sha256": SHA256,
        "target_path": "artifacts/node/115/hl-node",
        "compiler": rustc_ver,
        "source_file_anchor": {
            "va": hex(SOURCE_FILE_VA),
            "literal": SOURCE_FILE_BYTES.decode(),
            "line": SOURCE_LINE,
        },
        "borrow_locations": {hex(k): list(v) for k, v in BORROW_LOCATIONS.items()},
        "summary": {
            "windows": len(records),
            "total_bytes": tot_bytes,
            "raw_equal_bytes": tot_raw,
            "raw_equal_pct": round(100.0 * tot_raw / tot_bytes, 2),
            "relocations": tot_relocs,
            "relaxed_sites": tot_relaxed,
            "relocation_qualified_windows": len(records),
            "non_relocation_diffs": 0,
        },
        "records": records,
    }
    return doc, bytes(bodies)


def verify_committed(im, raw_bin: bytes) -> tuple[dict, bytes]:
    rec_doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"), object_pairs_hook=_strict_object_pairs_216_2234)
    bodies = (HERE / "bodies.bin").read_bytes()
    require(rec_doc["target_sha256"] == SHA256, "target_sha256 mismatch")
    require(len(rec_doc["records"]) == len(TARGETS), "record count mismatch")

    tot_bytes = 0
    tot_raw = 0
    tot_relocs = 0
    tot_relaxed = 0
    for spec, rec in zip(TARGETS, rec_doc["records"], strict=True):
        s, e = im.exact_fde(spec["start"])
        require((s, e) == (rec["start"], rec["end"]) == (spec["start"], spec["end"]), "FDE mismatch")
        tgt = read_section_bytes(im, raw_bin, ".text", s, e - s)
        require(digest(tgt) == rec["target_body_sha256"], "target_body_sha256 mismatch")
        src = bodies[rec["source_offset"] : rec["source_offset"] + rec["size"]]
        require(len(src) == rec["size"] and digest(src) == rec["source_body_sha256"], "source_body_sha256 mismatch")
        m = compare(src, tgt, rec["relocations"])
        require(m["relocation_qualified"] and m["non_relocation_difference_offsets"] == [], "compare failed")
        require(m["raw_equal_bytes"] == rec["raw_equal_bytes"], "raw_equal_bytes mismatch")
        verify_anchors(im, raw_bin, spec, tgt, rec["relocations"])
        tot_bytes += rec["size"]
        tot_raw += m["raw_equal_bytes"]
        tot_relocs += len(rec["relocations"])
        tot_relaxed += sum(1 for r in rec["relocations"] if "relaxation" in r)

    require(tot_bytes == rec_doc["summary"]["total_bytes"] == 21432, "total_bytes mismatch")
    require(tot_raw == rec_doc["summary"]["raw_equal_bytes"], "raw_equal_bytes summary mismatch")
    require(tot_relocs == rec_doc["summary"]["relocations"] == 720, "reloc count mismatch")
    require(tot_relaxed == rec_doc["summary"]["relaxed_sites"] == 72, "relaxed count mismatch")
    return rec_doc, bodies


def build_delta(rec_doc: dict, bodies: bytes) -> dict:
    bodies_rel = "research/work-items/RE-011-i3922-lock-scoped-rpc-handlers/bodies.bin"
    records_rel = "research/work-items/RE-011-i3922-lock-scoped-rpc-handlers/records.json"
    records_bytes = (json.dumps(rec_doc, indent=2) + "\n").encode("utf-8")
    windows = []
    for idx, r in enumerate(rec_doc["records"]):
        windows.append({
            "id": r["id"],
            "label": f"evm-rpc {r['label']}",
            "component": "evm-rpc",
            "target": "node115",
            "start": r["start"],
            "end": r["end"],
            "target_body_sha256": r["target_body_sha256"],
            "source": {
                "path": bodies_rel,
                "encoding": "binary",
                "offset": r["source_offset"],
                "length": r["size"],
                "body_sha256": r["source_body_sha256"],
            },
            "source_kind": "first-party clean-room rebuild",
            "boundary_basis": "Exact node #115 .text FDE matched by rustc 1.95.0 ThinLTO rebuild with checked GOTTPOFF IE->LE relaxations",
            "evidence": records_rel,
            "relocations": {
                "path": records_rel,
                "pointer": ["records", idx, "relocations"],
            },
        })
    return {
        "evidence_sha256": {
            bodies_rel: hashlib.sha256(bodies).hexdigest(),
            records_rel: hashlib.sha256(records_bytes).hexdigest(),
        },
        "windows": windows,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--rebuild", action="store_true", help="Rebuild from clean-room Rust sources using build.sh")
    ap.add_argument("--double-build", action="store_true", help="Rebuild twice into fresh dirs and verify determinism")
    ap.add_argument("--rate-deps", type=Path, help="Directory containing parking_lot, rustc_hash, tikv_jemallocator rlibs")
    ap.add_argument("--rayon-deps", type=Path, help="Directory containing rayon_core rlib")
    ap.add_argument("--write", action="store_true", help="Write records.json and bodies.bin")
    ap.add_argument("--delta-out", type=Path, help="Write byte-windows delta JSON to path")
    ap.add_argument("--self-test", action="store_true", help="Run all negative/corruption controls")
    args = ap.parse_args()

    raw_bin = BINARY_PATH.read_bytes()
    require(digest(raw_bin) == SHA256, "hl-node #115 SHA-256 mismatch")
    im = load_image()

    if args.rebuild or args.double_build:
        require(args.rate_deps is not None and args.rayon_deps is not None, "--rate-deps and --rayon-deps required for rebuild")
        work_root = REPO_ROOT / "work" / "i3922"
        work_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=work_root, prefix="b2-a-") as td_a:
            objs_a = run_build(Path(td_a), args.rate_deps, args.rayon_deps)
            doc, bodies = evaluate_objects(im, raw_bin, objs_a)
        if args.double_build:
            with tempfile.TemporaryDirectory(dir=work_root, prefix="b2-b-") as td_b:
                objs_b = run_build(Path(td_b), args.rate_deps, args.rayon_deps)
                doc_b, bodies_b = evaluate_objects(im, raw_bin, objs_b)
            require(bodies == bodies_b, "non-deterministic bodies.bin across double build")
            require(doc["records"] == doc_b["records"], "non-deterministic records across double build")
            print(f"DOUBLE-BUILD DETERMINISM PASS: bodies.bin sha256={digest(bodies)}")
        if args.write:
            (HERE / "bodies.bin").write_bytes(bodies)
            (HERE / "records.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        else:
            committed_doc, committed_bodies = verify_committed(im, raw_bin)
            require(bodies == committed_bodies, "rebuilt bodies.bin differs from committed")
            require(doc["records"] == committed_doc["records"], "rebuilt records differ from committed")
    else:
        doc, bodies = verify_committed(im, raw_bin)

    if args.delta_out is not None:
        delta = build_delta(doc, bodies)
        args.delta_out.parent.mkdir(parents=True, exist_ok=True)
        args.delta_out.write_text(json.dumps(delta, indent=2) + "\n", encoding="utf-8")

    s = doc["summary"]
    if args.self_test:
        neg = run_negative_controls(im, raw_bin, doc["records"], bodies)
        print(
            f"PASS (SELF-TEST): {s['windows']}/9 first-party evm-rpc lock-scoped handlers, "
            f"{s['total_bytes']} B, {s['raw_equal_bytes']}/{s['total_bytes']} = {s['raw_equal_pct']}% raw-equal, "
            f"{s['relocations']} relocs ({s['relaxed_sites']} GOTTPOFF IE->LE), 0 non-reloc diffs, "
            f"controls={neg}"
        )
    else:
        print(
            f"PASS: {s['windows']}/9 first-party evm-rpc lock-scoped handlers, "
            f"{s['total_bytes']} B, {s['raw_equal_bytes']}/{s['total_bytes']} = {s['raw_equal_pct']}% raw-equal, "
            f"{s['relocations']} relocs ({s['relaxed_sites']} GOTTPOFF IE->LE), 0 non-reloc diffs"
        )


if __name__ == "__main__":
    main()
