#!/usr/bin/env python3
"""Offline rustc 1.95.0 (cargo, ThinLTO) rebuilder and verifier for RE-007-node115-dex-registry-pdi-sweep-pool."""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
BYTE_WINDOWS_JSON = REPO_ROOT / "research" / "byte-windows.json"
RECORDS_PATH = PACKET_DIR / "records.json"
BODIES_PATH = PACKET_DIR / "bodies.bin"

sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress as bp  # noqa: E402
import elf_index as ei  # noqa: E402

EXPECTED_BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED_BINARY_SIZE = 105896032

WINDOW_SPECS = [
    {
        "id": "node115-fp-dexreg-pdi-sweep-pool-st-2bf8ae0",
        "label": "l1/dex_registry sweep: collect clearinghouse +0x50 values into a Vec, per value look up the 0x200-byte record at state +0x3ac0 (Err 0x156 unwrap), fill an empty Vec from record +0x188 (direct callee) and pass it with the value to a second direct callee, then fill a Vec from state +0x3ce8 and pass it to a third direct callee (0x2bf8ae0)",
        "component": "dex-registry",
        "dependency": None,
        "unit": "main",
        "symbol_substr": "dexreg_sweep_pool",
        "instance": "St",
        "start": 0x2BF8AE0,
        "end": 0x2BF8D64,
        "source_kind": "first-party clean-room rebuild",
        "boundary_basis": "Exact node #115 .text FDE matched by rustc 1.95.0 cargo release (opt-level=3, overflow-checks, 16 CGUs, ThinLTO, jemalloc global allocator) first-party rebuild (generic monomorph)",
    },
    {
        "id": "node115-fp-dexreg-pdi-sweep-pool-st2-54db710",
        "label": "l1/dex_registry sweep: collect clearinghouse +0x50 values into a Vec, per value look up the 0x200-byte record at state +0x4630 (Err 0x156 unwrap), fill an empty Vec from record +0x188 (direct callee) and pass it with the value to a second direct callee, then fill a Vec from state +0x4858 and pass it to a third direct callee (0x54db710)",
        "component": "dex-registry",
        "dependency": None,
        "unit": "main",
        "symbol_substr": "dexreg_sweep_pool",
        "instance": "St2",
        "start": 0x54DB710,
        "end": 0x54DB994,
        "source_kind": "first-party clean-room rebuild",
        "boundary_basis": "Exact node #115 .text FDE matched by rustc 1.95.0 cargo release (opt-level=3, overflow-checks, 16 CGUs, ThinLTO, jemalloc global allocator) first-party rebuild (generic monomorph)",
    },
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_elf_sections(blob: bytes) -> list[tuple[int, str, int, int, int, int, int, int]]:
    e_shoff = struct.unpack_from("<Q", blob, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", blob, 0x3A)
    shstr_off = struct.unpack_from("<Q", blob, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    out = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, _sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info = struct.unpack_from(
            "<IIQQQQII", blob, off
        )
        end = blob.find(b"\0", shstr_off + sh_name)
        name = blob[shstr_off + sh_name : end].decode("latin1")
        out.append((i, name, sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_info))
    return out


def load_fde_map() -> dict[int, int]:
    """FDE start -> end, read from the target's own .eh_frame_hdr/.eh_frame (no generated index files)."""
    data = BINARY_PATH.read_bytes()
    secs, entries = ei.unwind_index(data)
    eh = next(s for s in secs if s["name"] == ".eh_frame")
    fdes: dict[int, int] = {}
    for row in entries:
        fde_off = eh["offset"] + (row["fde"] - eh["address"])
        length = struct.unpack_from("<I", data, fde_off)[0]
        if length == 0xFFFFFFFF:
            raise ValueError("64-bit FDE length not expected")
        pc_field = row["fde"] + 8
        pc_begin = pc_field + struct.unpack_from("<i", data, fde_off + 8)[0]
        pc_range = struct.unpack_from("<I", data, fde_off + 12)[0]
        if pc_begin != row["start"]:
            raise ValueError(f"FDE pc_begin mismatch at 0x{row['start']:x}")
        fdes[pc_begin] = pc_begin + pc_range
    return fdes


def extract_compiled_functions(obj: bytes) -> dict[str, tuple[bytes, list[dict]]]:
    secs = parse_elf_sections(obj)
    by_name = {s[1]: s for s in secs}
    sym_sec = by_name[".symtab"]
    str_sec = secs[sym_sec[6]]
    strtab = obj[str_sec[4] : str_sec[4] + str_sec[5]]

    relas: dict[int, list[tuple[int, int, int]]] = {}
    for s in secs:
        if s[2] == 4:
            rels = []
            for p in range(s[4], s[4] + s[5], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", obj, p)
                rels.append((r_off, r_info & 0xFFFFFFFF, r_add))
            relas[s[7]] = rels

    funcs: dict[str, tuple[bytes, list[dict]]] = {}
    for p in range(sym_sec[4], sym_sec[4] + sym_sec[5], 24):
        st_name, st_info, _st_other, st_shndx, st_val, st_size = struct.unpack_from("<IBBHQQ", obj, p)
        if (st_info & 0xF) == 2 and st_size > 0 and st_shndx < len(secs):
            end = strtab.index(b"\0", st_name)
            sym_name = strtab[st_name:end].decode("ascii", errors="replace")
            sec = secs[st_shndx]
            body = obj[sec[4] + st_val : sec[4] + st_val + st_size]
            rel_rows = [
                {"offset": r_off - st_val, "width": 4, "type": r_type, "addend": r_add}
                for r_off, r_type, r_add in relas.get(st_shndx, [])
                if st_val <= r_off < st_val + st_size
            ]
            funcs[sym_name] = (body, rel_rows)
    return funcs


def compile_units(cfg: str | None = None) -> tuple[dict[str, dict[str, tuple[bytes, list[dict]]]], str]:
    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    with tempfile.TemporaryDirectory() as td:
        env = dict(os.environ)
        env["CARGO_TARGET_DIR"] = td
        env["RUSTFLAGS"] = "-C save-temps --remap-path-prefix=src=l1/src/dex_registry" + (f" --cfg {cfg}" if cfg else "")
        subprocess.check_call(
            ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--quiet"],
            cwd=PACKET_DIR / "probe",
            env=env,
        )
        funcs: dict[str, tuple[bytes, list[dict]]] = {}
        for obj in sorted((Path(td) / "release" / "deps").glob("dexreg_pdi_sweep_pool-*.rcgu.o")):
            blob = obj.read_bytes()
            if not blob.startswith(b"\x7fELF"):
                continue
            for k, v in extract_compiled_functions(blob).items():
                funcs.setdefault(k, v)
        return {"main": funcs}, rustc_ver


def find_compiled_symbol(
    unit_funcs: dict[str, tuple[bytes, list[dict]]],
    substr: str,
    want_len: int,
    tgt: bytes,
) -> tuple[str, bytes, list[dict]]:
    """Pick the compiled symbol that is relocation-qualified against the target."""
    cands = [
        (re.sub(r"17h[0-9a-f]{16}E$", "", k), body, rels)
        for k, (body, rels) in unit_funcs.items()
        if substr in k and len(body) == want_len and bp.compare(body, tgt, rels)["relocation_qualified"]
    ]
    if len(cands) != 1:
        raise AssertionError(f"Expected 1 qualified candidate for {substr} len={want_len}, got {[c[0] for c in cands]}")
    return cands[0]


def read_target_text_info(bin_data: bytes) -> tuple[int, int]:
    secs = parse_elf_sections(bin_data)
    text_sec = {s[1]: s for s in secs}[".text"]
    return text_sec[3], text_sec[4]


def generate_artifacts(
    bin_data: bytes,
    fdes: dict[int, int],
    units: dict[str, dict[str, tuple[bytes, list[dict]]]],
    rustc_ver: str,
) -> tuple[dict, bytes]:
    if len(bin_data) != EXPECTED_BINARY_SIZE or sha256_bytes(bin_data) != EXPECTED_BINARY_SHA256:
        raise AssertionError("target binary authentication failed")
    text_va, text_off = read_target_text_info(bin_data)

    bodies = bytearray()
    records = []
    tot_bytes = tot_raw_eq = tot_reloc_bytes = 0
    for spec in WINDOW_SPECS:
        s, e = spec["start"], spec["end"]
        sz = e - s
        if fdes.get(s) != e:
            raise AssertionError(f"FDE mismatch for {spec['id']}: expected 0x{e:x}, got {fdes.get(s)}")
        tgt = bin_data[text_off + (s - text_va) : text_off + (e - text_va)]
        sym, body, rels = find_compiled_symbol(units[spec["unit"]], spec["symbol_substr"], sz, tgt)
        res = bp.compare(body, tgt, rels)
        if not res["relocation_qualified"]:
            raise AssertionError(f"{spec['id']} failed comparison: {res}")
        src_off = len(bodies)
        bodies.extend(body)
        rec = {
            "id": spec["id"],
            "label": spec["label"],
            "component": spec["component"],
            "target": "node115",
            "start": s,
            "end": e,
            "start_hex": f"0x{s:x}",
            "end_hex": f"0x{e:x}",
            "bytes": sz,
            "unit": spec["unit"],
            "instance": spec["instance"],
            "compiled_symbol": sym,
            "source_offset": src_off,
            "source_body_sha256": sha256_bytes(body),
            "target_body_sha256": sha256_bytes(tgt),
            "raw_equal": res["raw_equal"],
            "raw_equal_bytes": res["raw_equal_bytes"],
            "relocation_bytes": res["relocation_bytes"],
            "non_relocation_bytes": res["non_relocation_bytes"],
            "equal_non_relocation_bytes": res["equal_non_relocation_bytes"],
            "relocation_qualified": res["relocation_qualified"],
            "relocations": rels,
            "source_kind": spec["source_kind"],
            "boundary_basis": spec["boundary_basis"],
        }
        if spec["dependency"] is not None:
            rec["dependency"] = spec["dependency"]
        records.append(rec)
        tot_bytes += sz
        tot_raw_eq += res["raw_equal_bytes"]
        tot_reloc_bytes += res["relocation_bytes"]

    doc = {
        "work_item": "RE-007-node115-dex-registry-pdi-sweep-pool",
        "issue": 3920,
        "component": "dex-registry",
        "compiler": rustc_ver,
        "target_binary": {
            "path": "artifacts/node/115/hl-node",
            "size": len(bin_data),
            "sha256": EXPECTED_BINARY_SHA256,
        },
        "bodies_sha256": sha256_bytes(bytes(bodies)),
        "bodies_bytes": len(bodies),
        "records": records,
        "summary": {
            "window_count": len(records),
            "first_party_windows": sum(1 for r in records if "dependency" not in r),
            "first_party_bytes": sum(r["bytes"] for r in records if "dependency" not in r),
            "dependency_windows": sum(1 for r in records if "dependency" in r),
            "dependency_bytes": sum(r["bytes"] for r in records if "dependency" in r),
            "raw_equal_windows": sum(1 for r in records if r["raw_equal"]),
            "total_bytes": tot_bytes,
            "raw_equal_bytes": tot_raw_eq,
            "relocation_bytes": tot_reloc_bytes,
            "non_relocation_bytes": tot_bytes - tot_reloc_bytes,
        },
    }
    return doc, bytes(bodies)


def verify_records(
    doc: dict,
    bodies: bytes,
    bin_data: bytes,
    fdes: dict[int, int],
    live_units: dict[str, dict[str, tuple[bytes, list[dict]]]] | None = None,
) -> dict:
    tb = doc["target_binary"]
    if len(bin_data) != tb["size"] or len(bin_data) != EXPECTED_BINARY_SIZE:
        raise AssertionError("binary size mismatch")
    if sha256_bytes(bin_data) != tb["sha256"] or tb["sha256"] != EXPECTED_BINARY_SHA256:
        raise AssertionError("binary sha256 mismatch")
    if sha256_bytes(bodies) != doc["bodies_sha256"] or len(bodies) != doc["bodies_bytes"]:
        raise AssertionError("bodies.bin digest or length mismatch")

    text_va, text_off = read_target_text_info(bin_data)
    seen: list[tuple[int, int]] = []
    tot_bytes = tot_raw_eq = tot_reloc_bytes = 0
    for rec in doc["records"]:
        s, e = rec["start"], rec["end"]
        sz = rec["bytes"]
        if e - s != sz or fdes.get(s) != e:
            raise AssertionError(f"FDE mismatch for {rec['id']}")
        for os_, oe_ in seen:
            if not (e <= os_ or s >= oe_):
                raise AssertionError(f"internal overlap at 0x{s:x}")
        seen.append((s, e))

        tgt = bin_data[text_off + (s - text_va) : text_off + (e - text_va)]
        if sha256_bytes(tgt) != rec["target_body_sha256"]:
            raise AssertionError(f"target_body_sha256 mismatch for {rec['id']}")
        src = bodies[rec["source_offset"] : rec["source_offset"] + sz]
        if len(src) != sz or sha256_bytes(src) != rec["source_body_sha256"]:
            raise AssertionError(f"source_body_sha256 mismatch for {rec['id']}")
        if live_units is not None:
            spec = next(x for x in WINDOW_SPECS if x["id"] == rec["id"])
            _sym, live_body, live_rels = find_compiled_symbol(
                live_units[spec["unit"]], spec["symbol_substr"], sz, tgt
            )
            if live_body != src or live_rels != rec["relocations"]:
                raise AssertionError(f"live compile drift for {rec['id']}")
        res = bp.compare(src, tgt, rec["relocations"])
        if not res["relocation_qualified"]:
            raise AssertionError(f"relocation_qualified failed for {rec['id']}: {res}")
        if (
            res["raw_equal"] != rec["raw_equal"]
            or res["raw_equal_bytes"] != rec["raw_equal_bytes"]
            or res["relocation_bytes"] != rec["relocation_bytes"]
        ):
            raise AssertionError(f"metric drift for {rec['id']}")
        tot_bytes += sz
        tot_raw_eq += res["raw_equal_bytes"]
        tot_reloc_bytes += res["relocation_bytes"]

    sm = doc["summary"]
    if (
        sm["window_count"] != len(doc["records"])
        or sm["total_bytes"] != tot_bytes
        or sm["raw_equal_bytes"] != tot_raw_eq
        or sm["relocation_bytes"] != tot_reloc_bytes
    ):
        raise AssertionError("summary totals mismatch")
    return sm


def run_negative_controls(doc: dict, bodies: bytes, bin_data: bytes, fdes: dict[int, int]) -> int:
    controls = []

    # 1. Target binary SHA corruption
    bad1 = copy.deepcopy(doc)
    bad1["target_binary"]["sha256"] = "0" * 64
    controls.append(("bad_binary_sha", bad1, bodies))

    # 2. FDE end bound shifted by +1
    bad2 = copy.deepcopy(doc)
    bad2["records"][0]["end"] += 1
    bad2["records"][0]["bytes"] += 1
    controls.append(("bad_fde_bound", bad2, bodies))

    # 3. Internal interval overlap
    bad3 = copy.deepcopy(doc)
    bad3["records"].append(copy.deepcopy(bad3["records"][0]))
    controls.append(("internal_overlap", bad3, bodies))

    # 4. Non-relocation opcode bit flip on first-party window
    rec0 = doc["records"][0]
    masked0 = {i for r in rec0["relocations"] for i in range(r["offset"], r["offset"] + r["width"])}
    flip_idx = next(i for i in range(rec0["bytes"]) if i not in masked0)
    mut_bodies4 = bytearray(bodies)
    mut_bodies4[rec0["source_offset"] + flip_idx] ^= 0x01
    bad4 = copy.deepcopy(doc)
    bad4["bodies_sha256"] = sha256_bytes(bytes(mut_bodies4))
    bad4["records"][0]["source_body_sha256"] = sha256_bytes(
        bytes(mut_bodies4[rec0["source_offset"] : rec0["source_offset"] + rec0["bytes"]])
    )
    controls.append(("non_reloc_bit_flip_fp", bad4, bytes(mut_bodies4)))

    # 5. Non-relocation bit flip on the last unmasked byte
    rec1 = doc["records"][0]
    masked1 = {i for r in rec1["relocations"] for i in range(r["offset"], r["offset"] + r["width"])}
    flip1 = [i for i in range(rec1["bytes"]) if i not in masked1][-1]
    mut_bodies5 = bytearray(bodies)
    mut_bodies5[rec1["source_offset"] + flip1] ^= 0x80
    bad5 = copy.deepcopy(doc)
    bad5["bodies_sha256"] = sha256_bytes(bytes(mut_bodies5))
    bad5["records"][0]["source_body_sha256"] = sha256_bytes(
        bytes(mut_bodies5[rec1["source_offset"] : rec1["source_offset"] + rec1["bytes"]])
    )
    controls.append(("non_reloc_bit_flip_tail", bad5, bytes(mut_bodies5)))

    # 6. Wrong relocation mask offset
    bad6 = copy.deepcopy(doc)
    bad6["records"][0]["relocations"][0]["offset"] += 1
    controls.append(("shifted_relocation_offset", bad6, bodies))

    rejected = 0
    for name, bdoc, bbod in controls:
        try:
            verify_records(bdoc, bbod, bin_data, fdes, live_units=None)
        except (AssertionError, ValueError):
            rejected += 1
        else:
            raise AssertionError(f"Negative control {name} unexpectedly passed")
    return rejected


def build_delta(doc: dict) -> dict:
    rel_packet = "research/work-items/RE-007-node115-dex-registry-pdi-sweep-pool"
    records_rel = f"{rel_packet}/records.json"
    bodies_rel = f"{rel_packet}/bodies.bin"
    windows = []
    for idx, rec in enumerate(doc["records"]):
        entry = {
            "id": rec["id"],
            "label": rec["label"],
            "component": rec["component"],
            "target": "node115",
            "start": rec["start"],
            "end": rec["end"],
            "target_body_sha256": rec["target_body_sha256"],
            "source": {
                "path": bodies_rel,
                "encoding": "binary",
                "offset": rec["source_offset"],
                "body_sha256": rec["source_body_sha256"],
            },
            "source_kind": rec["source_kind"],
            "boundary_basis": rec["boundary_basis"],
            "evidence": records_rel,
        }
        if "dependency" in rec:
            entry["dependency"] = rec["dependency"]
        if rec["relocations"]:
            entry["relocations"] = {
                "path": records_rel,
                "pointer": ["records", idx, "relocations"],
            }
        else:
            entry["relocations"] = None
        windows.append(entry)
    return {
        "evidence_sha256": {
            records_rel: sha256_bytes(RECORDS_PATH.read_bytes()),
            bodies_rel: sha256_bytes(BODIES_PATH.read_bytes()),
        },
        "windows": windows,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Compile and write bodies.bin and records.json")
    ap.add_argument("--verify-only", action="store_true", help="Skip live rustc compile; verify committed artifacts only")
    ap.add_argument("--self-test", action="store_true", help="Run 6 negative/corruption controls")
    ap.add_argument("--source-negatives", action="store_true", help="Rebuild with each negative --cfg shape (neg_freeze_state, neg_nounwind_callees, neg_plain_ev); none may qualify")
    ap.add_argument("--write-delta", type=Path, default=None, help="Write byte-windows delta JSON to path")
    ap.add_argument("--unregistered-copy", action="store_true", help="Also compare the St build against the second St copy 0x54db480 (reported, not registered)")
    args = ap.parse_args()

    bin_data = BINARY_PATH.read_bytes()
    fdes = load_fde_map()
    live_units = None
    if args.write or not args.verify_only:
        live_units, rustc_ver = compile_units()
        if args.write:
            doc, bodies = generate_artifacts(bin_data, fdes, live_units, rustc_ver)
            BODIES_PATH.write_bytes(bodies)
            RECORDS_PATH.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    doc = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    bodies = BODIES_PATH.read_bytes()
    sm = verify_records(doc, bodies, bin_data, fdes, live_units=live_units)

    neg = 0
    if args.self_test:
        neg = run_negative_controls(doc, bodies, bin_data, fdes)

    if args.source_negatives:
        text_va, text_off = read_target_text_info(bin_data)
        for cfg in ("neg_freeze_state", "neg_nounwind_callees", "neg_plain_ev"):
            neg_units, _ = compile_units(cfg)
            for spec in WINDOW_SPECS:
                tgt = bin_data[text_off + (spec["start"] - text_va) : text_off + (spec["end"] - text_va)]
                lens = sorted({len(b) for k, (b, _r) in neg_units["main"].items() if spec["symbol_substr"] in k})
                q = [k for k, (b, r) in neg_units["main"].items() if spec["symbol_substr"] in k and len(b) == len(tgt) and bp.compare(b, tgt, r)["relocation_qualified"]]
                print(f"{cfg} {'alternative' if cfg.startswith('alt_') else 'negative'} {spec['id']}: compiled lengths {lens} vs target {len(tgt)}, qualified={len(q)}")
                if cfg.startswith("alt_"):
                    if not q:
                        raise AssertionError(f"{cfg} alternative did not qualify")
                elif q:
                    raise AssertionError(f"{cfg} negative unexpectedly qualified")

    if args.unregistered_copy:
        units = live_units if live_units is not None else compile_units()[0]
        text_va, text_off = read_target_text_info(bin_data)
        s, e = 0x54DB480, 0x54DB704
        if fdes.get(s) != e:
            raise AssertionError("FDE mismatch for 0x54db480")
        tgt = bin_data[text_off + (s - text_va) : text_off + (e - text_va)]
        sym, body, rels = find_compiled_symbol(units["main"], "dexreg_sweep_pool", e - s, tgt)
        res = bp.compare(body, tgt, rels)
        print(f"unregistered second St copy 0x54db480: {sym} relocation_qualified={res['relocation_qualified']} raw_equal_bytes={res['raw_equal_bytes']}/{e - s}")

    if args.write_delta is not None:
        args.write_delta.parent.mkdir(parents=True, exist_ok=True)
        delta = build_delta(doc)
        args.write_delta.write_text(json.dumps(delta, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print(
        f"PASS: {sm['window_count']}/{len(WINDOW_SPECS)} dex-registry pdi-sweep-pool FDEs verified "
        f"({sm['total_bytes']} B first-party; raw_equal={sm['raw_equal_bytes']}/{sm['total_bytes']} B, "
        f"reloc={sm['relocation_bytes']} B, negative_controls={neg}/6)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
