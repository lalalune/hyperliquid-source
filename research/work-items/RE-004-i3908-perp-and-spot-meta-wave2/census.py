#!/usr/bin/env python3
"""Offline verifier & builder for RE-004-i3908-perp-and-spot-meta-wave2 (Issue #3908).

Compiles `assets_wave2.rs` (`#![forbid(unsafe_code)]`, zero external deps) twice
with `rustc +1.95.0 --edition=2021 -C opt-level=3 -C overflow-checks=yes`,
verifies deterministic byte-for-byte codegen, checks all 5 target FDEs against
node #115 `artifacts/node/115/hl-node`, checks 1-to-1 uniqueness across all
135,313 `.eh_frame` FDEs, runs negative/corruption controls, and emits `bodies.bin`,
`windows.json`, and an optional byte-window delta JSON.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
PACKET_REL = "research/work-items/RE-004-i3908-perp-and-spot-meta-wave2"

TARGETS = [
    {
        "id": "node115-i3908-b3-assets-perp-margin-table-3c43150",
        "symbol": "perp_margin_table_3c43150",
        "label": "assets: PerpMeta::margin_table (0x3c43150, key_business_fde, l1/src/perp_meta.rs:247:72)",
        "start": 0x3C43150,
        "end": 0x3C432F4,
        "expected_relocs": 10,
    },
    {
        "id": "node115-i3908-b3-assets-perp-default-leverage-420adb0",
        "symbol": "perp_default_leverage_420adb0",
        "label": "assets: PerpMeta::default_leverage (0x420adb0, l1/src/perp_meta.rs:163:38)",
        "start": 0x420ADB0,
        "end": 0x420AF49,
        "expected_relocs": 3,
    },
    {
        "id": "node115-i3908-b3-assets-spot-mul-wei-per-sz-div-min1-46aa2e0",
        "symbol": "spot_mul_wei_per_sz_div_min1_46aa2e0",
        "label": "assets: SpotMeta::mul_wei_per_sz_div_min1 (0x46aa2e0, l1/src/spot_meta.rs:119:33/1206:57)",
        "start": 0x46AA2E0,
        "end": 0x46AA463,
        "expected_relocs": 10,
    },
    {
        "id": "node115-i3908-b3-assets-spot-mul-wei-per-sz-div-ceil-3f10820",
        "symbol": "spot_mul_wei_per_sz_div_ceil_3f10820",
        "label": "assets: SpotMeta::mul_wei_per_sz_div_ceil (0x3f10820, l1/src/spot_meta.rs:119:33/1206:57)",
        "start": 0x3F10820,
        "end": 0x3F1093E,
        "expected_relocs": 5,
    },
    {
        "id": "node115-i3908-b3-assets-spot-wei-to-sz-434f580",
        "symbol": "spot_wei_to_sz_434f580",
        "label": "assets: SpotMeta::wei_to_sz (0x434f580, l1/src/spot_meta.rs:119:33/1206:57)",
        "start": 0x434F580,
        "end": 0x434F65C,
        "expected_relocs": 4,
    },
]


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def parse_eh_fdes(blob: bytes) -> dict[int, int]:
    secs = {s["name"]: s for s in sections(blob)}
    eh = secs[".eh_frame"]
    eh_hdr = secs[".eh_frame_hdr"]
    h_off, h_va = eh_hdr["offset"], eh_hdr["address"]
    cnt = struct.unpack_from("<I", blob, h_off + 8)[0]
    out: dict[int, int] = {}
    for i in range(cnt):
        _rel_pc, rel_fde = struct.unpack_from("<ii", blob, h_off + 12 + 8 * i)
        fde_va = h_va + rel_fde
        fo = eh["offset"] + (fde_va - eh["address"])
        pc_rel, pc_rng = struct.unpack_from("<ii", blob, fo + 8)
        s = fde_va + 8 + pc_rel
        out[s] = s + pc_rng
    return out


def compile_obj(src: Path, out_obj: Path) -> str:
    ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    cmd = [
        "rustc",
        "+1.95.0",
        "--edition=2021",
        "--crate-type=lib",
        "--crate-name=assets_wave2",
        "-C",
        "codegen-units=1",
        "-C",
        "opt-level=3",
        "-C",
        "overflow-checks=yes",
        "--emit=obj",
        "--remap-path-prefix",
        f"{src.parent}/l1=l1",
        "-o",
        str(out_obj),
        str(src),
    ]
    subprocess.run(cmd, check=True)
    return ver


def extract_compiled(obj_bytes: bytes) -> dict[str, tuple[bytes, list[dict]]]:
    osecs = {s["name"]: s for s in sections(obj_bytes)}
    out: dict[str, tuple[bytes, list[dict]]] = {}
    for t in TARGETS:
        sym = t["symbol"]
        matches = [v for k, v in osecs.items() if k.startswith(".text.") and sym in k]
        if len(matches) != 1:
            raise ValueError(f"Expected 1 section for {sym}, found {len(matches)}")
        sec = matches[0]
        body = obj_bytes[sec["offset"] : sec["offset"] + sec["size"]]
        rsec = osecs.get(".rela" + sec["name"])
        rels: list[dict] = []
        if rsec:
            for o in range(rsec["offset"], rsec["offset"] + rsec["size"], 24):
                ro, ri, ra = struct.unpack_from("<QQq", obj_bytes, o)
                rels.append({"offset": ro, "size": 4, "kind": ri & 0xFFFFFFFF, "addend": ra})
        rels.sort(key=lambda r: r["offset"])
        out[sym] = (body, rels)
    return out


def run_build_and_verify(
    root: Path, *, write: bool = False, delta_out: Path | None = None, self_test: bool = False
) -> tuple[bytes, dict, dict]:
    target_path = root / TARGET_REL
    blob = target_path.read_bytes()
    if len(blob) != TARGET_SIZE or sha256_bytes(blob) != TARGET_SHA256:
        raise ValueError("Target node #115 binary size/digest mismatch")

    secs = {s["name"]: s for s in sections(blob)}
    text = secs[".text"]
    tbytes = blob[text["offset"] : text["offset"] + text["size"]]
    tva0 = text["address"]
    fdes = parse_eh_fdes(blob)

    src_path = PACKET_DIR / "assets_wave2.rs"
    with tempfile.TemporaryDirectory(prefix="i3908_b3_") as td:
        o1 = Path(td) / "b1.o"
        o2 = Path(td) / "b2.o"
        rustc_ver = compile_obj(src_path, o1)
        compile_obj(src_path, o2)
        c1 = extract_compiled(o1.read_bytes())
        c2 = extract_compiled(o2.read_bytes())
        if c1 != c2:
            raise ValueError("Non-deterministic rustc compilation detected")

    # Group all 135,313 FDEs by size for 1-to-1 uniqueness verification
    fdes_by_size: dict[int, list[tuple[int, int]]] = {}
    for fs, fe in fdes.items():
        fdes_by_size.setdefault(fe - fs, []).append((fs, fe))

    bodies_buf = bytearray()
    records: list[dict] = []
    delta_windows: list[dict] = []
    tot_bytes = 0
    tot_raw = 0
    tot_relocs = 0

    for idx, t in enumerate(TARGETS):
        s, e = t["start"], t["end"]
        sz = e - s
        if fdes.get(s) != e:
            raise ValueError(f"Target FDE boundary mismatch for {t['id']}: {hex(s)}..{hex(e)} != {fdes.get(s)}")
        body, rels = c1[t["symbol"]]
        if len(body) != sz:
            raise ValueError(f"Size mismatch for {t['id']}: got {len(body)}, want {sz}")
        if len(rels) != t["expected_relocs"]:
            raise ValueError(f"Reloc count mismatch for {t['id']}: got {len(rels)}, want {t['expected_relocs']}")

        tb = tbytes[s - tva0 : e - tva0]
        cmp_res = bp.compare(body, tb, rels)
        if not cmp_res["relocation_qualified"]:
            raise ValueError(f"Target comparison failed for {t['id']}: {cmp_res}")
        if cmp_res["equal_non_relocation_bytes"] != sz - cmp_res["relocation_bytes"]:
            raise ValueError(f"Non-relocation mismatch for {t['id']}: {cmp_res}")

        # 1-to-1 uniqueness scan across ALL 135,313 node #115 FDEs
        rmask = {r["offset"] + k for r in rels for k in range(r["size"])}
        all_hits = [
            fs
            for fs, fe in fdes_by_size.get(sz, [])
            if all(body[i] == tbytes[fs - tva0 + i] for i in range(sz) if i not in rmask)
        ]
        if all_hits != [s]:
            raise ValueError(f"Expected unique hit [{hex(s)}] for {t['id']}, got {[hex(x) for x in all_hits]}")

        if self_test:
            # Negative control 1: flip 1 bit in first non-reloc byte
            non_rel = next(i for i in range(sz) if i not in rmask)
            bad = bytearray(body)
            bad[non_rel] ^= 0x01
            if bp.compare(bytes(bad), tb, rels)["relocation_qualified"]:
                raise ValueError(f"1-bit non-reloc corruption failed to reject for {t['id']}")
            # Negative control 2: shifted target slice (+1 B)
            shifted_tb = tbytes[s - tva0 + 1 : e - tva0 + 1]
            if bp.compare(body, shifted_tb, rels)["relocation_qualified"]:
                raise ValueError(f"+1B shifted target failed to reject for {t['id']}")
            # Negative control 3: omitted relocation
            if bp.compare(body, tb, rels[:-1])["relocation_qualified"]:
                raise ValueError(f"Omitted relocation failed to reject for {t['id']}")

        off0 = len(bodies_buf)
        bodies_buf.extend(body)
        tot_bytes += sz
        tot_raw += cmp_res["raw_equal_bytes"]
        tot_relocs += len(rels)

        rec = {
            "id": t["id"],
            "symbol": t["symbol"],
            "label": t["label"],
            "component": "assets",
            "start": s,
            "end": e,
            "bytes": sz,
            "source_offset": off0,
            "source_body_sha256": sha256_bytes(body),
            "target_body_sha256": sha256_bytes(tb),
            "raw_equal_bytes": cmp_res["raw_equal_bytes"],
            "relocation_bytes": cmp_res["relocation_bytes"],
            "equal_non_relocation_bytes": cmp_res["equal_non_relocation_bytes"],
            "unique_fde_matches": [hex(x) for x in all_hits],
            "relocations": rels,
        }
        records.append(rec)

        if s != 0x3C43150:
            delta_windows.append(
                {
                    "id": t["id"],
                    "label": t["label"],
                    "component": "assets",
                    "target": "node115",
                    "start": s,
                    "end": e,
                    "target_body_sha256": sha256_bytes(tb),
                    "source": {
                        "path": f"{PACKET_REL}/bodies.bin",
                        "encoding": "binary",
                        "offset": off0,
                        "body_sha256": sha256_bytes(body),
                    },
                    "source_kind": "rebuilt-rust",
                    "boundary_basis": "eh_frame-fde",
                    "evidence": f"{PACKET_REL}/windows.json",
                    "relocations": {"path": f"{PACKET_REL}/windows.json", "pointer": ["records", idx, "relocations"]},
                }
            )

    bodies_final = bytes(bodies_buf)
    doc = {
        "schema_version": 1,
        "work_item": "RE-004-i3908-perp-and-spot-meta-wave2",
        "component": "assets",
        "issue": 3908,
        "target": {"path": TARGET_REL, "sha256": TARGET_SHA256, "size": TARGET_SIZE},
        "environment": {
            "rustc": rustc_ver,
            "flags": "--edition=2021 --crate-type=lib -C codegen-units=1 -C opt-level=3 -C overflow-checks=yes",
        },
        "summary": {
            "fdes": len(records),
            "total_bytes": tot_bytes,
            "raw_equal_bytes": tot_raw,
            "relocations": tot_relocs,
            "relocation_bytes": tot_relocs * 4,
            "equal_non_relocation_bytes": tot_bytes - tot_relocs * 4,
            "non_relocation_diffs": 0,
            "bodies_bin_sha256": sha256_bytes(bodies_final),
        },
        "records": records,
    }
    doc_bytes = (json.dumps(doc, indent=2) + "\n").encode("utf-8")

    delta = {
        "evidence_sha256": {
            f"{PACKET_REL}/bodies.bin": sha256_bytes(bodies_final),
            f"{PACKET_REL}/windows.json": sha256_bytes(doc_bytes),
        },
        "windows": delta_windows,
    }

    if write:
        (PACKET_DIR / "bodies.bin").write_bytes(bodies_final)
        (PACKET_DIR / "windows.json").write_bytes(doc_bytes)
    if delta_out is not None:
        delta_out.parent.mkdir(parents=True, exist_ok=True)
        delta_out.write_text(json.dumps(delta, indent=2) + "\n", encoding="utf-8")

    return bodies_final, doc, delta


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--delta-out", type=Path, default=None)
    args = ap.parse_args()

    bodies, doc, _delta = run_build_and_verify(
        REPO_ROOT, write=args.write, delta_out=args.delta_out, self_test=args.self_test or args.check
    )
    s = doc["summary"]
    print(
        f"ASSETS WAVE2: fdes={s['fdes']} bytes={s['total_bytes']} "
        f"raw_equal={s['raw_equal_bytes']} relocs={s['relocations']} "
        f"non_reloc_equal={s['equal_non_relocation_bytes']}/{s['equal_non_relocation_bytes']} "
        f"diffs={s['non_relocation_diffs']}"
    )
    if args.check:
        if (PACKET_DIR / "bodies.bin").read_bytes() != bodies:
            raise SystemExit("bodies.bin mismatch vs fresh rebuild")
        if json.loads((PACKET_DIR / "windows.json").read_text(encoding="utf-8")) != doc:
            raise SystemExit("windows.json mismatch vs fresh rebuild")
        print("CHECK PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
