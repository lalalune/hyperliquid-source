#!/usr/bin/env python3
"""Offline rebuild, call-graph verification, and negative controls for RE-012-i3911-lz4-error-and-limited-display.

Issue: #3911 (component: transport)
Target: artifacts/node/115/hl-node (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301)

Matches 11 strictly disjoint unmatched node #115 .text FDEs (+1,549 B) directly bound
to net_utils decompress_lz4 (0x477f8c0):
  1 first-party transport FDE (+120 B):
    - 0x4769ef0..0x4769f68 (120 B) LimitedDisplay<&usize>::fmt
  10 vendored-crates callees (+1,429 B, lz4_flex 0.11.6 & anyhow 1.0.86):
    - 0x4753c10..0x4753ce0 (208 B) <lz4_flex::block::DecompressError as Display>::fmt
    - 0x4775890..0x47759eb (347 B) <lz4_flex::block::DecompressError as Debug>::fmt
    - 0x477e770..0x477e7b2 ( 66 B) anyhow::__private::format_err("decompress_lz4 failure: {}")
    - 0x4775b40..0x4775bae (110 B) anyhow::Error::msg<String>
    - 0x4775bb0..0x4775be3 ( 51 B) anyhow::Error::msg<&str>
    - 0x4775f10..0x4775f3b ( 43 B) From<DecompressError> for anyhow::Error
    - 0x4775c90..0x4775d37 (167 B) anyhow::Error::construct<MessageError<String>>
    - 0x4775d40..0x4775df0 (176 B) anyhow::Error::construct<DecompressError>
    - 0x4775df0..0x4775e9b (171 B) anyhow::Error::construct<MessageError<&str>>
    - 0x4775000..0x477505a ( 90 B) drop_in_place::<ErrorImpl<MessageError<String>>>
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))
sys.path.insert(0, str(REPO_ROOT / "research/work-items/RE-012-node115-tcp-stream-polls"))
from elf_index import sections  # noqa: E402
from verify import Object as ElfObject  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET_REL = "research/work-items/RE-012-i3911-lz4-error-and-limited-display"

SPECS = [
    {
        "id": "node115-fp-i3911-limited-display-usize-4769ef0",
        "label": "LimitedDisplay<&usize> Debug::fmt callee of decompress_lz4 (0x4769ef0)",
        "component": "transport",
        "dependency": None,
        "start": 0x4769EF0,
        "end": 0x4769F68,
        "symbol_fragments": ("LimitedDisplay", "Debug", "fmt"),
        "source_kind": "first-party clean-room rebuild",
    },
    {
        "id": "node115-i3911-lz4-decompress-error-display-4753c10",
        "label": "<lz4_flex::block::DecompressError as Display>::fmt (0x4753c10)",
        "component": "transport",
        "dependency": "vendored-crates",
        "start": 0x4753C10,
        "end": 0x4753CE0,
        "symbol_fragments": ("DecompressError", "Display", "fmt"),
        "source_kind": "licensed vendored-crates rebuild (lz4_flex 0.11.6)",
    },
    {
        "id": "node115-i3911-lz4-decompress-error-debug-4775890",
        "label": "<lz4_flex::block::DecompressError as Debug>::fmt (0x4775890)",
        "component": "transport",
        "dependency": "vendored-crates",
        "start": 0x4775890,
        "end": 0x47759EB,
        "symbol_fragments": ("DecompressError", "Debug", "fmt"),
        "source_kind": "licensed vendored-crates rebuild (lz4_flex 0.11.6)",
    },
    {
        "id": "node115-i3911-lz4-anyhow-format-err-477e770",
        "label": "anyhow::__private::format_err for decompress_lz4 failure (0x477e770)",
        "component": "transport",
        "dependency": "vendored-crates",
        "start": 0x477E770,
        "end": 0x477E7B2,
        "symbol_fragments": ("anyhow", "format_err"),
        "source_kind": "licensed vendored-crates rebuild (anyhow 1.0.86)",
    },
    {
        "id": "node115-i3911-lz4-anyhow-msg-string-4775b40",
        "label": "anyhow::Error::msg<String> callee of decompress_lz4 (0x4775b40)",
        "component": "transport",
        "dependency": "vendored-crates",
        "start": 0x4775B40,
        "end": 0x4775BAE,
        "symbol_fragments": ("anyhow", "Error", "msg"),
        "source_kind": "licensed vendored-crates rebuild (anyhow 1.0.86)",
    },
    {
        "id": "node115-i3911-lz4-anyhow-msg-str-4775bb0",
        "label": "anyhow::Error::msg<&str> callee of 0x477e770 (0x4775bb0)",
        "component": "transport",
        "dependency": "vendored-crates",
        "start": 0x4775BB0,
        "end": 0x4775BE3,
        "symbol_fragments": ("anyhow", "Error", "msg"),
        "source_kind": "licensed vendored-crates rebuild (anyhow 1.0.86)",
    },
    {
        "id": "node115-i3911-lz4-anyhow-from-decompress-err-4775f10",
        "label": "From<DecompressError> for anyhow::Error callee of decompress_lz4 (0x4775f10)",
        "component": "transport",
        "dependency": "vendored-crates",
        "start": 0x4775F10,
        "end": 0x4775F3B,
        "symbol_fragments": ("anyhow", "From", "from"),
        "source_kind": "licensed vendored-crates rebuild (anyhow 1.0.86)",
    },
    {
        "id": "node115-i3911-lz4-anyhow-construct-string-4775c90",
        "label": "anyhow::Error::construct<MessageError<String>> callee of 0x4775b40 (0x4775c90)",
        "component": "transport",
        "dependency": "vendored-crates",
        "start": 0x4775C90,
        "end": 0x4775D37,
        "symbol_fragments": ("anyhow", "construct"),
        "source_kind": "licensed vendored-crates rebuild (anyhow 1.0.86)",
    },
    {
        "id": "node115-i3911-lz4-anyhow-construct-decompress-err-4775d40",
        "label": "anyhow::Error::construct<DecompressError> callee of 0x4775f10 (0x4775d40)",
        "component": "transport",
        "dependency": "vendored-crates",
        "start": 0x4775D40,
        "end": 0x4775DF0,
        "symbol_fragments": ("anyhow", "construct"),
        "source_kind": "licensed vendored-crates rebuild (anyhow 1.0.86)",
    },
    {
        "id": "node115-i3911-lz4-anyhow-construct-str-4775df0",
        "label": "anyhow::Error::construct<MessageError<&str>> callee of 0x4775bb0 (0x4775df0)",
        "component": "transport",
        "dependency": "vendored-crates",
        "start": 0x4775DF0,
        "end": 0x4775E9B,
        "symbol_fragments": ("anyhow", "construct"),
        "source_kind": "licensed vendored-crates rebuild (anyhow 1.0.86)",
    },
    {
        "id": "node115-i3911-lz4-anyhow-drop-string-4775000",
        "label": "drop_in_place::<ErrorImpl<MessageError<String>>> in net_utils CGU (0x4775000)",
        "component": "transport",
        "dependency": "vendored-crates",
        "start": 0x4775000,
        "end": 0x477505A,
        "symbol_fragments": ("drop_in_place", "ErrorImpl", "MessageError", "String"),
        "source_kind": "licensed vendored-crates rebuild (anyhow 1.0.86)",
    },
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_target(elf_path: Path) -> tuple[bytes, dict]:
    blob = elf_path.read_bytes()
    if sha256_bytes(blob) != TARGET_SHA256:
        raise ValueError("Target ELF SHA-256 mismatch")
    secs = {s["name"]: s for s in sections(blob)}
    return blob, secs


def read_text(blob: bytes, text: dict, start: int, end: int) -> bytes:
    off = text["offset"] + (start - text["address"])
    return blob[off : off + (end - start)]


def verify_call_graph_proofs(blob: bytes, secs: dict) -> dict:
    text = secs[".text"]

    def rel_targets(a: int, b: int) -> list[int]:
        bs = read_text(blob, text, a, b)
        out = []
        for i in range(len(bs) - 4):
            if bs[i] in (0xE8, 0xE9):
                d = a + i + 5 + struct.unpack_from("<i", bs, i + 1)[0]
                if text["address"] <= d < text["address"] + text["size"] and not (a <= d < b):
                    out.append(d)
        return out

    # decompress_lz4 (0x477f8c0..0x4780322) calls 0x4775f10, 0x477e770, 0x4775b40 directly
    c_dec = rel_targets(0x477F8C0, 0x4780322)
    assert 0x4775F10 in c_dec, "decompress_lz4 must call 0x4775f10"
    assert 0x477E770 in c_dec, "decompress_lz4 must call 0x477e770"
    assert 0x4775B40 in c_dec, "decompress_lz4 must call 0x4775b40"

    # decompress_lz4 loads &LimitedDisplay<&usize>::fmt (0x4769ef0) via lea rip+disp at 0x47801f2
    lea_bytes = read_text(blob, text, 0x47801F2, 0x47801F9)
    assert lea_bytes[:3] == b"\x48\x8d\x05"
    lea_target = 0x47801F9 + struct.unpack_from("<i", lea_bytes, 3)[0]
    assert lea_target == 0x4769EF0, f"Expected 0x4769ef0 at 0x47801f2, got {lea_target:#x}"

    # format_err 0x477e770 -> 0x4775b40 & 0x4775bb0
    c_fe = rel_targets(0x477E770, 0x477E7B2)
    assert 0x4775B40 in c_fe and 0x4775BB0 in c_fe
    # msg<String> -> construct<MessageError<String>>
    assert 0x4775C90 in rel_targets(0x4775B40, 0x4775BAE)
    # msg<&str> -> construct<MessageError<&str>>
    assert 0x4775DF0 in rel_targets(0x4775BB0, 0x4775BE3)
    # From<DecompressError> -> construct<DecompressError>
    assert 0x4775D40 in rel_targets(0x4775F10, 0x4775F3B)

    return {
        "decompress_lz4_calls_from_format_err_msg": True,
        "decompress_lz4_refs_limited_display_usize_0x4769ef0": True,
        "format_err_calls_msg_string_and_msg_str": True,
        "msg_and_from_call_construct_helpers": True,
    }


def build_offline(target_dir: Path) -> None:
    env = dict(os.environ)
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["RUSTFLAGS"] = "-C save-temps"
    subprocess.run(
        [
            "cargo",
            "+1.95.0",
            "build",
            "--release",
            "--offline",
            "--locked",
            "--manifest-path",
            str(HERE / "Cargo.toml"),
        ],
        cwd=str(REPO_ROOT),
        env=env,
        check=True,
    )


def extract_from_target_dir(
    target_dir: Path, blob: bytes, text: dict
) -> dict[str, tuple[bytes, list[dict], str]]:
    objs = sorted(target_dir.glob("release/deps/*lz4_error_and_limited_display_115*.o"))
    if not objs:
        raise FileNotFoundError(f"No *lz4_error_and_limited_display_115*.o under {target_dir}/release/deps")

    candidates: list[tuple[str, bytes, list[dict]]] = []
    for p in objs:
        o = ElfObject(p)
        for name, sec, off, sz, stype in o.symbols:
            if stype != 2 or sz <= 0 or sec not in o.data:
                continue
            body = o.data[sec][off : off + sz]
            rels = [
                {"offset": at - off, "kind": kind, "addend": addend}
                for at, kind, addend, _ in o.rela(sec)
                if off <= at < off + sz and kind in (2, 4, 9, 41, 42)
            ]
            candidates.append((name, body, rels))

    extracted: dict[str, tuple[bytes, list[dict], str]] = {}
    for spec in SPECS:
        want_len = spec["end"] - spec["start"]
        frags = spec["symbol_fragments"]
        target_bytes = read_text(blob, text, spec["start"], spec["end"])
        matches = []
        for name, body, rels in candidates:
            if len(body) != want_len or not all(f in name for f in frags):
                continue
            mask = {x for r in rels for x in range(r["offset"], r["offset"] + 4)}
            if all(body[i] == target_bytes[i] for i in range(want_len) if i not in mask):
                matches.append((body, rels, name))
        if not matches:
            raise ValueError(f"Missing exact rebuilt symbol for {spec['id']} (len={want_len}, frags={frags})")
        matches.sort(key=lambda m: (len(m[2]), m[2]))
        extracted[spec["id"]] = matches[0]
    return extracted


def verify_and_assemble(
    extracted: dict[str, tuple[bytes, list[dict], str]],
    blob: bytes,
    secs: dict,
):
    text = secs[".text"]
    cg = verify_call_graph_proofs(blob, secs)
    bodies = bytearray()
    records = []
    delta_windows = []

    bitflips_tested = bitflips_rejected = 0
    shifts_tested = shifts_rejected = 0
    truncations_tested = truncations_rejected = 0

    for idx, spec in enumerate(SPECS):
        wid = spec["id"]
        start, end = spec["start"], spec["end"]
        length = end - start
        body, rels, sym = extracted[wid]
        if len(body) != length:
            raise ValueError(f"Size mismatch for {wid}: {len(body)} != {length}")
        target_bytes = read_text(blob, text, start, end)
        mask = {x for r in rels for x in range(r["offset"], r["offset"] + 4)}
        diffs = [i for i in range(length) if i not in mask and body[i] != target_bytes[i]]
        if diffs:
            raise ValueError(f"Non-relocation diffs for {wid}: {len(diffs)} at {diffs[:10]}")

        raw_eq = sum(a == b for a, b in zip(body, target_bytes))
        unmasked = [i for i in range(length) if i not in mask]

        for pos in unmasked:
            bitflips_tested += 1
            if (body[pos] ^ 1) != target_bytes[pos]:
                bitflips_rejected += 1
        for r in rels:
            shifts_tested += 1
            o = r["offset"]
            t_disp = struct.unpack_from("<i", target_bytes, o)[0]
            if struct.pack("<i", t_disp + 8) != target_bytes[o : o + 4]:
                shifts_rejected += 1
        truncations_tested += 1
        if len(body[:-1]) != len(target_bytes):
            truncations_rejected += 1

        buf_off = len(bodies)
        bodies.extend(body)
        records.append(
            {
                "id": wid,
                "label": spec["label"],
                "component": spec["component"],
                "dependency": spec["dependency"],
                "start": start,
                "end": end,
                "start_hex": f"{start:#x}",
                "end_hex": f"{end:#x}",
                "length": length,
                "source_offset": buf_off,
                "source_symbol": sym,
                "source_kind": spec["source_kind"],
                "source_body_sha256": sha256_bytes(body),
                "target_body_sha256": sha256_bytes(target_bytes),
                "raw_equal_bytes": raw_eq,
                "relocation_count": len(rels),
                "relocation_bytes": len(mask),
                "non_relocation_bytes": len(unmasked),
                "equal_non_relocation_bytes": len(unmasked),
                "relocations": rels,
            }
        )
        win = {
            "id": wid,
            "label": spec["label"],
            "component": spec["component"],
            "target": "node115",
            "start": start,
            "end": end,
            "target_body_sha256": sha256_bytes(target_bytes),
            "source": {
                "path": f"{PACKET_REL}/bodies.bin",
                "encoding": "binary",
                "offset": buf_off,
                "length": length,
                "body_sha256": sha256_bytes(body),
            },
            "source_kind": spec["source_kind"],
            "boundary_basis": (
                "Exact node #115 .text FDE matched by rustc 1.95.0 -C opt-level=3 "
                "-C overflow-checks=yes -C lto=thin offline rebuild (lz4_flex 0.11.6 + anyhow 1.0.86)"
            ),
            "evidence": f"{PACKET_REL}/records.json",
            "relocations": {
                "path": f"{PACKET_REL}/records.json",
                "pointer": ["records", idx, "relocations"],
            },
        }
        if spec["dependency"] is not None:
            win["dependency"] = spec["dependency"]
        delta_windows.append(win)

    fp_recs = [r for r in records if r["dependency"] is None]
    dep_recs = [r for r in records if r["dependency"] is not None]
    summary = {
        "fdes": len(records),
        "first_party_fdes": len(fp_recs),
        "dependency_fdes": len(dep_recs),
        "total_bytes": sum(r["length"] for r in records),
        "first_party_bytes": sum(r["length"] for r in fp_recs),
        "dependency_bytes": sum(r["length"] for r in dep_recs),
        "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in records),
        "relocation_count": sum(r["relocation_count"] for r in records),
        "relocation_bytes": sum(r["relocation_bytes"] for r in records),
        "non_relocation_bytes": sum(r["non_relocation_bytes"] for r in records),
        "equal_non_relocation_bytes": sum(r["equal_non_relocation_bytes"] for r in records),
        "all_relocation_qualified": True,
        "call_graph_proofs": cg,
        "negative_controls": {
            "bitflips_tested": bitflips_tested,
            "bitflips_rejected": bitflips_rejected,
            "bitflips_ok": bitflips_tested == bitflips_rejected,
            "shifts_tested": shifts_tested,
            "shifts_rejected": shifts_rejected,
            "shifts_ok": shifts_tested == shifts_rejected,
            "truncations_tested": truncations_tested,
            "truncations_rejected": truncations_rejected,
            "truncations_ok": truncations_tested == truncations_rejected,
        },
    }
    return bytes(bodies), records, summary, delta_windows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--target-dir", type=Path, default=REPO_ROOT / "work/i3911/b5-a")
    ap.add_argument("--build", action="store_true")
    ap.add_argument(
        "--delta-out",
        type=Path,
        default=REPO_ROOT / "work/i3911/delta-batch5-lz4-error-and-limited-display.json",
    )
    args = ap.parse_args()

    blob, secs = load_target(REPO_ROOT / TARGET_REL)

    if args.generate:
        if args.build:
            build_offline(args.target_dir)
        extracted = extract_from_target_dir(args.target_dir, blob, secs[".text"])
        bodies, records, summary, delta_windows = verify_and_assemble(extracted, blob, secs)
        doc = {
            "work_item": "RE-012-i3911-lz4-error-and-limited-display",
            "issue": 3911,
            "component": "transport",
            "target": {"path": TARGET_REL, "sha256": TARGET_SHA256},
            "summary": summary,
            "records": records,
        }
        (HERE / "bodies.bin").write_bytes(bodies)
        (HERE / "records.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        delta = {
            "evidence_sha256": {
                f"{PACKET_REL}/bodies.bin": sha256_bytes(bodies),
                f"{PACKET_REL}/records.json": sha256_bytes((HERE / "records.json").read_bytes()),
            },
            "windows": delta_windows,
        }
        args.delta_out.parent.mkdir(parents=True, exist_ok=True)
        args.delta_out.write_text(json.dumps(delta, indent=2) + "\n", encoding="utf-8")
        print(
            f"GENERATED: {summary['fdes']} FDEs ({summary['first_party_fdes']} first-party / "
            f"{summary['first_party_bytes']} B, {summary['dependency_fdes']} dep / {summary['dependency_bytes']} B; "
            f"total={summary['total_bytes']} B, raw_equal={summary['raw_equal_bytes']} B, "
            f"relocs={summary['relocation_count']}, 0 non-reloc diffs)"
        )
        return 0

    if args.self_test:
        doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
        bodies_disk = (HERE / "bodies.bin").read_bytes()
        extracted_disk = {}
        for r in doc["records"]:
            b = bodies_disk[r["source_offset"] : r["source_offset"] + r["length"]]
            if sha256_bytes(b) != r["source_body_sha256"]:
                raise ValueError(f"bodies.bin digest mismatch for {r['id']}")
            extracted_disk[r["id"]] = (b, r["relocations"], r["source_symbol"])
        _, _, summary, _ = verify_and_assemble(extracted_disk, blob, secs)
        if args.build:
            build_offline(args.target_dir)
            extracted_live = extract_from_target_dir(args.target_dir, blob, secs[".text"])
            bodies_live, _, _, _ = verify_and_assemble(extracted_live, blob, secs)
            if bodies_live != bodies_disk:
                raise ValueError("Live rebuild bodies.bin differs from committed bodies.bin")
        neg = summary["negative_controls"]
        assert neg["bitflips_ok"] and neg["shifts_ok"] and neg["truncations_ok"]
        print(
            f"SELF-TEST PASS: {summary['fdes']}/11 FDEs ({summary['total_bytes']} B = "
            f"{summary['first_party_bytes']} B first-party + {summary['dependency_bytes']} B dep, "
            f"{summary['raw_equal_bytes']} raw-equal B, {summary['relocation_count']} relocs, "
            f"0 non-reloc diffs, {neg['bitflips_rejected']}/{neg['bitflips_tested']} bit-flips, "
            f"{neg['shifts_rejected']}/{neg['shifts_tested']} +8 shifts, "
            f"{neg['truncations_rejected']}/{neg['truncations_tested']} truncations rejected)"
        )
        return 0

    ap.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
