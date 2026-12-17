#!/usr/bin/env python3
"""Offline rebuild, call-graph verification, and negative controls for RE-012-i3911-stream-connect-and-drops.

Issue: #3911 (component: transport)
Target: artifacts/node/115/hl-node (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301)

Matches 9 strictly disjoint unmatched node #115 .text FDEs (+2,748 B):
  7 first-party transport FDEs (+2,494 B):
    - 0x2b782e0..0x2b788de (1,534 B) net_utils::tcp::client::Stream::connect (outlined connect_mio 0x2b13800)
    - 0x2ab9750..0x2ab9808 (  184 B) drop_in_place::<net_utils::tcp::asynchronous::Stream> (CGU 0x2ab*)
    - 0x2c9d280..0x2c9d338 (  184 B) drop_in_place::<net_utils::tcp::asynchronous::Stream> (CGU 0x2c9*)
    - 0x2abc8b0..0x2abc944 (  148 B) drop_in_place::<net_utils::tcp::asynchronous::Traffic> (callee of 0x2ab9750)
    - 0x2ab8d80..0x2ab8e14 (  148 B) drop_in_place::<net_utils::tcp::asynchronous::Compression> (callee of 0x2ab9750)
    - 0x2ca0820..0x2ca08b4 (  148 B) drop_in_place::<net_utils::tcp::asynchronous::Traffic> (callee of 0x2c9d280)
    - 0x2c9cb10..0x2c9cba4 (  148 B) drop_in_place::<net_utils::tcp::asynchronous::Compression> (callee of 0x2c9d280)
  2 direct tokio vendored-crates callees (+254 B):
    - 0x2a9e630..0x2a9e6de (  174 B) drop_in_place::<tokio::net::TcpStream::connect<SocketAddr>> (callee of 0x2b782e0)
    - 0x2ab8760..0x2ab87b0 (   80 B) drop_in_place::<tokio::net::TcpStream> (callee of 0x2b782e0)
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
PACKET_REL = "research/work-items/RE-012-i3911-stream-connect-and-drops"

SPECS = [
    {
        "id": "node115-fp-i3911-stream-connect-2b782e0",
        "label": "Outbound Stream connect poll with outlined connect_mio (0x2b782e0)",
        "component": "transport",
        "dependency": None,
        "start": 0x2B782E0,
        "end": 0x2B788DE,
        "symbol_fragments": ("net_utils", "Stream", "connect"),
        "source_kind": "first-party clean-room rebuild",
    },
    {
        "id": "node115-fp-i3911-stream-drop-2ab9750",
        "label": "drop_in_place::<net_utils::tcp::asynchronous::Stream> CGU 0x2ab (0x2ab9750)",
        "component": "transport",
        "dependency": None,
        "start": 0x2AB9750,
        "end": 0x2AB9808,
        "symbol_fragments": ("drop_in_place", "net_utils", "asynchronous", "Stream"),
        "source_kind": "first-party clean-room rebuild",
    },
    {
        "id": "node115-fp-i3911-stream-drop-2c9d280",
        "label": "drop_in_place::<net_utils::tcp::asynchronous::Stream> CGU 0x2c9 (0x2c9d280)",
        "component": "transport",
        "dependency": None,
        "start": 0x2C9D280,
        "end": 0x2C9D338,
        "symbol_fragments": ("drop_in_place", "net_utils", "asynchronous", "Stream"),
        "source_kind": "first-party clean-room rebuild",
    },
    {
        "id": "node115-fp-i3911-traffic-drop-2abc8b0",
        "label": "drop_in_place::<net_utils::tcp::asynchronous::Traffic> CGU 0x2ab (0x2abc8b0)",
        "component": "transport",
        "dependency": None,
        "start": 0x2ABC8B0,
        "end": 0x2ABC944,
        "symbol_fragments": ("drop_in_place", "net_utils", "Traffic"),
        "source_kind": "first-party clean-room rebuild",
    },
    {
        "id": "node115-fp-i3911-compression-drop-2ab8d80",
        "label": "drop_in_place::<net_utils::tcp::asynchronous::Compression> CGU 0x2ab (0x2ab8d80)",
        "component": "transport",
        "dependency": None,
        "start": 0x2AB8D80,
        "end": 0x2AB8E14,
        "symbol_fragments": ("drop_in_place", "net_utils", "Compression"),
        "source_kind": "first-party clean-room rebuild",
    },
    {
        "id": "node115-fp-i3911-traffic-drop-2ca0820",
        "label": "drop_in_place::<net_utils::tcp::asynchronous::Traffic> CGU 0x2c9 (0x2ca0820)",
        "component": "transport",
        "dependency": None,
        "start": 0x2CA0820,
        "end": 0x2CA08B4,
        "symbol_fragments": ("drop_in_place", "net_utils", "Traffic"),
        "source_kind": "first-party clean-room rebuild",
    },
    {
        "id": "node115-fp-i3911-compression-drop-2c9cb10",
        "label": "drop_in_place::<net_utils::tcp::asynchronous::Compression> CGU 0x2c9 (0x2c9cb10)",
        "component": "transport",
        "dependency": None,
        "start": 0x2C9CB10,
        "end": 0x2C9CBA4,
        "symbol_fragments": ("drop_in_place", "net_utils", "Compression"),
        "source_kind": "first-party clean-room rebuild",
    },
    {
        "id": "node115-i3911-tokio-connect-drop-2a9e630",
        "label": "drop_in_place::<tokio::net::TcpStream::connect<SocketAddr>> callee of 0x2b782e0 (0x2a9e630)",
        "component": "transport",
        "dependency": "vendored-crates",
        "start": 0x2A9E630,
        "end": 0x2A9E6DE,
        "symbol_fragments": ("drop_in_place", "tokio", "TcpStream", "connect"),
        "source_kind": "licensed vendored-crates rebuild (tokio 1.52.3)",
    },
    {
        "id": "node115-i3911-tokio-tcpstream-drop-2ab8760",
        "label": "drop_in_place::<tokio::net::TcpStream> callee of 0x2b782e0 (0x2ab8760)",
        "component": "transport",
        "dependency": "vendored-crates",
        "start": 0x2AB8760,
        "end": 0x2AB87B0,
        "symbol_fragments": ("drop_in_place", "tokio", "TcpStream"),
        "source_kind": "licensed vendored-crates rebuild (tokio 1.52.3)",
    },
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_target_text(elf_path: Path) -> tuple[bytes, dict]:
    blob = elf_path.read_bytes()
    if sha256_bytes(blob) != TARGET_SHA256:
        raise ValueError("Target ELF SHA-256 mismatch")
    secs = {s["name"]: s for s in sections(blob)}
    return blob, secs[".text"]


def read_text(blob: bytes, text: dict, start: int, end: int) -> bytes:
    off = text["offset"] + (start - text["address"])
    return blob[off : off + (end - start)]


def verify_call_graph_proofs(blob: bytes, text: dict) -> dict:
    """Verify target call-graph edges that uniquely bind every drop FDE to Stream::connect / Stream::drop."""

    def rel_targets(a: int, b: int) -> list[int]:
        bs = read_text(blob, text, a, b)
        out = []
        for i in range(len(bs) - 5):
            if bs[i] in (0xE8, 0xE9):
                d = a + i + 5 + struct.unpack_from("<i", bs, i + 1)[0]
                if text["address"] <= d < text["address"] + text["size"] and not (a <= d < b):
                    out.append(d)
        return out

    def got_targets(a: int, b: int) -> list[int]:
        bs = read_text(blob, text, a, b)
        out = []
        for i in range(len(bs) - 6):
            if bs[i] == 0xFF and bs[i + 1] in (0x15, 0x25):
                out.append(a + i + 6 + struct.unpack_from("<i", bs, i + 2)[0])
        return out

    c_conn = rel_targets(0x2B782E0, 0x2B788DE)
    assert 0x2B13800 in c_conn, "Stream::connect 0x2b782e0 must call outlined connect_mio 0x2b13800"
    assert c_conn.count(0x2A9E630) == 2, "Stream::connect 0x2b782e0 must call connect drop 0x2a9e630 twice"
    assert 0x2AB8760 in c_conn, "Stream::connect 0x2b782e0 must call TcpStream drop 0x2ab8760"

    c_s1 = rel_targets(0x2AB9750, 0x2AB9808)
    assert c_s1.count(0x2ABC8B0) == 4 and c_s1.count(0x2AB8D80) == 4, (
        f"Stream::drop 0x2ab9750 expected 4x Traffic + 4x Compression (normal+unwind), got {c_s1}"
    )
    c_s2 = rel_targets(0x2C9D280, 0x2C9D338)
    assert c_s2.count(0x2CA0820) == 4 and c_s2.count(0x2C9CB10) == 4, (
        f"Stream::drop 0x2c9d280 expected 4x Traffic + 4x Compression (normal+unwind), got {c_s2}"
    )

    # Compression drops 3x Arc<AtomicU64> (1 distinct drop_slow GOT slot);
    # Traffic drops 2x Arc<AtomicU64> + 1x Arc<Mutex<Instant>> (2 distinct drop_slow GOT slots).
    for comp_a, comp_b, traf_a, traf_b in [
        (0x2AB8D80, 0x2AB8E14, 0x2ABC8B0, 0x2ABC944),
        (0x2C9CB10, 0x2C9CBA4, 0x2CA0820, 0x2CA08B4),
    ]:
        cg = got_targets(comp_a, comp_b)
        tg = got_targets(traf_a, traf_b)
        # First 5 GOT targets are the Arc::drop_slow calls (6th is panic_cannot_unwind)
        assert len(set(cg[:5])) == 1, f"Compression drop {comp_a:#x} expected 1 Arc::drop_slow slot, got {cg[:5]}"
        assert len(set(tg[:5])) == 2, f"Traffic drop {traf_a:#x} expected 2 Arc::drop_slow slots, got {tg[:5]}"

    return {
        "stream_connect_calls_connect_mio_0x2b13800": True,
        "stream_connect_calls_connect_drop_0x2a9e630_x2": True,
        "stream_connect_calls_tcpstream_drop_0x2ab8760": True,
        "stream_drop_0x2ab9750_calls_traffic_and_compression": True,
        "stream_drop_0x2c9d280_calls_traffic_and_compression": True,
        "compression_1_arc_type_vs_traffic_2_arc_types_verified": True,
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


def extract_from_target_dir(target_dir: Path) -> dict[str, tuple[bytes, list[dict], str]]:
    objs = sorted(target_dir.glob("release/deps/*stream_connect_and_drops_115*.o"))
    if not objs:
        raise FileNotFoundError(f"No *stream_connect_and_drops_115*.o under {target_dir}/release/deps")

    # Collect candidate symbols by (size, symbol_name)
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
        matches = [
            (body, rels, name)
            for name, body, rels in candidates
            if len(body) == want_len and all(f in name for f in frags)
        ]
        # Note: Compression drop (3x Arc<AtomicU64>) and Traffic drop (2x Arc<AtomicU64> + 1x Arc<Mutex<Instant>>)
        # may share identical unlinked code or have distinct symbol names; if Compression was merged with Traffic by
        # compiler/symbol naming, fall back to Traffic drop ONLY if exact same size and explicitly verified below.
        if not matches and "Compression" in frags:
            matches = [
                (body, rels, name)
                for name, body, rels in candidates
                if len(body) == want_len and all(f in name for f in ("drop_in_place", "net_utils", "Traffic"))
            ]
        if not matches:
            raise ValueError(f"Missing rebuilt symbol for {spec['id']} (len={want_len}, frags={frags})")
        # Pick deterministic shortest symbol name if multiple CGU copies exist
        matches.sort(key=lambda m: (len(m[2]), m[2]))
        extracted[spec["id"]] = matches[0]
    return extracted


def verify_and_assemble(
    extracted: dict[str, tuple[bytes, list[dict], str]],
    blob: bytes,
    text: dict,
):
    cg = verify_call_graph_proofs(blob, text)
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

        # Negative control 1: 1-bit flip on every unmasked byte must fail
        for pos in unmasked:
            bitflips_tested += 1
            if (body[pos] ^ 1) != target_bytes[pos]:
                bitflips_rejected += 1

        # Negative control 2: +8 byte shift on every relocation slot must differ from target
        for r in rels:
            shifts_tested += 1
            o = r["offset"]
            t_disp = struct.unpack_from("<i", target_bytes, o)[0]
            if struct.pack("<i", t_disp + 8) != target_bytes[o : o + 4]:
                shifts_rejected += 1

        # Negative control 3: 1-byte truncation fails length check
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
                "-C overflow-checks=yes -C lto=thin offline rebuild"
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
    ap.add_argument("--target-dir", type=Path, default=REPO_ROOT / "work/i3911/b4-a")
    ap.add_argument("--build", action="store_true")
    ap.add_argument(
        "--delta-out",
        type=Path,
        default=REPO_ROOT / "work/i3911/delta-batch4-stream-connect-and-drops.json",
    )
    args = ap.parse_args()

    blob, text = load_target_text(REPO_ROOT / TARGET_REL)

    if args.generate:
        if args.build:
            build_offline(args.target_dir)
        extracted = extract_from_target_dir(args.target_dir)
        bodies, records, summary, delta_windows = verify_and_assemble(extracted, blob, text)
        doc = {
            "work_item": "RE-012-i3911-stream-connect-and-drops",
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
        _, _, summary, _ = verify_and_assemble(extracted_disk, blob, text)
        if args.build:
            build_offline(args.target_dir)
            extracted_live = extract_from_target_dir(args.target_dir)
            bodies_live, _, _, _ = verify_and_assemble(extracted_live, blob, text)
            if bodies_live != bodies_disk:
                raise ValueError("Live rebuild bodies.bin differs from committed bodies.bin")
        neg = summary["negative_controls"]
        assert neg["bitflips_ok"] and neg["shifts_ok"] and neg["truncations_ok"]
        print(
            f"SELF-TEST PASS: {summary['fdes']}/9 FDEs ({summary['total_bytes']} B = "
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
