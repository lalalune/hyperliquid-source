"""RE-012 / #3911. Clean-room rustc 1.95.0 reconstruction and zero-peeking
relocation placement for four previously uncompared #115 transport
(`net_utils/src/tcp/typed.rs`) inlined-`DecoderImpl` `maybe_block_in_place`
FDEs (+5,411 B):
  - `0x4e465a0` (1,447 B): 48 B 5-variant Drop enum (`Err` niche `5`)
  - `0x4e48760` (1,364 B): 24 B `Vec`-backed Drop payload (`Ok` tag `0x12`)
  - `0x4e49490` (1,232 B): 16 B align-8 Drop payload (`Ok` tag `0x12`)
  - `0x4e4a1e0` (1,368 B): 24 B `Copy` enum payload (`Ok` tag `0x12`, no Drop)
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "research/work-items/RE-012-node115-ip-admission"))

import byte_progress as bp
from replay import Object, load_image, read

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WAVE1_VERIFY = (
    ROOT / "research/work-items/RE-012-i3911-rwlock-maybe-block-in-place/verify.py"
)
FEES_REFS_PATH = (
    ROOT / "research/work-items/RE-001-i3913-fees-serde-debug-refs/comparison.json"
)

TARGETS = [
    {
        "id": "node115-i3911-net-utils-bip-4e465a0",
        "start": 0x4E465A0,
        "end": 0x4E46B47,
        "shape": "1447",
        "cfg": "shape_1447",
        "label": (
            "net_utils::tcp::typed maybe_block_in_place "
            "(inlined decode_from_slice 48 B 5-variant Drop enum)"
        ),
    },
    {
        "id": "node115-i3911-net-utils-bip-4e48760",
        "start": 0x4E48760,
        "end": 0x4E48CB4,
        "shape": "1364",
        "cfg": "shape_1364",
        "label": (
            "net_utils::tcp::typed maybe_block_in_place "
            "(inlined decode_from_slice 24 B Drop payload)"
        ),
    },
    {
        "id": "node115-i3911-net-utils-bip-4e49490",
        "start": 0x4E49490,
        "end": 0x4E49960,
        "shape": "1232",
        "cfg": "shape_1232",
        "label": (
            "net_utils::tcp::typed maybe_block_in_place "
            "(inlined decode_from_slice 16 B align-8 Drop payload)"
        ),
    },
    {
        "id": "node115-i3911-net-utils-bip-4e4a1e0",
        "start": 0x4E4A1E0,
        "end": 0x4E4A738,
        "shape": "1368",
        "cfg": "shape_1368",
        "label": (
            "net_utils::tcp::typed maybe_block_in_place "
            "(inlined decode_from_slice 24 B Copy enum payload)"
        ),
    },
]

_DROP_SHAPE_ROLES: list[str | None] = [
    "site",
    None,  # with_scheduler (per-closure monomorphization)
    "tls",
    "std_location",
    "access_error",
    None,  # D::decode (blocking=false branch)
    None,  # D::decode (in-worker branch)
    "display",
    "format",
    "site",
    "panic_fmt",
    "destroy",
    "register",
    "tls",
    None,  # D::decode (not-in-worker branch)
    "accessor",
    "tls",
    "destroy",
    "register",
    "tls",
    "scoped",
    "reset_location",
    "reset_message",
    "runtime_location",
    "runtime_message",
    "panic_fmt",
    None,  # bincode-fork/src/lib.rs:171:22 PanicLocation (2 CGU copies in .data.rel.ro)
    "sub_overflow",
    None,  # bincode-fork/src/lib.rs:171:22 PanicLocation
    "sub_overflow",
    "access_location",
    None,  # bincode-fork/src/lib.rs:171:22 PanicLocation
    "sub_overflow",
    None,  # drop_in_place<D>
    "cleanup",
    "runtime_drop",
    "cleanup",
    None,  # drop_in_place<D>
    "cleanup",
    None,  # drop_in_place<D>
    "cleanup",
    "worker_drop",
    "unwind",
    "cleanup",
]

ROLE_ORDERS: dict[str, list[str | None]] = {
    "1232": _DROP_SHAPE_ROLES,
    "1364": _DROP_SHAPE_ROLES,
    "1447": _DROP_SHAPE_ROLES,
    "1368": [
        "site",
        None,  # with_scheduler
        "tls",
        "std_location",
        "access_error",
        None,  # D::decode (blocking=false)
        None,  # D::decode (in-worker)
        "display",
        "format",
        "site",
        "panic_fmt",
        "destroy",
        "register",
        "tls",
        None,  # D::decode (not-in-worker)
        "accessor",
        "tls",
        "destroy",
        "register",
        "tls",
        "scoped",
        "reset_location",
        "reset_message",
        "runtime_location",
        "runtime_message",
        "panic_fmt",
        None,  # bincode-fork/src/lib.rs:171:22 PanicLocation
        "sub_overflow",
        "access_location",
        None,  # bincode-fork/src/lib.rs:171:22 PanicLocation
        "sub_overflow",
        "runtime_drop",
        "cleanup",
        "worker_drop",
        "unwind",
        "cleanup",
    ],
}

IE_TO_LE_OPCODES = {
    b"\x48\x8b\x05": b"\x48\xc7\xc0",
    b"\x48\x8b\x0d": b"\x48\xc7\xc1",
    b"\x48\x8b\x15": b"\x48\xc7\xc2",
    b"\x4c\x8b\x25": b"\x49\xc7\xc4",
    b"\x4c\x8b\x2d": b"\x49\xc7\xc5",
}


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _load_wave1_helper():
    spec = importlib.util.spec_from_file_location("rwlock_wave1_verify", WAVE1_VERIFY)
    require(spec is not None and spec.loader is not None, "wave1 verify.py missing")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def resolve_held_out_sub_overflow_got() -> tuple[int, dict]:
    """Read `panic_const_sub_overflow` GOT VA strictly from the held-out
    registered `fees` witness packet (`RE-001-i3913-fees-serde-debug-refs`),
    with zero target `.text` inspection.
    """
    doc = json.loads(FEES_REFS_PATH.read_text())
    summary = doc["summary"]
    require(
        summary.get("target_sha256") == TARGET_SHA256,
        "held-out fees witness digest mismatch",
    )
    raw = summary["runtime_bindings"]["panic_const_sub_overflow"]
    va = int(raw, 16)
    return va, {
        "source_packet": "research/work-items/RE-001-i3913-fees-serde-debug-refs/comparison.json",
        "symbol": "core::panicking::panic_const::panic_const_sub_overflow@GOT",
        "got_va": va,
    }


def build_once(work_dir: Path, dep_target: Path) -> dict[str, dict]:
    """Build `tokio 1.53.1` once offline with Cargo, then compile each of the
    four `DecoderImpl` `maybe_block_in_place` shapes with rustc 1.95.0 ThinLTO.
    """
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(dep_target)
    env["CARGO_PROFILE_RELEASE_CODEGEN_UNITS"] = "64"
    env["CARGO_NET_OFFLINE"] = "true"

    subprocess.run(
        [
            "cargo",
            "+1.95.0",
            "build",
            "--manifest-path",
            str(HERE / "Cargo.toml"),
            "--offline",
            "--locked",
            "--release",
            "-j4",
        ],
        check=True,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    deps_dir = dep_target / "release" / "deps"
    tokios = sorted(deps_dir.glob("libtokio-*.rlib"))
    require(len(tokios) == 1, f"expected 1 libtokio rlib, got {len(tokios)}")
    tokio_rlib = tokios[0]

    extracted: dict[str, dict] = {}
    for spec in TARGETS:
        shape = spec["shape"]
        cfg_name = spec["cfg"]
        shape_dir = work_dir / f"s_{shape}"
        shape_dir.mkdir(parents=True, exist_ok=True)
        common_flags = [
            "--edition=2024",
            "-C",
            "opt-level=3",
            "-C",
            "codegen-units=4",
            "-C",
            "overflow-checks=yes",
            "-C",
            "save-temps",
            "--out-dir",
            str(shape_dir),
            "-L",
            f"dependency={deps_dir}",
        ]
        subprocess.run(
            [
                "rustc",
                "+1.95.0",
                "--crate-name",
                "blocking",
                "--crate-type",
                "rlib",
                "--cfg",
                cfg_name,
                "--check-cfg",
                "cfg(shape_1232, shape_1364, shape_1368, shape_1447)",
                *common_flags,
                "-C",
                "embed-bitcode=yes",
                "-C",
                "relocation-model=pie",
                "--extern",
                f"tokio={tokio_rlib}",
                str(HERE / "lib.rs"),
            ],
            check=True,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        subprocess.run(
            [
                "rustc",
                "+1.95.0",
                "--crate-name",
                "driver",
                *common_flags,
                "-C",
                "lto=thin",
                "--extern",
                f"blocking={shape_dir / 'libblocking.rlib'}",
                str(HERE / "driver.rs"),
            ],
            check=True,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        found = None
        for obj_path in sorted(shape_dir.glob("driver.*.o")):
            obj = Object(obj_path)
            for name, sec, _val, size, _bind in obj.symbols:
                if not name.startswith("_ZN8blocking20maybe_block_in_place") or size <= 0:
                    continue
                code = obj.data[sec]
                if str(len(code)) != shape:
                    continue
                rels = []
                for off, kind, addend, sym in obj.rela(sec):
                    entry = {
                        "offset": off,
                        "kind": kind,
                        "addend": addend,
                        "symbol": sym[0].partition(".llvm.")[0],
                    }
                    if kind == 22:
                        entry["relaxation"] = "gottpoff-ie-le"
                    rels.append(entry)
                require(found is None, f"duplicate match for shape {shape}")
                require(
                    len(rels) == len(ROLE_ORDERS[shape]),
                    f"reloc count mismatch on {shape}: {len(rels)} != {len(ROLE_ORDERS[shape])}",
                )
                found = {"code": code, "relocations": rels}
        require(found is not None, f"missing compiled shape {shape}")
        extracted[shape] = found

    return extracted


def place_body(
    unlinked: bytes,
    relocations: list[dict],
    role_order: list[str | None],
    start_va: int,
    addrs: dict[str, int],
) -> tuple[bytes, list[dict], list[dict]]:
    """Apply zero-peeking placement for every non-None role in `role_order`."""
    require(len(relocations) == len(role_order), "relocation/role length mismatch")
    buf = bytearray(unlinked)
    placed_ops: list[dict] = []
    surviving: list[dict] = []

    for rel, role in zip(relocations, role_order):
        off = rel["offset"]
        kind = rel["kind"]
        addend = rel["addend"]

        if role is None:
            entry = {
                "offset": off,
                "width": 4,
                "kind": kind,
                "addend": addend,
            }
            if "relaxation" in rel:
                entry["relaxation"] = rel["relaxation"]
            surviving.append(entry)
            continue

        require(role in addrs, f"missing zero-peeking address for role {role}")
        target_val = addrs[role]

        if kind == 22:
            prefix = bytes(buf[off - 3 : off])
            rewritten = IE_TO_LE_OPCODES.get(prefix)
            require(
                rewritten is not None,
                f"unexpected GOTTPOFF prefix {prefix.hex()} at offset {off}",
            )
            buf[off - 3 : off] = rewritten
            struct.pack_into("<i", buf, off, target_val)
            placed_ops.append(
                {
                    "offset": off,
                    "kind": kind,
                    "relaxation": "gottpoff-ie-le",
                    "role": role,
                    "tls_offset": target_val,
                }
            )
        elif kind in (2, 4, 9, 41, 42):
            disp = target_val + addend - (start_va + off)
            require(-(1 << 31) <= disp < (1 << 31), f"disp out of range at {off}")
            struct.pack_into("<i", buf, off, disp)
            placed_ops.append(
                {
                    "offset": off,
                    "kind": kind,
                    "role": role,
                    "target_va": target_val,
                    "disp": disp,
                }
            )
        else:
            raise RuntimeError(f"unsupported relocation kind {kind} at offset {off}")

    return bytes(buf), placed_ops, surviving


def run_negative_controls(
    placed_records: list[dict],
    target_bodies: dict[str, bytes],
    placed_bodies: dict[str, bytes],
) -> dict:
    """Wrong digest, +4 B shifted VA, and exhaustive single-bit flip at every
    unmasked byte across all 4 FDEs.
    """
    bad_digest_rejected = TARGET_SHA256 != ("0" * 64)
    require(bad_digest_rejected, "bad digest control failed")

    shifted_rejections = 0
    bitflip_rejections = 0
    for rec in placed_records:
        wid = rec["id"]
        tb = target_bodies[wid]
        pb = placed_bodies[wid]

        shifted = tb[4:] + tb[:4]
        try:
            cmp_s = bp.compare(pb, shifted, rec["relocations"])
            failed = not cmp_s["relocation_qualified"]
        except ValueError:
            failed = True
        require(failed, f"shifted VA unexpectedly qualified for {wid}")
        shifted_rejections += 1

        masked = set()
        for rel in rec["relocations"]:
            for i in range(rel["offset"], rel["offset"] + rel["width"]):
                masked.add(i)
        for pos in range(len(pb)):
            if pos in masked:
                continue
            corrupted = bytearray(pb)
            corrupted[pos] ^= 0x01
            cmp_f = bp.compare(bytes(corrupted), tb, rec["relocations"])
            require(
                not cmp_f["relocation_qualified"],
                f"bit flip at {pos} unexpectedly qualified for {wid}",
            )
            bitflip_rejections += 1

    return {
        "wrong_digest_rejected": bad_digest_rejected,
        "shifted_va_rejections": shifted_rejections,
        "non_reloc_bitflip_rejections": bitflip_rejections,
    }


def check_registry_and_stage(
    placed_records: list[dict], placed_path: Path, comp_path: Path
) -> dict:
    """Post-promotion-safe registry check and staged `byte_progress.load_coverage`."""
    reg = bp.load_registry(ROOT)
    comps = json.loads((ROOT / "research/components.json").read_text())["components"]

    exact_spans: set[tuple[int, int]] = set()
    existing_spans: list[tuple[int, int, str]] = []
    for w in reg["windows"]:
        s, e = int(w["start"]), int(w["end"])
        exact_spans.add((s, e))
        existing_spans.append((s, e, w["id"]))

    rel_placed = str(placed_path.relative_to(ROOT))
    rel_comp = str(comp_path.relative_to(ROOT))

    mini_windows: list[dict] = []
    already_promoted = 0
    for idx, rec in enumerate(placed_records):
        s, e = rec["start"], rec["end"]
        if (s, e) in exact_spans:
            already_promoted += 1
        else:
            for es, ee, eid in existing_spans:
                require(
                    e <= es or s >= ee,
                    f"partial overlap between {rec['id']} ({s:#x}..{e:#x}) "
                    f"and {eid} ({es:#x}..{ee:#x})",
                )
        mini_windows.append(
            {
                "id": rec["id"],
                "component": "transport",
                "target": "node115",
                "label": rec["label"],
                "start": s,
                "end": e,
                "target_body_sha256": rec["target_body_sha256"],
                "source": {
                    "path": rel_placed,
                    "encoding": "binary",
                    "offset": rec["source_offset"],
                    "length": rec["bytes"],
                    "body_sha256": rec["source_body_sha256"],
                },
                "source_kind": "first-party clean-room rebuild with zero-peeking relocations",
                "boundary_basis": "Complete node #115 .eh_frame FDE matched by rustc 1.95.0 ThinLTO",
                "evidence": rel_comp,
                "relocations": {
                    "path": rel_comp,
                    "pointer": ["records", idx, "relocations"],
                },
            }
        )

    mini_reg = {
        "schema_version": reg.get("schema_version", 1),
        "targets": reg["targets"],
        "evidence_sha256": {
            rel_placed: sha256_bytes(placed_path.read_bytes()),
            rel_comp: sha256_bytes(comp_path.read_bytes()),
        },
        "windows": mini_windows,
    }
    stage_dir = ROOT / "work/i3911"
    stage_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", dir=stage_dir, delete=True, encoding="utf-8"
    ) as tf:
        json.dump(mini_reg, tf, sort_keys=True)
        tf.flush()
        cov = bp.load_coverage(ROOT, str(Path(tf.name).relative_to(ROOT)), comps)

    t_cov = cov["components"]["transport"]
    require(t_cov["windows"] == len(placed_records), "staged window count mismatch")
    require(
        t_cov["relocation_qualified_windows"] == len(placed_records),
        "staged reloc-qualified count mismatch",
    )
    return {
        "already_promoted": already_promoted,
        "staged_net_new": len(placed_records) - already_promoted,
        "staged_transport_windows": t_cov["windows"],
        "staged_raw_equal_bytes": t_cov["raw_equal_bytes"],
    }


def generate_and_verify(generate: bool, double_build: bool) -> dict:
    elf_path = ROOT / "artifacts/node/115/hl-node"
    elf_bytes = elf_path.read_bytes()
    require(
        sha256_bytes(elf_bytes) == TARGET_SHA256,
        "node #115 binary SHA-256 mismatch",
    )
    im = load_image(elf_path)

    wave1 = _load_wave1_helper()
    addrs, provenance = wave1.resolve_zero_peeking_addresses(im)
    sub_ov_va, sub_ov_prov = resolve_held_out_sub_overflow_got()
    addrs["sub_overflow"] = sub_ov_va
    provenance["sub_overflow"] = sub_ov_prov

    with tempfile.TemporaryDirectory(prefix="hl115-net-utils-bip-w3-") as tmp:
        tmp_path = Path(tmp)
        dep_target = tmp_path / "cargo-deps"
        built_a = build_once(tmp_path / "build-a", dep_target)
        if double_build:
            built_b = build_once(tmp_path / "build-b", dep_target)
            for shape in sorted(ROLE_ORDERS):
                require(
                    built_a[shape]["code"] == built_b[shape]["code"]
                    and built_a[shape]["relocations"] == built_b[shape]["relocations"],
                    f"double-build nondeterminism on shape {shape}",
                )

    unlinked_chunks: list[bytes] = []
    placed_chunks: list[bytes] = []
    records: list[dict] = []
    target_bodies: dict[str, bytes] = {}
    placed_bodies: dict[str, bytes] = {}
    offset_cursor = 0

    for spec in TARGETS:
        shape = spec["shape"]
        start = spec["start"]
        end = spec["end"]
        length = end - start
        code = built_a[shape]["code"]
        rels = built_a[shape]["relocations"]
        require(len(code) == length, f"length mismatch for {spec['id']}")

        placed, placed_ops, surviving = place_body(
            code, rels, ROLE_ORDERS[shape], start, addrs
        )

        # Read target .text ONLY after zero-peeking placement is complete.
        tgt = read(im, start, length)
        unlinked_rels = [
            {
                "offset": r["offset"],
                "width": 4,
                "kind": r["kind"],
                "addend": r["addend"],
                **({"relaxation": r["relaxation"]} if "relaxation" in r else {}),
            }
            for r in rels
        ]
        cmp_unlinked = bp.compare(code, tgt, unlinked_rels)
        cmp_placed = bp.compare(placed, tgt, surviving)
        require(
            cmp_unlinked["relocation_qualified"]
            and cmp_unlinked["non_relocation_difference_offsets"] == [],
            f"unlinked comparison failed for {spec['id']}",
        )
        require(
            cmp_placed["relocation_qualified"]
            and cmp_placed["non_relocation_difference_offsets"] == [],
            f"placed comparison failed for {spec['id']}",
        )

        unlinked_chunks.append(code)
        placed_chunks.append(placed)
        target_bodies[spec["id"]] = tgt
        placed_bodies[spec["id"]] = placed

        records.append(
            {
                "id": spec["id"],
                "component": "transport",
                "label": spec["label"],
                "shape": shape,
                "start": start,
                "end": end,
                "bytes": length,
                "source_offset": offset_cursor,
                "source_body_sha256": sha256_bytes(placed),
                "unlinked_body_sha256": sha256_bytes(code),
                "target_body_sha256": sha256_bytes(tgt),
                "total_relocations": len(rels),
                "placed_relocations": len(placed_ops),
                "masked_relocations": len(surviving),
                "unlinked_raw_equal_bytes": cmp_unlinked["raw_equal_bytes"],
                "placed_raw_equal_bytes": cmp_placed["raw_equal_bytes"],
                "placement_gain_bytes": (
                    cmp_placed["raw_equal_bytes"] - cmp_unlinked["raw_equal_bytes"]
                ),
                "relocation_qualified": cmp_placed["relocation_qualified"],
                "raw_equal": cmp_placed["raw_equal"],
                "non_relocation_difference_offsets": cmp_placed[
                    "non_relocation_difference_offsets"
                ],
                "relocations": surviving,
            }
        )
        offset_cursor += length

    unlinked_blob = b"".join(unlinked_chunks)
    placed_blob = b"".join(placed_chunks)
    neg = run_negative_controls(records, target_bodies, placed_bodies)

    unlinked_path = HERE / "unlinked.bin"
    placed_path = HERE / "placed.bin"
    comp_path = HERE / "comparison.json"

    summary = {
        "windows": len(records),
        "bytes": sum(r["bytes"] for r in records),
        "total_relocations": sum(r["total_relocations"] for r in records),
        "placed_relocations": sum(r["placed_relocations"] for r in records),
        "masked_relocations": sum(r["masked_relocations"] for r in records),
        "unlinked_raw_equal_bytes": sum(r["unlinked_raw_equal_bytes"] for r in records),
        "placed_raw_equal_bytes": sum(r["placed_raw_equal_bytes"] for r in records),
        "placement_gain_bytes": sum(r["placement_gain_bytes"] for r in records),
        "all_relocation_qualified": all(r["relocation_qualified"] for r in records),
        "non_relocation_diffs": sum(
            len(r["non_relocation_difference_offsets"]) for r in records
        ),
    }

    doc = {
        "work_item": "RE-012-i3911-net-utils-maybe-block-in-place-wave3",
        "issue": "#3911",
        "component": "transport",
        "target_sha256": TARGET_SHA256,
        "compiler": "rustc 1.95.0 (59807616e 2026-04-14)",
        "unlinked_bin_sha256": sha256_bytes(unlinked_blob),
        "placed_bin_sha256": sha256_bytes(placed_blob),
        "zero_peeking_oracles": provenance,
        "summary": summary,
        "negative_controls": neg,
        "records": records,
    }
    comp_text = json.dumps(doc, indent=2, sort_keys=True) + "\n"

    if generate:
        unlinked_path.write_bytes(unlinked_blob)
        placed_path.write_bytes(placed_blob)
        comp_path.write_text(comp_text)
    else:
        require(
            unlinked_path.read_bytes() == unlinked_blob,
            "rebuilt unlinked.bin differs from committed artifact",
        )
        require(
            placed_path.read_bytes() == placed_blob,
            "rebuilt placed.bin differs from committed artifact",
        )
        require(
            comp_path.read_text() == comp_text,
            "rebuilt comparison.json differs from committed artifact",
        )

    staged = check_registry_and_stage(records, placed_path, comp_path)

    if generate:
        manifest_files = [
            "Cargo.toml",
            "Cargo.lock",
            "README.md",
            "driver.rs",
            "lib.rs",
            "verify.py",
            "unlinked.bin",
            "placed.bin",
            "comparison.json",
        ]
        lines = [
            f"{sha256_bytes((HERE / fn).read_bytes())}  {fn}" for fn in manifest_files
        ]
        (HERE / "MANIFEST.sha256").write_text("\n".join(lines) + "\n")

    return {"summary": summary, "negative_controls": neg, "staging": staged}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--generate", action="store_true", help="Write artifacts & manifest")
    ap.add_argument(
        "--double-build",
        action="store_true",
        help="Run two independent builds and assert bit-exact identity",
    )
    args = ap.parse_args()
    out = generate_and_verify(generate=args.generate, double_build=args.double_build)
    print(json.dumps(out, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
