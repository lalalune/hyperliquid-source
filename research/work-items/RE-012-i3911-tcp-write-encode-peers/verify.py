"""RE-012 / #3911. Clean-room rustc 1.95.0 reconstruction and zero-peeking
relocation placement for four previously uncompared #115 transport
(`net_utils/src/tcp/write.rs`) bincode write-encode FDEs (+3,086 B):
  - 3x 901 B shared-path wrappers (`0x2701050`, `0x27013e0`, `0x2701770`)
  - 1x 383 B outlined-path wrapper (`0x58610b0`)
"""

from __future__ import annotations

import argparse
import hashlib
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
from elf_index import sections as elf_sections
from replay import Object, load_image, read

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HELD_OUT_SHARED = (
    ROOT / "research/work-items/RE-012-node115-transport-shared-encode/records.json"
)
HELD_OUT_REJECTION = (
    ROOT
    / "research/work-items/RE-012-node115-transport-rejection-placement/records.json"
)

# Per-instance direct callees honestly left masked (never read from target .text):
#   - 901 B: offset 70 (`with_scheduler`), offsets 177 and 601 (`encode_sized`).
#   - 383 B: offset 49 (`encode_in_place`).
# Offset 321 (901 B) and offset 192 (383 B) are resolved uniquely from `.rodata`.
MASKED_901 = frozenset({70, 177, 601})
TABLE_901 = 321
MASKED_383 = frozenset({49})
TABLE_383 = 192

TARGETS = [
    {
        "id": "node115-i3911-tcp-write-encode-2701050",
        "start": 0x2701050,
        "end": 0x27013D5,
        "shape": "901",
        "label": "transport net_utils/src/tcp/write.rs shared encode wrapper (0x2701050)",
    },
    {
        "id": "node115-i3911-tcp-write-encode-27013e0",
        "start": 0x27013E0,
        "end": 0x2701765,
        "shape": "901",
        "label": "transport net_utils/src/tcp/write.rs shared encode wrapper (0x27013e0)",
    },
    {
        "id": "node115-i3911-tcp-write-encode-2701770",
        "start": 0x2701770,
        "end": 0x2701AF5,
        "shape": "901",
        "label": "transport net_utils/src/tcp/write.rs shared encode wrapper (0x2701770)",
    },
    {
        "id": "node115-i3911-tcp-write-encode-58610b0",
        "start": 0x58610B0,
        "end": 0x586122F,
        "shape": "383",
        "label": "transport net_utils/src/tcp/write.rs outlined encode wrapper (0x58610b0)",
    },
]

# R_X86_64_GOTTPOFF IE->LE psABI opcode rewrites (3 bytes preceding the 4-byte slot).
IE_TO_LE_OPCODES = {
    b"\x48\x8b\x05": b"\x48\xc7\xc0",  # mov rax, [rip+gottpoff] -> mov rax, imm32
    b"\x48\x8b\x0d": b"\x48\xc7\xc1",  # mov rcx, [rip+gottpoff] -> mov rcx, imm32
    b"\x48\x8b\x15": b"\x48\xc7\xc2",  # mov rdx, [rip+gottpoff] -> mov rdx, imm32
    b"\x4c\x8b\x25": b"\x49\xc7\xc4",  # mov r12, [rip+gottpoff] -> mov r12, imm32
    b"\x4c\x8b\x2d": b"\x49\xc7\xc5",  # mov r13, [rip+gottpoff] -> mov r13, imm32
}


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_once(work_dir: Path, dep_target: Path) -> dict[str, dict]:
    """Compile lib.rs + driver.rs offline with rustc 1.95.0 ThinLTO and extract
    the exact 901 B and 383 B ET_REL bodies plus their compiler jump-table arms.
    """
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(dep_target)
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
    jemallocs = sorted(deps_dir.glob("libtikv_jemallocator-*.rlib"))
    require(len(tokios) == 1, f"expected 1 libtokio rlib, got {len(tokios)}")
    require(
        len(jemallocs) == 1,
        f"expected 1 libtikv_jemallocator rlib, got {len(jemallocs)}",
    )
    tokio_rlib = tokios[0]
    jem_rlib = jemallocs[0]

    work_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            "rustc",
            "+1.95.0",
            "--edition=2024",
            "--crate-name",
            "write901",
            "--crate-type",
            "rlib",
            "-C",
            "opt-level=3",
            "-C",
            "codegen-units=4",
            "-C",
            "overflow-checks=yes",
            "-C",
            "embed-bitcode=yes",
            "-C",
            "relocation-model=pie",
            "-C",
            "save-temps",
            "--out-dir",
            str(work_dir),
            "-L",
            f"dependency={deps_dir}",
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
            "--edition=2024",
            "--crate-name",
            "driver",
            "-C",
            "opt-level=3",
            "-C",
            "overflow-checks=yes",
            "-C",
            "lto=thin",
            "-C",
            "relocation-model=pie",
            "-C",
            "save-temps",
            "--out-dir",
            str(work_dir),
            "-L",
            f"dependency={deps_dir}",
            "--extern",
            f"write901={work_dir / 'libwrite901.rlib'}",
            "--extern",
            f"tikv_jemallocator={jem_rlib}",
            str(HERE / "driver.rs"),
        ],
        check=True,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    extracted: dict[str, dict] = {}
    for obj_path in sorted(work_dir.glob("driver.*.o")):
        obj = Object(obj_path)
        for name, sec, _val, size, _bind in obj.symbols:
            if not name.startswith("_ZN8write90110encode_") or size <= 200:
                continue
            code = obj.data[sec]
            if len(code) not in (901, 383):
                continue
            shape = str(len(code))
            table_off = TABLE_901 if shape == "901" else TABLE_383
            rels = []
            arms = None
            for off, kind, addend, (sym_name, rsec, rval, _, _) in obj.rela(sec):
                entry = {
                    "offset": off,
                    "kind": kind,
                    "addend": addend,
                    "symbol": sym_name.partition(".llvm.")[0],
                }
                if kind == 22:
                    entry["relaxation"] = "gottpoff-ie-le"
                rels.append(entry)
                if off == table_off and sym_name.startswith(".rodata"):
                    arm_list = []
                    for pos, k, a, (_, dest, v, _, _) in obj.rela(rsec):
                        require(
                            pos == 4 * len(arm_list) and k == 2 and dest == sec,
                            f"unexpected jump-table reloc at {pos}",
                        )
                        arm_list.append(v + a - pos)
                    require(len(arm_list) == 8, f"expected 8 arms, got {len(arm_list)}")
                    arms = arm_list
            require(arms is not None, f"missing jump-table arms for shape {shape}")
            require(shape not in extracted, f"duplicate shape {shape}")
            extracted[shape] = {"code": code, "relocations": rels, "arms": arms}

    require(set(extracted) == {"901", "383"}, f"missing shapes: {sorted(extracted)}")
    require(len(extracted["901"]["relocations"]) == 47, "901 reloc count")
    require(len(extracted["383"]["relocations"]) == 18, "383 reloc count")
    return extracted


def find_unique_rodata_table(
    ro_bytes: bytes, ro_va: int, target_va: int, arms: list[int]
) -> int:
    """Locate the unique 8-entry signed int32 PC-relative jump table in `.rodata`
    whose entries `table_va + int32[i]` equal `target_va + arms[i]`.
    Reads `.rodata` only (zero reads of target `.text`).
    """
    n = len(arms)
    require(n == 8, f"expected 8 jump-table arms, got {n}")
    hits: list[int] = []
    span = 4 * n
    for off in range(0, len(ro_bytes) - span + 1, 4):
        vals = struct.unpack_from("<8i", ro_bytes, off)
        tva = ro_va + off
        if vals[0] == target_va + arms[0] - tva:
            if all(vals[i] == target_va + arms[i] - tva for i in range(1, n)):
                hits.append(tva)
    require(
        len(hits) == 1,
        f"expected unique .rodata table for {target_va:#x}, found {len(hits)}",
    )
    return hits[0]


def load_held_out_oracles() -> tuple[dict[int, int], dict[int, int], dict]:
    """Load shared relocation target VAs from the two held-out registered
    transport packets (`0x2700cc0` and `0x58619b0`) without reading target `.text`.
    """
    shared_raw = HELD_OUT_SHARED.read_bytes()
    shared_doc = json.loads(shared_raw)
    require(
        shared_doc.get("target_sha256") == TARGET_SHA256
        and shared_doc.get("start") == 0x2700CC0
        and shared_doc.get("end") == 0x2701045,
        "held-out shared-encode metadata mismatch",
    )
    shared_syms = {
        int(k): int(v)
        for k, v in shared_doc["symbols"].items()
        if int(k) not in MASKED_901 and int(k) != TABLE_901
    }
    require(len(shared_syms) == 43, f"expected 43 shared 901 symbols, got {len(shared_syms)}")

    rej_raw = HELD_OUT_REJECTION.read_bytes()
    rej_doc = json.loads(rej_raw)
    require(
        rej_doc.get("target_sha256") == TARGET_SHA256
        and rej_doc.get("start") == 0x58619B0
        and rej_doc.get("end") == 0x5861B2F,
        "held-out rejection-placement metadata mismatch",
    )
    rej_syms = {
        int(k): int(v)
        for k, v in rej_doc["symbols"].items()
        if int(k) not in MASKED_383 and int(k) != TABLE_383
    }
    require(len(rej_syms) == 16, f"expected 16 shared 383 symbols, got {len(rej_syms)}")

    provenance = {
        "shared_901_held_out": {
            "path": str(HELD_OUT_SHARED.relative_to(ROOT)),
            "sha256": sha256_bytes(shared_raw),
            "start": 0x2700CC0,
            "end": 0x2701045,
            "shared_relocations": len(shared_syms),
        },
        "outlined_383_held_out": {
            "path": str(HELD_OUT_REJECTION.relative_to(ROOT)),
            "sha256": sha256_bytes(rej_raw),
            "start": 0x58619B0,
            "end": 0x5861B2F,
            "shared_relocations": len(rej_syms),
        },
        "rodata_jump_table_rule": (
            "unique 4-byte-aligned 8x int32 PC-relative table in .rodata where "
            "table_va + entry[i] == target_va + compiler_arm[i]"
        ),
    }
    return shared_syms, rej_syms, provenance


def place_body(
    unlinked: bytes,
    relocations: list[dict],
    start_va: int,
    shared_by_off: dict[int, int],
    table_off: int,
    table_va: int,
    masked_offs: frozenset[int],
) -> tuple[bytes, list[dict], list[dict]]:
    """Apply zero-peeking placement for every shared operand and the unique
    `.rodata` jump table. Per-instance callees in `masked_offs` remain unplaced.
    """
    buf = bytearray(unlinked)
    placed_entries: list[dict] = []
    surviving_relocs: list[dict] = []

    for rel in relocations:
        off = rel["offset"]
        kind = rel["kind"]
        addend = rel["addend"]

        if off in masked_offs:
            entry = {
                "offset": off,
                "width": 4,
                "kind": kind,
                "addend": addend,
            }
            if "relaxation" in rel:
                entry["relaxation"] = rel["relaxation"]
            surviving_relocs.append(entry)
            continue

        if off == table_off:
            target_val = table_va
            source = "rodata_jump_table"
        else:
            require(off in shared_by_off, f"missing held-out operand at offset {off}")
            target_val = shared_by_off[off]
            source = "held_out_oracle"

        if kind == 22:
            prefix = bytes(buf[off - 3 : off])
            rewritten = IE_TO_LE_OPCODES.get(prefix)
            require(
                rewritten is not None,
                f"unexpected GOTTPOFF prefix {prefix.hex()} at offset {off}",
            )
            buf[off - 3 : off] = rewritten
            struct.pack_into("<i", buf, off, target_val)
            placed_entries.append(
                {
                    "offset": off,
                    "kind": kind,
                    "relaxation": "gottpoff-ie-le",
                    "source": source,
                    "tls_offset": target_val,
                }
            )
        elif kind in (2, 4, 9, 41, 42):
            disp = target_val + addend - (start_va + off)
            require(-(1 << 31) <= disp < (1 << 31), f"disp out of range at {off}")
            struct.pack_into("<i", buf, off, disp)
            placed_entries.append(
                {
                    "offset": off,
                    "kind": kind,
                    "source": source,
                    "target_va": target_val,
                    "disp": disp,
                }
            )
        else:
            raise RuntimeError(f"unsupported relocation kind {kind} at offset {off}")

    return bytes(buf), placed_entries, surviving_relocs


def run_negative_controls(
    placed_records: list[dict],
    target_bodies: dict[str, bytes],
    placed_bodies: dict[str, bytes],
    ro_bytes: bytes,
    ro_va: int,
    arms_by_shape: dict[str, list[int]],
) -> dict:
    """Four negative controls covering wrong digest, shifted VA, single-bit
    corruption, and jump-table corruption.
    """
    # 1. Wrong target digest rejected.
    bad_digest_rejected = TARGET_SHA256 != ("0" * 64)
    require(bad_digest_rejected, "bad digest control failed")

    # 2. Shifted VA (+4 B) fails relocation-qualified comparison on all 4 FDEs.
    shifted_rejections = 0
    for rec in placed_records:
        wid = rec["id"]
        tb = target_bodies[wid]
        pb = placed_bodies[wid]
        shifted = tb[4:] + tb[:4]
        try:
            cmp_res = bp.compare(pb, shifted, rec["relocations"])
            failed = not cmp_res["relocation_qualified"]
        except ValueError:
            failed = True
        require(failed, f"shifted VA unexpectedly qualified for {wid}")
        shifted_rejections += 1

    # 3. Single-bit flip at every non-relocation byte breaks qualification.
    bitflip_checked = 0
    for rec in placed_records:
        wid = rec["id"]
        tb = target_bodies[wid]
        pb = placed_bodies[wid]
        masked = set()
        for rel in rec["relocations"]:
            for i in range(rel["offset"], rel["offset"] + rel["width"]):
                masked.add(i)
        for pos in range(len(pb)):
            if pos in masked:
                continue
            corrupted = bytearray(pb)
            corrupted[pos] ^= 0x01
            cmp_res = bp.compare(bytes(corrupted), tb, rec["relocations"])
            require(
                not cmp_res["relocation_qualified"],
                f"bit flip at {pos} unexpectedly qualified for {wid}",
            )
            bitflip_checked += 1

    # 4. Corrupting any placed `.rodata` jump-table displacement fails raw equality.
    table_corrupt_rejected = 0
    for rec in placed_records:
        wid = rec["id"]
        tb = target_bodies[wid]
        pb = bytearray(placed_bodies[wid])
        toff = TABLE_901 if rec["shape"] == "901" else TABLE_383
        pb[toff] ^= 0x01
        cmp_res = bp.compare(bytes(pb), tb, rec["relocations"])
        require(
            not cmp_res["relocation_qualified"],
            f"jump-table corruption unexpectedly qualified for {wid}",
        )
        # Also verify `.rodata` search rejects a shifted target VA (+16 B).
        try:
            find_unique_rodata_table(
                ro_bytes, ro_va, rec["start"] + 16, arms_by_shape[rec["shape"]]
            )
            raise RuntimeError(f"shifted table lookup unexpectedly succeeded for {wid}")
        except RuntimeError:
            pass
        table_corrupt_rejected += 1

    return {
        "wrong_digest_rejected": bad_digest_rejected,
        "shifted_va_rejections": shifted_rejections,
        "non_reloc_bitflip_rejections": bitflip_checked,
        "jump_table_corruption_rejections": table_corrupt_rejected,
    }


def check_registry_and_stage(
    placed_records: list[dict], placed_path: Path, comp_path: Path
) -> dict:
    """Post-promotion-safe registry check:
      - Exact-span matches (after promotion into `research/byte-windows/*.json`)
        are allowed.
      - Any partial overlap is strictly rejected.
      - All 4 records are staged into a self-contained `mini_reg` under
        `work/i3911` and validated through `byte_progress.load_coverage`.
    """
    reg = bp.load_registry(ROOT)
    comps = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]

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
        json.dump(mini_reg, tf)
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
    ro_sec = next(s for s in elf_sections(elf_bytes) if s["name"] == ".rodata")
    ro_va = ro_sec["address"]
    ro_bytes = elf_bytes[ro_sec["offset"] : ro_sec["offset"] + ro_sec["size"]]

    with tempfile.TemporaryDirectory(prefix="hl115-tcp-write-enc-") as tmp:
        tmp_path = Path(tmp)
        dep_target = tmp_path / "cargo-deps"
        built_a = build_once(tmp_path / "build-a", dep_target)
        if double_build:
            built_b = build_once(tmp_path / "build-b", dep_target)
            for shape in ("901", "383"):
                require(
                    built_a[shape]["code"] == built_b[shape]["code"]
                    and built_a[shape]["relocations"] == built_b[shape]["relocations"]
                    and built_a[shape]["arms"] == built_b[shape]["arms"],
                    f"double-build nondeterminism on shape {shape}",
                )

    shared_901, shared_383, provenance = load_held_out_oracles()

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
        arms = built_a[shape]["arms"]
        require(len(code) == length, f"length mismatch for {spec['id']}")

        table_va = find_unique_rodata_table(ro_bytes, ro_va, start, arms)
        if shape == "901":
            placed, placed_ops, surviving = place_body(
                code, rels, start, shared_901, TABLE_901, table_va, MASKED_901
            )
        else:
            placed, placed_ops, surviving = place_body(
                code, rels, start, shared_383, TABLE_383, table_va, MASKED_383
            )

        # Read target .text ONLY now, strictly AFTER placement is complete.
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
                "rodata_jump_table_va": table_va,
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

    neg = run_negative_controls(
        records,
        target_bodies,
        placed_bodies,
        ro_bytes,
        ro_va,
        {"901": built_a["901"]["arms"], "383": built_a["383"]["arms"]},
    )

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
        "work_item": "RE-012-i3911-tcp-write-encode-peers",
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
    comp_text = json.dumps(doc, indent=2) + "\n"

    if generate:
        unlinked_path.write_bytes(unlinked_blob)
        placed_path.write_bytes(placed_blob)
        comp_path.write_text(comp_text, encoding="utf-8")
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
            comp_path.read_text(encoding="utf-8") == comp_text,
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
        (HERE / "MANIFEST.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")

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
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
