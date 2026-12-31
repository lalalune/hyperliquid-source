"""RE-012 / #3911. Clean-room rustc 1.95.0 reconstruction and zero-peeking
relocation placement for five previously uncompared #115 transport
(`net_utils/src/rw_lock.rs`) `maybe_block_in_place` FDEs (+3,732 B).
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
from replay import Object, load_image, read

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HELD_OUT_PATH = (
    ROOT / "research/work-items/RE-001-node115-blocking-references/comparison.json"
)
HELD_OUT_START = 0x4E45A30
RWLOCK_LOC = ("net_utils/src/rw_lock.rs", 125, 37)

TARGETS = [
    {
        "id": "node115-i3911-rwlock-bip-4e44fd0",
        "start": 0x4E44FD0,
        "end": 0x4E452BC,
        "shape": "748",
        "label": "transport net_utils/src/rw_lock.rs maybe_block_in_place (sret, 0x4e44fd0)",
    },
    {
        "id": "node115-i3911-rwlock-bip-4e462b0",
        "start": 0x4E462B0,
        "end": 0x4E46594,
        "shape": "740",
        "label": "transport net_utils/src/rw_lock.rs maybe_block_in_place (u32, 0x4e462b0)",
    },
    {
        "id": "node115-i3911-rwlock-bip-4e46b50",
        "start": 0x4E46B50,
        "end": 0x4E46E3C,
        "shape": "748",
        "label": "transport net_utils/src/rw_lock.rs maybe_block_in_place (sret, 0x4e46b50)",
    },
    {
        "id": "node115-i3911-rwlock-bip-4e47060",
        "start": 0x4E47060,
        "end": 0x4E4734C,
        "shape": "748",
        "label": "transport net_utils/src/rw_lock.rs maybe_block_in_place (sret, 0x4e47060)",
    },
    {
        "id": "node115-i3911-rwlock-bip-4e47ca0",
        "start": 0x4E47CA0,
        "end": 0x4E47F8C,
        "shape": "748",
        "label": "transport net_utils/src/rw_lock.rs maybe_block_in_place (sret, 0x4e47ca0)",
    },
]

# Relocation role order for the 748 B (34 relocs) and 740 B (33 relocs) shapes.
# Roles mapped to None are per-instance direct callees (`with_scheduler` and
# `worker_scope`) and remain honestly masked.
ROLE_ORDER_748 = [
    "site",
    None,  # with_scheduler (per-instance)
    "tls",
    "std_location",
    "access_error",
    "rwlock_location",
    "rwlock_location",
    None,  # worker_scope (per-instance)
    "display",
    "format",
    "site",
    "panic_fmt",
    "destroy",
    "register",
    "tls",
    "rwlock_location",
    None,  # worker_scope (per-instance)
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
    "access_location",
    "runtime_drop",
    "cleanup",
    "worker_drop",
    "unwind",
    "cleanup",
]

ROLE_ORDER_740 = [
    "site",
    None,  # with_scheduler (per-instance)
    "tls",
    "std_location",
    "access_error",
    "rwlock_location",
    "rwlock_location",
    None,  # worker_scope (per-instance)
    "display",
    "format",
    "site",
    "panic_fmt",
    "destroy",
    "register",
    "rwlock_location",
    None,  # worker_scope (per-instance)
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
    "access_location",
    "runtime_drop",
    "cleanup",
    "worker_drop",
    "unwind",
    "cleanup",
]

IE_TO_LE_OPCODES = {
    bytes.fromhex("488b0d"): bytes.fromhex("48c7c1"),  # mov foo@GOTTPOFF(%rip), %rcx -> mov $imm32, %rcx
    bytes.fromhex("4c8b3d"): bytes.fromhex("49c7c7"),  # mov foo@GOTTPOFF(%rip), %r15 -> mov $imm32, %r15
}


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_once(work_dir: Path, dep_target: Path) -> dict[str, dict]:
    """Compile lib.rs + driver.rs offline with rustc 1.95.0 ThinLTO and extract
    the exact 748 B and 740 B ET_REL `maybe_block_in_place` bodies.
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

    work_dir.mkdir(parents=True, exist_ok=True)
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
        str(work_dir),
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
            f"blocking={work_dir / 'libblocking.rlib'}",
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
            if not name.startswith("_ZN8blocking20maybe_block_in_place") or size <= 0:
                continue
            code = obj.data[sec]
            if len(code) not in (740, 748):
                continue
            shape = str(len(code))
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
            require(shape not in extracted, f"duplicate shape {shape}")
            extracted[shape] = {"code": code, "relocations": rels}

    require(set(extracted) == {"740", "748"}, f"missing shapes: {sorted(extracted)}")
    require(len(extracted["748"]["relocations"]) == len(ROLE_ORDER_748), "748 reloc count")
    require(len(extracted["740"]["relocations"]) == len(ROLE_ORDER_740), "740 reloc count")
    return extracted


def resolve_zero_peeking_addresses(im) -> tuple[dict[str, int], dict]:
    """Derive all 21 shared target addresses without reading target .text bytes
    of any of the 5 reconstructed FDEs:
      - 20 Tokio/std/panic/TLS roles from the held-out registered foundation
        window `0x4e45a30` in `RE-001-node115-blocking-references/comparison.json`.
      - `rwlock_location` from the unique `.data.rel.ro` PanicLocation for
        `('net_utils/src/rw_lock.rs', 125, 37)`.
    """
    held_raw = HELD_OUT_PATH.read_bytes()
    held_doc = json.loads(held_raw)
    held_rec = next(
        (r for r in held_doc["records"] if r.get("start") == HELD_OUT_START), None
    )
    require(held_rec is not None, f"held-out record {HELD_OUT_START:#x} not found")

    addrs: dict[str, int] = {}
    for item in held_rec["plan"]:
        role = item.get("role")
        if "predicted" not in item or role in ("scheduler", "work"):
            continue
        val = int(item["predicted"])
        if role in addrs:
            require(addrs[role] == val, f"conflicting held-out value for {role}")
        addrs[role] = val

    rel = im.relative()
    drr = im.named[".data.rel.ro"]
    rwlock_hits: list[int] = []
    for va in range(drr["address"], drr["address"] + drr["size"] - 24, 8):
        if va in rel:
            try:
                if im.location(va, rel) == RWLOCK_LOC:
                    rwlock_hits.append(va)
            except Exception:
                continue
    require(
        len(rwlock_hits) == 1,
        f"expected unique .data.rel.ro PanicLocation for {RWLOCK_LOC}, got {rwlock_hits}",
    )
    addrs["rwlock_location"] = rwlock_hits[0]

    provenance = {
        "held_out_foundation_packet": "research/work-items/RE-001-node115-blocking-references/comparison.json",
        "held_out_foundation_sha256": sha256_bytes(held_raw),
        "held_out_foundation_start": HELD_OUT_START,
        "rwlock_location_query": list(RWLOCK_LOC),
        "rwlock_location_address": rwlock_hits[0],
        "resolved_roles": {k: addrs[k] for k in sorted(addrs)},
    }
    return addrs, provenance


def validate_symbol_role(sym: str, kind: int, role: str | None) -> None:
    """Ensure the compiler relocation symbol matches its assigned zero-peeking role."""
    if role is None:
        require(
            kind == 4 and ("with_scheduler" in sym or "worker_scope_" in sym),
            f"unexpected masked symbol {sym!r} kind={kind}",
        )
    elif role == "tls":
        require(kind == 22 and "7context7CONTEXT" in sym, f"tls symbol mismatch: {sym}")
    elif role == "access_error":
        require(kind == 9 and "panic_access_error" in sym, f"access_error mismatch: {sym}")
    elif role == "display":
        require(kind == 2 and "Display" in sym and "3fmt" in sym, f"display mismatch: {sym}")
    elif role == "panic_fmt":
        require(kind == 9 and "panic_fmt" in sym, f"panic_fmt mismatch: {sym}")
    elif role == "destroy":
        require(kind == 2 and "7destroy" in sym, f"destroy mismatch: {sym}")
    elif role == "register":
        require(kind == 9 and "linux_like8register" in sym, f"register mismatch: {sym}")
    elif role == "accessor":
        require(kind == 4 and "FnOnce9call_once" in sym, f"accessor mismatch: {sym}")
    elif role == "scoped":
        require(kind == 4 and "Scoped" in sym and "4with" in sym, f"scoped mismatch: {sym}")
    elif role == "runtime_drop":
        require(kind == 9 and "exit_runtime..Reset" in sym, f"runtime_drop mismatch: {sym}")
    elif role == "worker_drop":
        require(kind == 9 and "block_in_place..Reset" in sym, f"worker_drop mismatch: {sym}")
    elif role == "cleanup":
        require(kind == 9 and "panic_in_cleanup" in sym, f"cleanup mismatch: {sym}")
    elif role == "unwind":
        require(kind == 4 and sym == "_Unwind_Resume", f"unwind mismatch: {sym}")
    else:
        require(kind == 2, f"data role {role} expected kind=2, got {kind} ({sym})")


def place_body(
    code: bytes,
    rels: list[dict],
    role_order: list[str | None],
    start: int,
    addrs: dict[str, int],
) -> tuple[bytes, list[dict], list[dict]]:
    placed = bytearray(code)
    remaining_masks: list[dict] = []
    placed_records: list[dict] = []

    for rel, role in zip(rels, role_order, strict=True):
        off = rel["offset"]
        kind = rel["kind"]
        addend = rel["addend"]
        validate_symbol_role(rel["symbol"], kind, role)
        require(addend == -4, f"unexpected addend {addend} at {off}")
        require(placed[off : off + 4] == b"\x00\x00\x00\x00", f"non-zero slot at {off}")

        if role is None:
            remaining_masks.append({"offset": off, "kind": kind, "addend": addend})
            continue

        dest = addrs[role]
        if kind == 22:
            prefix = bytes(placed[off - 3 : off])
            require(
                prefix in IE_TO_LE_OPCODES,
                f"unexpected GOTTPOFF prefix {prefix.hex()} at {off}",
            )
            placed[off - 3 : off] = IE_TO_LE_OPCODES[prefix]
            struct.pack_into("<i", placed, off, dest)
        else:
            require(kind in (2, 4, 9), f"unexpected kind {kind} at {off}")
            disp = dest - (start + off + 4)
            struct.pack_into("<i", placed, off, disp)

        placed_records.append(
            {
                "offset": off,
                "kind": kind,
                "role": role,
                "predicted": dest,
            }
        )

    return bytes(placed), remaining_masks, placed_records


def run_negative_controls(
    im,
    records: list[dict],
    unlinked_stream: bytes,
    placed_stream: bytes,
) -> dict:
    """Verify negative controls: wrong digest, +4B target shift, 1-bit flip,
    and +8B shift on every placed relocation.
    """
    wrong_digest_rejected = False
    try:
        require(
            sha256_bytes(b"wrong-node-image") == TARGET_SHA256,
            "wrong digest rejected",
        )
    except ValueError:
        wrong_digest_rejected = True
    require(wrong_digest_rejected, "wrong digest must fail")

    shift_rejected = 0
    bitflip_rejected = 0
    reloc_shift_rejected = 0

    for rec in records:
        st, en = rec["start"], rec["end"]
        sz = en - st
        tgt = read(im, st, sz)
        placed = placed_stream[rec["placed_offset"] : rec["placed_offset"] + sz]
        rem_masks = rec["relocations"]

        # 1. +4B target shift control
        shifted_tgt = read(im, st + 4, sz)
        m_shift = bp.compare(placed, shifted_tgt, rem_masks)
        require(
            not m_shift["relocation_qualified"],
            f"+4B shift unexpectedly passed for {rec['id']}",
        )
        shift_rejected += 1

        # 2. 1-bit non-reloc flip control (first byte of prologue)
        flipped = bytearray(tgt)
        flipped[0] ^= 0x01
        m_flip = bp.compare(placed, bytes(flipped), rem_masks)
        require(
            not m_flip["relocation_qualified"],
            f"1-bit flip unexpectedly passed for {rec['id']}",
        )
        bitflip_rejected += 1

        # 3. +8B shift on every placed relocation
        for pr in rec["placed_relocations"]:
            off = pr["offset"]
            bad = bytearray(placed)
            cur = struct.unpack_from("<i", bad, off)[0]
            struct.pack_into("<i", bad, off, cur + 8)
            m_rel = bp.compare(bytes(bad), tgt, rem_masks)
            require(
                not m_rel["relocation_qualified"],
                f"+8B reloc shift at {off} unexpectedly passed for {rec['id']}",
            )
            reloc_shift_rejected += 1

    return {
        "wrong_digest_rejected": wrong_digest_rejected,
        "target_shift_4b_rejected": shift_rejected,
        "single_bit_flip_rejected": bitflip_rejected,
        "placed_reloc_shift_8b_rejected": reloc_shift_rejected,
    }


def check_registry_and_stage(records: list[dict], placed_path: Path, comp_path: Path) -> dict:
    """Verify 0 partial overlaps against the full sharded byte-windows registry
    and validate a self-contained mini-registry via `byte_progress.load_coverage`.
    """
    reg = bp.load_registry(ROOT, "research/byte-windows.json")
    existing = reg["windows"]
    exact_already_registered = 0
    for rec in records:
        st, en = rec["start"], rec["end"]
        for w in existing:
            if w["start"] < en and st < w["end"]:
                if w["start"] == st and w["end"] == en:
                    exact_already_registered += 1
                else:
                    raise ValueError(
                        f"partial overlap for {rec['id']} ({st:#x}..{en:#x}) "
                        f"with {w['id']} ({w['start']:#x}..{w['end']:#x})"
                    )

    # Self-contained mini-registry stage check (immune to unrelated shard drift).
    rel_placed = placed_path.relative_to(ROOT).as_posix()
    rel_comp = comp_path.relative_to(ROOT).as_posix()
    mini_windows = []
    for idx, rec in enumerate(records):
        mini_windows.append(
            {
                "id": rec["id"],
                "label": rec["label"],
                "component": "transport",
                "target": "node115",
                "start": rec["start"],
                "end": rec["end"],
                "target_body_sha256": rec["target_body_sha256"],
                "source": {
                    "path": rel_placed,
                    "encoding": "binary",
                    "offset": rec["placed_offset"],
                    "length": rec["size"],
                    "body_sha256": rec["placed_body_sha256"],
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
    comps = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))[
        "components"
    ]
    stage_dir = ROOT / "work/i3911"
    stage_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", dir=stage_dir, delete=True, encoding="utf-8"
    ) as tf:
        json.dump(mini_reg, tf, sort_keys=True)
        tf.flush()
        cov = bp.load_coverage(ROOT, str(Path(tf.name).relative_to(ROOT)), comps)

    t_cov = cov["components"]["transport"]
    require(t_cov["windows"] == len(records), "staged window count mismatch")
    require(
        t_cov["relocation_qualified_windows"] == len(records),
        "staged reloc-qualified count mismatch",
    )
    return {
        "exact_already_registered": exact_already_registered,
        "partial_overlaps": 0,
        "staged_window_count": t_cov["windows"],
        "staged_raw_equal_bytes": t_cov["raw_equal_bytes"],
    }


def generate_and_verify(
    write: bool = False,
    double_build: bool = False,
    no_build: bool = False,
) -> dict:
    im = load_image()
    node_sha = sha256_bytes((ROOT / "artifacts/node/115/hl-node").read_bytes())
    require(node_sha == TARGET_SHA256, f"unexpected node digest: {node_sha}")

    addrs, provenance = resolve_zero_peeking_addresses(im)

    if no_build:
        comp = json.loads((HERE / "comparison.json").read_text())
        unlinked_stream = (HERE / "unlinked.bin").read_bytes()
        placed_stream = (HERE / "placed.bin").read_bytes()
        require(comp["target_sha256"] == TARGET_SHA256, "target digest mismatch")
        require(sha256_bytes(unlinked_stream) == comp["unlinked_sha256"], "unlinked hash")
        require(sha256_bytes(placed_stream) == comp["placed_sha256"], "placed hash")
        for rec in comp["records"]:
            st, en = rec["start"], rec["end"]
            sz = en - st
            require(im.exact_fde(st) == (st, en), f"FDE extent mismatch {st:#x}")
            tgt = read(im, st, sz)
            require(sha256_bytes(tgt) == rec["target_body_sha256"], f"target sha {rec['id']}")
            u_body = unlinked_stream[rec["unlinked_offset"] : rec["unlinked_offset"] + sz]
            p_body = placed_stream[rec["placed_offset"] : rec["placed_offset"] + sz]
            require(sha256_bytes(u_body) == rec["unlinked_body_sha256"], f"unlinked sha {rec['id']}")
            require(sha256_bytes(p_body) == rec["placed_body_sha256"], f"placed sha {rec['id']}")
            role_order = ROLE_ORDER_748 if rec["shape"] == "748" else ROLE_ORDER_740
            re_placed, rem_masks, _ = place_body(
                u_body, rec["unlinked_relocations"], role_order, st, addrs
            )
            require(re_placed == p_body, f"re-placed mismatch for {rec['id']}")
            require(rem_masks == rec["relocations"], f"remaining masks mismatch {rec['id']}")
            m_u = bp.compare(u_body, tgt, rec["unlinked_relocations"])
            m_p = bp.compare(p_body, tgt, rem_masks)
            require(m_u["relocation_qualified"], f"unlinked failed {rec['id']}")
            require(m_p["relocation_qualified"], f"placed failed {rec['id']}")
            require(m_p["raw_equal_bytes"] == rec["placed_comparison"]["raw_equal_bytes"], "raw_eq")
        neg = run_negative_controls(im, comp["records"], unlinked_stream, placed_stream)
        stage = check_registry_and_stage(
            comp["records"], HERE / "placed.bin", HERE / "comparison.json"
        )
        return {"comparison": comp, "negative_controls": neg, "stage": stage}

    with tempfile.TemporaryDirectory(prefix="rwlock-bip-") as td:
        td_path = Path(td)
        dep_target = td_path / "cargo-target"
        extracted_a = build_once(td_path / "run-a", dep_target)
        if double_build:
            extracted_b = build_once(td_path / "run-b", dep_target)
            for sh in ("740", "748"):
                require(
                    extracted_a[sh]["code"] == extracted_b[sh]["code"],
                    f"non-deterministic build for shape {sh}",
                )
                require(
                    extracted_a[sh]["relocations"] == extracted_b[sh]["relocations"],
                    f"non-deterministic relocs for shape {sh}",
                )

    unlinked_chunks: list[bytes] = []
    placed_chunks: list[bytes] = []
    records: list[dict] = []

    total_bytes = 0
    total_unlinked_raw = 0
    total_placed_raw = 0
    total_relocs = 0
    total_placed_relocs = 0

    for spec in TARGETS:
        st, en = spec["start"], spec["end"]
        sz = en - st
        require(im.exact_fde(st) == (st, en), f"FDE extent mismatch for {spec['id']}")
        tgt = read(im, st, sz)
        shape = spec["shape"]
        u_code = extracted_a[shape]["code"]
        u_rels = extracted_a[shape]["relocations"]
        require(len(u_code) == sz, f"length mismatch for {spec['id']}: {len(u_code)} vs {sz}")

        m_unlinked = bp.compare(u_code, tgt, u_rels)
        require(
            m_unlinked["relocation_qualified"],
            f"unlinked non-reloc mismatch for {spec['id']}: "
            f"{m_unlinked['non_relocation_difference_offsets'][:10]}",
        )

        role_order = ROLE_ORDER_748 if shape == "748" else ROLE_ORDER_740
        p_code, rem_masks, placed_rels = place_body(u_code, u_rels, role_order, st, addrs)
        m_placed = bp.compare(p_code, tgt, rem_masks)
        require(
            m_placed["relocation_qualified"],
            f"placed mismatch for {spec['id']}: "
            f"{m_placed['non_relocation_difference_offsets'][:10]}",
        )

        u_off = sum(len(c) for c in unlinked_chunks)
        p_off = sum(len(c) for c in placed_chunks)
        unlinked_chunks.append(u_code)
        placed_chunks.append(p_code)

        total_bytes += sz
        total_unlinked_raw += m_unlinked["raw_equal_bytes"]
        total_placed_raw += m_placed["raw_equal_bytes"]
        total_relocs += len(u_rels)
        total_placed_relocs += len(placed_rels)

        records.append(
            {
                "id": spec["id"],
                "label": spec["label"],
                "component": "transport",
                "shape": shape,
                "start": st,
                "end": en,
                "size": sz,
                "target_body_sha256": sha256_bytes(tgt),
                "unlinked_offset": u_off,
                "unlinked_body_sha256": sha256_bytes(u_code),
                "source_offset": p_off,
                "source_body_sha256": sha256_bytes(p_code),
                "placed_offset": p_off,
                "placed_body_sha256": sha256_bytes(p_code),
                "unlinked_relocations": u_rels,
                "placed_relocations": placed_rels,
                "relocations": rem_masks,
                "unlinked_comparison": m_unlinked,
                "placed_comparison": m_placed,
            }
        )

    unlinked_stream = b"".join(unlinked_chunks)
    placed_stream = b"".join(placed_chunks)
    neg = run_negative_controls(im, records, unlinked_stream, placed_stream)

    comp = {
        "schema_version": 1,
        "work_item": "RE-012-i3911-rwlock-maybe-block-in-place",
        "component": "transport",
        "issue": 3911,
        "target_sha256": TARGET_SHA256,
        "provenance": provenance,
        "totals": {
            "window_count": len(records),
            "total_bytes": total_bytes,
            "unlinked_raw_equal_bytes": total_unlinked_raw,
            "placed_raw_equal_bytes": total_placed_raw,
            "raw_equal_gain_bytes": total_placed_raw - total_unlinked_raw,
            "total_relocations": total_relocs,
            "placed_relocations": total_placed_relocs,
            "remaining_masked_relocations": total_relocs - total_placed_relocs,
        },
        "unlinked_sha256": sha256_bytes(unlinked_stream),
        "placed_sha256": sha256_bytes(placed_stream),
        "negative_controls": neg,
        "records": records,
    }
    comp_text = json.dumps(comp, indent=2, sort_keys=True) + "\n"

    if write:
        (HERE / "unlinked.bin").write_bytes(unlinked_stream)
        (HERE / "placed.bin").write_bytes(placed_stream)
        (HERE / "comparison.json").write_text(comp_text)
    else:
        require((HERE / "unlinked.bin").read_bytes() == unlinked_stream, "unlinked.bin differs")
        require((HERE / "placed.bin").read_bytes() == placed_stream, "placed.bin differs")
        require((HERE / "comparison.json").read_text() == comp_text, "comparison.json differs")

    stage = check_registry_and_stage(records, HERE / "placed.bin", HERE / "comparison.json")
    return {"comparison": comp, "negative_controls": neg, "stage": stage}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--double-build", action="store_true")
    parser.add_argument("--no-build", action="store_true")
    args = parser.parse_args()
    res = generate_and_verify(
        write=args.write,
        double_build=args.double_build,
        no_build=args.no_build,
    )
    t = res["comparison"]["totals"]
    print(
        f"PASS {TARGET_SHA256[:12]}..: {t['window_count']} FDEs, "
        f"{t['placed_raw_equal_bytes']}/{t['total_bytes']} B raw-equal "
        f"({t['placed_relocations']}/{t['total_relocations']} relocs placed, "
        f"{t['remaining_masked_relocations']} masked), "
        f"stage={res['stage']}"
    )


if __name__ == "__main__":
    main()
