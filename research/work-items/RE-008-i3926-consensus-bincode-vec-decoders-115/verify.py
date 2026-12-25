#!/usr/bin/env python3
"""Offline verifier and deterministic builder for RE-008-i3926-consensus-bincode-vec-decoders-115.

Verifies 5 strictly disjoint, zero-overlap, 100.00% relocation-qualified first-party
`consensus` `bincode_fork` `Vec<T>` decode `.text` FDEs (3,426 B total; 3,190/3,190
non-relocation bytes equal; 3,242/3,426 raw-equal; `#![forbid(unsafe_code)]`) in
Linux x86-64 node #115 (`artifacts/node/115/hl-node`):
  - 0x5824340..0x582456b (555 B): Vec<ConsensusTxHash> (`[u8; 32]`)
  - 0x5824840..0x5824b5b (795 B): Vec<(ConsensusTxHash, Tx)> (`([u8; 32], Arc<Vec<u8>>)`)
  - 0x5824c60..0x5824f18 (696 B): Vec<Arc<Block>> (`Arc<BlockPayload>`)
  - 0x58258f0..0x5825ba5 (693 B): Vec<(Validator, (Round, Signature))> (`TcSigRow`, 104 B)
  - 0x5825e60..0x582610f (687 B): Vec<(Validator, Signature)> (`QcSigRow`, 96 B)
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

def _load_sharded_registry(root_path, reg_path="research/byte-windows.json"):
    import sys as _sys
    from pathlib import Path as _Path
    _root = _Path(root_path).resolve()
    _tools = str(_root / "tools")
    if _tools not in _sys.path:
        _sys.path.insert(0, _tools)
    import byte_progress as _bp
    return _bp.load_registry(_root, reg_path)


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path[:0] = [str(REPO / "tools"), str(REPO / "tests")]
import byte_progress  # noqa: E402
import packet_files  # noqa: E402
from elf_index import sections  # noqa: E402
from replaced_rows import unfilled  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032

JEM_MANIFEST = REPO / "research/work-items/RE-008-node115-consensus-writer-depth/Cargo.toml"

SOURCES = (
    HERE / "bincode_fork.rs",
    HERE / "consensus_types.rs",
    HERE / "consensus_vec_decoders.rs",
)

SPECS = [
    {
        "id": "node115-fp-i3926-consensus-vec-hash-5824340",
        "name": "decode_vec_consensus_tx_hash",
        "label": "Consensus bincode_fork Vec<ConsensusTxHash> decoder (0x5824340)",
        "start": 0x5824340,
        "end": 0x582456B,
        "expected_size": 555,
        "caller_sites": [(0x59D5F13, "0x59d5ea0 BlockParent/header decoder")],
    },
    {
        "id": "node115-fp-i3926-consensus-vec-tx-attach-5824840",
        "name": "decode_vec_consensus_tx_attachments",
        "label": "Consensus bincode_fork Vec<(ConsensusTxHash, Tx)> decoder (0x5824840)",
        "start": 0x5824840,
        "end": 0x5824B5B,
        "expected_size": 795,
        "caller_sites": [
            (0x4E05366, "0x4e052f0 consensus Option<Arc<Vec<(ConsensusTxHash, Tx)>>> decoder"),
            (0x4FBAED0, "0x4fbad90 consensus/rpc.rs attachment decoder"),
        ],
    },
    {
        "id": "node115-fp-i3926-consensus-vec-block-arc-5824c60",
        "name": "decode_vec_consensus_block_arc",
        "label": "Consensus bincode_fork Vec<Arc<Block>> decoder (0x5824c60)",
        "start": 0x5824C60,
        "end": 0x5824F18,
        "expected_size": 696,
        "caller_sites": [(0x5B56865, "0x5b56660 consensus signed block response decoder")],
    },
    {
        "id": "node115-fp-i3926-consensus-vec-tc-rows-58258f0",
        "name": "decode_vec_consensus_tc_rows",
        "label": "Consensus bincode_fork Vec<(Validator, (Round, Signature))> TC decoder (0x58258f0)",
        "start": 0x58258F0,
        "end": 0x5825BA5,
        "expected_size": 693,
        "caller_sites": [(0x5969038, "0x5968f10 consensus Tc::decode")],
    },
    {
        "id": "node115-fp-i3926-consensus-vec-qc-rows-5825e60",
        "name": "decode_vec_consensus_qc_rows",
        "label": "Consensus bincode_fork Vec<(Validator, Signature)> QC decoder (0x5825e60)",
        "start": 0x5825E60,
        "end": 0x582610F,
        "expected_size": 687,
        "caller_sites": [(0x4DE6489, "0x4de6470 consensus Qc voter-map normalization")],
    },
]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_obj(obj_bytes: bytes):
    e_shoff = struct.unpack_from("<Q", obj_bytes, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj_bytes, 58)
    shdrs = [
        struct.unpack_from("<IIQQQQIIQQ", obj_bytes, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    shstr = obj_bytes[shdrs[e_shstrndx][4] : shdrs[e_shstrndx][4] + shdrs[e_shstrndx][5]]

    def sname(off: int) -> str:
        return shstr[off : shstr.index(0, off)].decode("utf-8", "replace")

    names = [sname(h[0]) for h in shdrs]
    idx_by_name = {n: i for i, n in enumerate(names)}
    st_i = idx_by_name[".symtab"]
    str_i = idx_by_name[".strtab"]
    strtab = obj_bytes[shdrs[str_i][4] : shdrs[str_i][4] + shdrs[str_i][5]]

    def symname(off: int) -> str:
        return strtab[off : strtab.index(0, off)].decode("utf-8", "replace")

    syms = []
    st_off, st_sz = shdrs[st_i][4], shdrs[st_i][5]
    for off in range(st_off, st_off + st_sz, 24):
        st_name, st_info, _, st_shndx, st_val, st_size = struct.unpack_from(
            "<IBBHQQ", obj_bytes, off
        )
        syms.append((symname(st_name), st_info & 0xF, st_shndx, st_val, st_size))

    def body(si: int) -> bytes:
        return obj_bytes[shdrs[si][4] : shdrs[si][4] + shdrs[si][5]]

    def relocs(si: int):
        rn = ".rela" + names[si]
        if rn not in idx_by_name:
            return []
        ri = idx_by_name[rn]
        ro, rs = shdrs[ri][4], shdrs[ri][5]
        out = []
        for off in range(ro, ro + rs, 24):
            r_off, r_info, r_add = struct.unpack_from("<QQq", obj_bytes, off)
            r_sym = r_info >> 32
            r_type = r_info & 0xFFFFFFFF
            sym_n, _, sym_si, sym_val, _ = syms[r_sym]
            out.append((r_off, r_type, r_add, sym_n, sym_si, sym_val))
        return out

    return names, syms, body, relocs


def load_target():
    target_path = REPO / TARGET_REL
    data = target_path.read_bytes()
    if len(data) != TARGET_SIZE or sha256(data) != TARGET_SHA256:
        raise ValueError("Target node #115 binary digest/size mismatch")
    sec_map = {s["name"]: s for s in sections(data)}
    fde_tsv = REPO / "work/index/node-115-fde.tsv"
    fdes = {}
    if fde_tsv.is_file():
        with fde_tsv.open() as f:
            next(f)
            for line in f:
                p = line.split("\t")
                fdes[int(p[0], 16)] = int(p[1], 16)
    rel_sec = sec_map[".rela.dyn"]
    relative = {}
    for off in range(rel_sec["offset"], rel_sec["offset"] + rel_sec["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", data, off)
        if (r_info & 0xFFFFFFFF) == 8:
            relative[r_off] = r_add
    return data, sec_map, fdes, relative


def read_va(data: bytes, sec_map: dict, sec_name: str, va: int, size: int) -> bytes:
    s = sec_map[sec_name]
    off = s["offset"] + (va - s["address"])
    if off < s["offset"] or off + size > s["offset"] + s["size"]:
        raise ValueError(f"VA {hex(va)}..{hex(va+size)} out of {sec_name}")
    return data[off : off + size]


def ensure_jemalloc(cargo_target: Path) -> tuple[Path, Path]:
    deps_dir = cargo_target / "release/deps"
    rlibs = sorted(deps_dir.glob("libtikv_jemallocator-*.rlib"))
    if not rlibs:
        subprocess.run(
            [
                "cargo",
                "+1.95.0",
                "build",
                "--offline",
                "--locked",
                "--release",
                "--manifest-path",
                str(JEM_MANIFEST),
                "--target-dir",
                str(cargo_target),
            ],
            env=dict(os.environ, CARGO_BUILD_JOBS="4"),
            cwd=REPO,
            check=True,
        )
        rlibs = sorted(deps_dir.glob("libtikv_jemallocator-*.rlib"))
    if len(rlibs) != 1:
        raise ValueError(f"Expected 1 libtikv_jemallocator rlib, found {rlibs}")
    return deps_dir, rlibs[0]


def check_forbid_unsafe() -> None:
    for src in SOURCES:
        text = src.read_text()
        if "#![forbid(unsafe_code)]" not in text:
            raise ValueError(f"Missing #![forbid(unsafe_code)] in {src.name}")


def compile_unit(build_dir: Path, deps_dir: Path, jrlib: Path, run_tests: bool) -> dict[str, tuple[str, bytes, list[dict]]]:
    bincode_rlib = build_dir / "libbincode_fork.rlib"
    types_rlib = build_dir / "libconsensus_types.rlib"

    subprocess.run(
        [
            "rustc",
            "+1.95.0",
            "--target=x86_64-unknown-linux-gnu",
            "--edition=2021",
            "--crate-name=bincode_fork",
            "--crate-type=rlib",
            "-Copt-level=3",
            "-Coverflow-checks=yes",
            "-Crelocation-model=pic",
            "-o",
            str(bincode_rlib),
            str(HERE / "bincode_fork.rs"),
        ],
        cwd=build_dir,
        check=True,
    )
    subprocess.run(
        [
            "rustc",
            "+1.95.0",
            "--target=x86_64-unknown-linux-gnu",
            "--edition=2021",
            "--crate-name=consensus_types",
            "--crate-type=rlib",
            "-Copt-level=3",
            "-Coverflow-checks=yes",
            "-Crelocation-model=pic",
            "-o",
            str(types_rlib),
            str(HERE / "consensus_types.rs"),
        ],
        cwd=build_dir,
        check=True,
    )

    if run_tests:
        test_bin = build_dir / "test_vec_decoders"
        subprocess.run(
            [
                "rustc",
                "+1.95.0",
                "--target=x86_64-unknown-linux-gnu",
                "--edition=2021",
                "--test",
                "-Copt-level=3",
                "-Coverflow-checks=yes",
                f"-Ldependency={deps_dir}",
                f"-Ldependency={build_dir}",
                "--extern",
                f"tikv_jemallocator={jrlib}",
                "--extern",
                f"bincode_fork={bincode_rlib}",
                "--extern",
                f"consensus_types={types_rlib}",
                "-o",
                str(test_bin),
                str(HERE / "consensus_vec_decoders.rs"),
            ],
            cwd=build_dir,
            check=True,
        )
        subprocess.run([str(test_bin), "--nocapture"], cwd=build_dir, check=True)

    subprocess.run(
        [
            "rustc",
            "+1.95.0",
            "--target=x86_64-unknown-linux-gnu",
            "--edition=2021",
            "--crate-name=i3926_vec_dec",
            "--crate-type=bin",
            "-Copt-level=3",
            "-Coverflow-checks=yes",
            "-Crelocation-model=pic",
            "-Clto=thin",
            "-Ccodegen-units=16",
            "-Csave-temps",
            f"--out-dir={build_dir}",
            f"-Ldependency={deps_dir}",
            f"-Ldependency={build_dir}",
            "--extern",
            f"tikv_jemallocator={jrlib}",
            "--extern",
            f"bincode_fork={bincode_rlib}",
            "--extern",
            f"consensus_types={types_rlib}",
            str(HERE / "consensus_vec_decoders.rs"),
        ],
        cwd=build_dir,
        check=True,
    )

    cands_by_size: dict[int, list[tuple[str, bytes, list[dict]]]] = {}
    for obj_path in sorted(build_dir.glob("i3926_vec_dec.i3926_vec_dec.*.rcgu.o")):
        _, syms, body, relocs = parse_obj(obj_path.read_bytes())
        for sym, kind, si, _, sz in syms:
            if kind == 2 and "decode_vec_with" in sym:
                b = body(si)
                if len(b) != sz:
                    continue
                rels = [
                    {"offset": o, "type": t, "addend": a, "width": 4, "symbol": sn}
                    for o, t, a, sn, _, _ in relocs(si)
                ]
                cands_by_size.setdefault(sz, []).append((sym, b, rels))

    out: dict[str, tuple[str, bytes, list[dict]]] = {}
    for spec in SPECS:
        matches = cands_by_size.get(spec["expected_size"], [])
        if len(matches) != 1:
            raise ValueError(
                f"Expected unique decode_vec_with of size {spec['expected_size']} for {spec['id']}, found {len(matches)}"
            )
        out[spec["id"]] = matches[0]
    return out


def verify_reloc_destinations(
    spec: dict,
    target_body: bytes,
    rels: list[dict],
    sec_map: dict,
    relative: dict[int, int],
) -> list[dict]:
    start = spec["start"]
    bound = []
    for r in rels:
        off = r["offset"]
        disp = struct.unpack_from("<i", target_body, off)[0]
        dest = start + off - r["addend"] + disp
        sec_name = None
        for name, s in sec_map.items():
            if s["address"] <= dest < s["address"] + s["size"]:
                sec_name = name
                break
        if r["type"] == 4:  # R_X86_64_PLT32
            if sec_name not in (".text", ".plt"):
                raise ValueError(f"{spec['id']} +{off}: PLT32 dest {hex(dest)} in {sec_name}")
        elif r["type"] == 9:  # R_X86_64_GOTPCREL
            if sec_name != ".got":
                raise ValueError(f"{spec['id']} +{off}: GOTPCREL dest {hex(dest)} in {sec_name}")
        elif r["type"] == 2:  # R_X86_64_PC32
            if sec_name not in (".rodata", ".data.rel.ro", ".text"):
                raise ValueError(f"{spec['id']} +{off}: PC32 dest {hex(dest)} in {sec_name}")
        else:
            raise ValueError(f"{spec['id']} +{off}: unexpected reloc type {r['type']}")
        entry = {
            "offset": off,
            "width": r["width"],
            "type": r["type"],
            "addend": r["addend"],
            "symbol": r["symbol"],
            "target_va": hex(dest),
            "target_section": sec_name,
        }
        if dest in relative:
            entry["got_relative_target"] = hex(relative[dest])
        bound.append(entry)
    return bound


def verify_callers(spec: dict, data: bytes, sec_map: dict) -> list[dict]:
    verified = []
    for call_va, desc in spec["caller_sites"]:
        insn = read_va(data, sec_map, ".text", call_va, 5)
        if insn[0] != 0xE8:
            raise ValueError(f"{spec['id']}: caller {hex(call_va)} opcode {insn[0]:#x} != 0xe8")
        disp = struct.unpack_from("<i", insn, 1)[0]
        tgt = call_va + 5 + disp
        if tgt != spec["start"]:
            raise ValueError(
                f"{spec['id']}: caller {hex(call_va)} targets {hex(tgt)} != {hex(spec['start'])}"
            )
        verified.append({"call_va": hex(call_va), "callee_va": hex(tgt), "caller": desc})
    return verified


def run_negative_controls(
    compiled: dict[str, tuple[str, bytes, list[dict]]],
    target_bodies: dict[str, bytes],
    window_entries: list[dict],
) -> dict:
    bit_flips = 0
    truncations = 0
    reloc_shifts = 0
    for spec in SPECS:
        wid = spec["id"]
        _, src_body, rels = compiled[wid]
        dst_body = target_bodies[wid]
        rel_offsets = {o for r in rels for o in range(r["offset"], r["offset"] + r["width"])}
        flip_idx = next(i for i in range(len(src_body)) if i not in rel_offsets)

        mutated = bytearray(src_body)
        mutated[flip_idx] ^= 0x01
        res = byte_progress.compare(bytes(mutated), dst_body, rels)
        if res["relocation_qualified"]:
            raise AssertionError(f"Bit-flip control was NOT rejected for {wid}")
        bit_flips += 1

        try:
            byte_progress.compare(src_body[:-1], dst_body, rels)
            raise AssertionError(f"Truncation control was NOT rejected for {wid}")
        except ValueError:
            truncations += 1

        # +8 byte relocation shift control: shifting the first relocation slot breaks non-reloc equality
        shifted_rels = [dict(rels[0], offset=rels[0]["offset"] + 8)] + rels[1:]
        res_shift = byte_progress.compare(src_body, dst_body, shifted_rels)
        if res_shift["relocation_qualified"]:
            raise AssertionError(f"Reloc-shift control was NOT rejected for {wid}")
        reloc_shifts += 1

    # Fast synthetic 2-window overlap rejection via byte_progress.load_coverage
    bw_orig = _load_sharded_registry(REPO)
    comps = json.loads((REPO / "research/components.json").read_text())["components"]
    rel_records_path = f"research/work-items/{HERE.name}/records.json"
    rel_bodies_path = f"research/work-items/{HERE.name}/bodies.bin"
    dup = dict(window_entries[0])
    dup["id"] = dup["id"] + "-synthetic-overlap"
    synthetic = {
        "schema_version": bw_orig.get("schema_version", 1),
        "targets": bw_orig["targets"],
        "evidence_sha256": {
            rel_records_path: sha256((HERE / "records.json").read_bytes()),
            rel_bodies_path: sha256((HERE / "bodies.bin").read_bytes()),
        },
        "windows": [window_entries[0], dup],
    }
    tmp_bw = REPO / "work/i3926/_tmp_b2_overlap_ctrl.json"
    tmp_bw.parent.mkdir(parents=True, exist_ok=True)
    tmp_bw.write_text(json.dumps(synthetic))
    try:
        overlap_rejected = False
        try:
            byte_progress.load_coverage(REPO, tmp_bw.relative_to(REPO).as_posix(), comps)
        except ValueError as exc:
            if "overlap" in str(exc).lower():
                overlap_rejected = True
            else:
                raise
        if not overlap_rejected:
            raise AssertionError("Synthetic overlap control was NOT rejected")
    finally:
        tmp_bw.unlink(missing_ok=True)

    return {
        "bit_flip_rejected": bit_flips,
        "truncation_rejected": truncations,
        "reloc_shift_rejected": reloc_shifts,
        "overlap_rejected": overlap_rejected,
    }


# The same monomorphizations were compiled in two RE-005 packets.
SERIALIZATION = {
    0x5824340: "node115-bincode-vec-5824340",
    0x58258F0: "node115-bincode-vec-58258f0",
    0x5825E60: "node115-fp-re005-vec-t96-5825e60",
}


def registration_windows(entries: list[dict], records: list[dict], bw: dict) -> list[dict]:
    """Keep the five build results, registering only disjoint new ranges."""
    pending = []
    for entry, record in zip(entries, records, strict=True):
        start, end = entry["start"], entry["end"]
        overlaps = [
            w for w in bw["windows"] if w["target"] == "node115"
            and w["start"] < end and start < w["end"]
        ]
        if not overlaps:
            pending.append(entry)
            continue
        if overlaps == [entry]:
            continue  # An identical delta was already registered.
        if len(overlaps) != 1:
            raise ValueError(f"Multiple owners at {start:#x}")
<<<<<<< HEAD
        owner = overlaps[0]
        # A relocation wave may have placed more fields; previous() compares its row with #115 again.
        while (owner.get("relocations") and "prior_candidate" in owner
               and owner["source"]["body_sha256"] != entry["source"]["body_sha256"]):
            owner = packet_files.previous(owner)
=======
        owner = unfilled(overlaps[0])  # below packets that only filled relocation fields
>>>>>>> origin/main
        if owner == entry:
            continue
        prior = owner.get("prior_candidate")
        if (prior and not owner.get("relocations")
                and owner["source"]["body_sha256"] == owner["target_body_sha256"]
                and all(prior.get(k, owner[k]) == owner[k]
                        for k in ("id", "start", "end", "target_body_sha256"))):
            # RE-005 later placed every relocation field from #115, so the
            # owner now cites the complete target body. Its prior_candidate
            # keeps the unlinked compiler body and relocations compared here.
            owner = {**owner, "source": prior["source"], "relocations": prior["relocations"]}
        if not (
            owner["id"] == SERIALIZATION.get(start)
            and owner["component"] == "serialization" and "dependency" not in owner
            and (owner["start"], owner["end"]) == (start, end)
            and owner["target_body_sha256"] == entry["target_body_sha256"]
            and owner["source"]["body_sha256"] == entry["source"]["body_sha256"]
        ):
            raise ValueError(f"Conflicting decoder range or body at {start:#x}")

        ref = owner["relocations"]
        path = (REPO / ref["path"]).resolve()
        if not path.is_relative_to(REPO):
            raise ValueError("External decoder evidence")
        data = path.read_bytes()
        if sha256(data) != bw["evidence_sha256"][ref["path"]]:
            raise ValueError("Decoder comparison digest changed")
        rels = json.loads(data)
        for key in ref["pointer"]:
            rels = rels[key]
        for prior, rebuilt in zip(rels, record["relocations"], strict=True):
            # RE-005 gives the field destination directly or records a GOT
            # slot and the resolved function separately.
            field = prior.get("slot", prior.get("destination", prior.get("target_field_destination")))
            if (
                any(prior[k] != rebuilt[k] for k in ("offset", "width", "addend"))
                or prior["kind"] != rebuilt["type"]
                or int(str(field), 0) != int(rebuilt["target_va"], 0)
                or ("slot" in prior and prior["destination"] != int(rebuilt["got_relative_target"], 0))
            ):
                raise ValueError(f"Conflicting decoder relocation at {start:#x}")
    return pending


def validate_staged_delta(delta: dict, bw: dict) -> dict:
    comps = json.loads((REPO / "research/components.json").read_text())["components"]
    bw["windows"].extend(delta["windows"])
    bw["evidence_sha256"].update(delta["evidence_sha256"])
    staged = REPO / "work/i3926/_tmp_b2_staged_bw.json"
    staged.parent.mkdir(parents=True, exist_ok=True)
    staged.write_text(json.dumps(bw))
    try:
        cov = byte_progress.load_coverage(REPO, staged.relative_to(REPO).as_posix(), comps)
    finally:
        staged.unlink(missing_ok=True)
    cons = cov["components"]["consensus"]
    return {
        "consensus_windows": cons["windows"],
        "consensus_bytes": cons["bytes"],
        "consensus_raw_equal_bytes": cons["raw_equal_bytes"],
        "consensus_relocation_qualified_windows": cons["relocation_qualified_windows"],
        "total_windows": len(cov["windows"]),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Write bodies.bin, records.json, MANIFEST.sha256")
    ap.add_argument("--delta-out", type=Path, default=None, help="Write delta JSON for @git-sync")
    ap.add_argument(
        "--cargo-target",
        type=Path,
        default=REPO / "work/i3926/jdeps",
        help="Offline Cargo target dir for tikv-jemallocator rlib",
    )
    ap.add_argument("--skip-staged", action="store_true", help="Skip full repo staged load_coverage")
    args = ap.parse_args()

    check_forbid_unsafe()
    data, sec_map, fdes, relative = load_target()
    deps_dir, jrlib = ensure_jemalloc(args.cargo_target)

    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()

    # Deterministic double clean-room build
    with tempfile.TemporaryDirectory(prefix="i3926-b2-a-") as ta, tempfile.TemporaryDirectory(
        prefix="i3926-b2-b-"
    ) as tb:
        built_a = compile_unit(Path(ta), deps_dir, jrlib, run_tests=True)
        built_b = compile_unit(Path(tb), deps_dir, jrlib, run_tests=False)

    for wid in built_a:
        if built_a[wid][1] != built_b[wid][1]:
            raise ValueError(f"Non-deterministic compiled body for {wid}")
        if [(r["offset"], r["width"], r["type"]) for r in built_a[wid][2]] != [
            (r["offset"], r["width"], r["type"]) for r in built_b[wid][2]
        ]:
            raise ValueError(f"Non-deterministic relocations for {wid}")

    bodies_buf = bytearray()
    target_bodies: dict[str, bytes] = {}
    records_list = []
    window_entries = []
    total_bytes = 0
    total_raw_equal = 0
    total_nonrel = 0
    total_relocs = 0

    rel_bodies_path = f"research/work-items/{HERE.name}/bodies.bin"
    rel_records_path = f"research/work-items/{HERE.name}/records.json"

    for spec in SPECS:
        wid = spec["id"]
        start, end = spec["start"], spec["end"]
        expected_len = end - start
        if fdes and fdes.get(start) != end:
            raise ValueError(f"FDE boundary mismatch for {wid}: tsv={hex(fdes.get(start, 0))} vs {hex(end)}")
        target_body = read_va(data, sec_map, ".text", start, expected_len)
        target_bodies[wid] = target_body

        sym, src_body, rels = built_a[wid]
        if len(src_body) != expected_len:
            raise ValueError(f"{wid}: compiled len {len(src_body)} != target {expected_len}")

        cmp_res = byte_progress.compare(src_body, target_body, rels)
        if not cmp_res["relocation_qualified"]:
            raise ValueError(f"{wid}: NOT relocation_qualified: {cmp_res}")
        if cmp_res["equal_non_relocation_bytes"] != cmp_res["non_relocation_bytes"]:
            raise ValueError(f"{wid}: non-relocation byte diffs present")

        bound_rels = verify_reloc_destinations(spec, target_body, rels, sec_map, relative)
        verified_callers = verify_callers(spec, data, sec_map)

        offset_in_bin = len(bodies_buf)
        bodies_buf.extend(src_body)

        total_bytes += expected_len
        total_raw_equal += cmp_res["raw_equal_bytes"]
        total_nonrel += cmp_res["non_relocation_bytes"]
        total_relocs += len(rels)

        records_list.append(
            {
                "id": wid,
                "name": spec["name"],
                "label": spec["label"],
                "component": "consensus",
                "start": hex(start),
                "end": hex(end),
                "size": expected_len,
                "target_body_sha256": sha256(target_body),
                "source_symbol": sym,
                "source_body_sha256": sha256(src_body),
                "bodies_bin_offset": offset_in_bin,
                "raw_equal_bytes": cmp_res["raw_equal_bytes"],
                "non_relocation_bytes": cmp_res["non_relocation_bytes"],
                "equal_non_relocation_bytes": cmp_res["equal_non_relocation_bytes"],
                "relocation_count": len(rels),
                "relocation_bytes": cmp_res["relocation_bytes"],
                "relocation_qualified": cmp_res["relocation_qualified"],
                "callers": verified_callers,
                "relocations": bound_rels,
            }
        )

        window_entries.append(
            {
                "id": wid,
                "label": spec["label"],
                "component": "consensus",
                "target": "node115",
                "start": start,
                "end": end,
                "target_body_sha256": sha256(target_body),
                "source": {
                    "path": rel_bodies_path,
                    "encoding": "binary",
                    "offset": offset_in_bin,
                    "body_sha256": sha256(src_body),
                },
                "source_kind": "first-party clean-room rebuild",
                "boundary_basis": (
                    "Complete node #115 .eh_frame .text FDE matched 100.00% on all non-relocation bytes "
                    "by independent #![forbid(unsafe_code)] rustc 1.95.0 ThinLTO build with verified "
                    "consensus caller bindings and fixed-layout S+A-P relocations"
                ),
                "evidence": rel_records_path,
                "relocations": {
                    "path": rel_records_path,
                    "pointer": ["windows", len(records_list) - 1, "relocations"],
                },
            }
        )

    records_doc = {
        "work_item": HERE.name,
        "issue": 3926,
        "component": "consensus",
        "target": {
            "path": TARGET_REL,
            "size": TARGET_SIZE,
            "sha256": TARGET_SHA256,
        },
        "toolchain": {
            "rustc": rustc_ver,
            "flags": [
                "--target=x86_64-unknown-linux-gnu",
                "--edition=2021",
                "--crate-type=bin",
                "-Copt-level=3",
                "-Coverflow-checks=yes",
                "-Crelocation-model=pic",
                "-Clto=thin",
                "-Ccodegen-units=16",
            ],
            "allocator": "tikv-jemallocator =0.6.0 (pinned offline lockfile)",
            "forbid_unsafe_code": True,
            "deterministic_double_build": True,
        },
        "summary": {
            "fde_count": len(records_list),
            "total_bytes": total_bytes,
            "raw_equal_bytes": total_raw_equal,
            "non_relocation_bytes": total_nonrel,
            "equal_non_relocation_bytes": total_nonrel,
            "relocation_count": total_relocs,
            "relocation_qualified_count": len(records_list),
        },
        "windows": records_list,
    }

    bodies_bytes = bytes(bodies_buf)
    records_bytes = (json.dumps(records_doc, indent=2) + "\n").encode("utf-8")

    if args.write:
        (HERE / "bodies.bin").write_bytes(bodies_bytes)
        (HERE / "records.json").write_bytes(records_bytes)
    else:
        if (HERE / "bodies.bin").read_bytes() != bodies_bytes:
            raise ValueError("Committed bodies.bin does not match live deterministic build")
        if (HERE / "records.json").read_bytes() != records_bytes:
            raise ValueError("Committed records.json does not match live deterministic build")

    neg = run_negative_controls(built_a, target_bodies, window_entries)
    bw = _load_sharded_registry(REPO)

    delta = {
        "work_item": HERE.name,
        "issue": 3926,
        "evidence_sha256": {
            rel_records_path: sha256(records_bytes),
            rel_bodies_path: sha256(bodies_bytes),
        },
        "windows": registration_windows(window_entries, records_list, bw),
    }
    staged_summary = None
    if not args.skip_staged:
        staged_summary = validate_staged_delta(delta, bw)
    if args.delta_out is not None:
        args.delta_out.parent.mkdir(parents=True, exist_ok=True)
        args.delta_out.write_text(json.dumps(delta, indent=2) + "\n")

    if args.write:
        manifest_files = [
            "README.md",
            "bincode_fork.rs",
            "bodies.bin",
            "consensus_types.rs",
            "consensus_vec_decoders.rs",
            "records.json",
            "verify.py",
            "offline.log",
            "registration.log",
        ]
        lines = []
        for fn in manifest_files:
            p = HERE / fn
            if p.is_file():
                lines.append(f"{sha256(p.read_bytes())}  {fn}")
        (HERE / "MANIFEST.sha256").write_text("\n".join(lines) + "\n")

    print(
        f"VERIFIED {HERE.name}: {len(records_list)} FDEs, {total_bytes:,} B "
        f"({total_raw_equal:,} raw-equal, {total_nonrel:,}/{total_nonrel:,} non-reloc = 100.00%, "
        f"{total_relocs} relocs S+A-P verified); negative controls={neg}"
        + (
            f"; staged consensus={staged_summary['consensus_windows']}w/{staged_summary['consensus_bytes']:,}B"
            if staged_summary
            else ""
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
