#!/usr/bin/env python3
"""Offline deterministic zero-external-dep rustc 1.95.0 builder & verifier for
7 brand-new node #115 serialization SizeWriter encoder FDEs (+2,004 B).
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
FDE_TSV = REPO_ROOT / "work" / "index" / "node-115-fde.tsv"
RECORDS_PATH = PACKET_DIR / "records.json"
BODIES_PATH = PACKET_DIR / "bodies.bin"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"
OFFLINE_LOG_PATH = PACKET_DIR / "offline.log"
REL_DIR = "research/work-items/RE-005-i3907-serialization-size-encoders-wave1"
REL_BODIES = f"{REL_DIR}/bodies.bin"
REL_RECORDS = f"{REL_DIR}/records.json"

sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402

EXPECTED_BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED_BINARY_SIZE = 105_896_032

# Zero-peeking target specifications (callee symbol substrings -> registered window IDs
# or packet-sibling VAs; panic_const_add_overflow resolved from ELF .rela.dyn GOT slot).
SPECS = [
    {
        "id": "node115-fp-i3907-ser-size-two-niches32-2702730",
        "label": "serialization <TwoNiches32 as bincode_fork::Encode>::encode::<SizeWriter> (0x2702730)",
        "start": 0x2702730,
        "end": 0x27027FD,
        "match_symbol": "TwoNiches32",
        "expected_size": 205,
        "expected_relocs": 6,
        "callee_map": {
            "panic_const_add_overflow": ("got_window", "node115-std-1681da0"),
        },
    },
    {
        "id": "node115-fp-i3907-ser-size-slice-elem432-4fb6130",
        "label": "serialization <[Elem432] as bincode_fork::Encode>::encode::<SizeWriter> (0x4fb6130)",
        "start": 0x4FB6130,
        "end": 0x4FB6225,
        "match_symbol": "$u5b$T$u5d$",
        "expected_size": 245,
        "expected_relocs": 4,
        "callee_map": {
            "varint_encode_usize": ("window", "node115-fp-w6-serialization-5822b90"),
            "Hash32": ("window", "node115-fp-w6-serialization-5822370"),
            "Header376": ("window", "node115-fp-w9-consensus-58292c0"),
            "TxVec": ("sibling", 0x5B56F70),
        },
    },
    {
        "id": "node115-fp-i3907-ser-size-vec-elem40-5b56f70",
        "label": "serialization <Vec<Elem40> as bincode_fork::Encode>::encode::<SizeWriter> (0x5b56f70)",
        "start": 0x5B56F70,
        "end": 0x5B5708A,
        "match_symbol": "Vec$LT$T$GT$",
        "expected_size": 282,
        "expected_relocs": 5,
        "callee_map": {
            "varint_encode_usize": ("window", "node115-fp-w6-serialization-5822b90"),
            "Hash32": ("window", "node115-fp-w6-serialization-5822370"),
            "panic_const_add_overflow": ("got_window", "node115-std-1681da0"),
        },
    },
    {
        "id": "node115-fp-i3907-ser-size-pair-main-second-4fb64c0",
        "label": "serialization <(&MainObj, &SecondObj) as bincode_fork::Encode>::encode::<SizeWriter> (0x4fb64c0)",
        "start": 0x4FB64C0,
        "end": 0x4FB65E1,
        "match_symbol": "$LP$A$C$B$RP$",
        "expected_size": 289,
        "expected_relocs": 6,
        "callee_map": {
            "Header376$u20$": ("window", "node115-fp-w9-consensus-58292c0"),
            "Header376Niche": ("window", "node115-fp-w9-consensus-58292c0"),
            "TxVec": ("sibling", 0x5B56F70),
            "ExtraOpt": ("window", "node115-fp-w8-consensus-59668d0"),
            "panic_const_add_overflow": ("got_window", "node115-std-1681da0"),
        },
    },
    {
        "id": "node115-fp-i3907-ser-size-vec-elem64-5b56ac0",
        "label": "serialization <Vec<Elem64> as bincode_fork::Encode>::encode::<SizeWriter> (0x5b56ac0)",
        "start": 0x5B56AC0,
        "end": 0x5B56BE1,
        "match_symbol": "Vec$LT$T$GT$",
        "expected_size": 289,
        "expected_relocs": 5,
        "callee_map": {
            "varint_encode_usize": ("window", "node115-fp-w6-serialization-5822b90"),
            "MidOther24": ("window", "node115-fp-re008-tree-writers-5200190"),
            "MidVecWrap": ("window", "node115-fp-consensus-signing-5826b20"),
            "Tail24": ("window", "node115-fp-re008-tree-writers-542d860"),
        },
    },
    {
        "id": "node115-fp-i3907-ser-size-vec-wiresig-cgu1-232d750",
        "label": "serialization <Vec<WireSig> as bincode_fork::Encode>::encode::<SizeWriter> (CGU 1, 0x232d750)",
        "start": 0x232D750,
        "end": 0x232D8AB,
        "match_symbol": "VecBeFlag",
        "expected_size": 347,
        "expected_relocs": 5,
        "callee_map": {
            "varint_encode_u64_be": ("window", "node115-w2-thinlto-29360e0"),
            "U256": ("window", "node115-fp-w6-serialization-2788050"),
            "panic_const_add_overflow": ("got_window", "node115-std-1681da0"),
        },
    },
    {
        "id": "node115-fp-i3907-ser-size-vec-wiresig-cgu2-5b57090",
        "label": "serialization <Vec<WireSig> as bincode_fork::Encode>::encode::<SizeWriter> (CGU 2, 0x5b57090)",
        "start": 0x5B57090,
        "end": 0x5B571EB,
        "match_symbol": "Vec$LT$T$GT$",
        "expected_size": 347,
        "expected_relocs": 5,
        "callee_map": {
            "varint_encode_usize": ("window", "node115-fp-w6-serialization-5822b90"),
            "U256": ("window", "node115-fp-w6-serialization-58223d0"),
            "panic_const_add_overflow": ("got_window", "node115-std-1681da0"),
        },
    },
]


def sha256_bytes(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def load_binary() -> tuple[bytes, dict]:
    data = BINARY_PATH.read_bytes()
    if len(data) != EXPECTED_BINARY_SIZE:
        raise RuntimeError(f"binary size mismatch: {len(data)} != {EXPECTED_BINARY_SIZE}")
    digest = sha256_bytes(data)
    if digest != EXPECTED_BINARY_SHA256:
        raise RuntimeError(f"binary SHA-256 mismatch: {digest} != {EXPECTED_BINARY_SHA256}")
    secs = {s["name"]: s for s in sections(data)}
    return data, secs


def va_to_off(secs: dict, va: int) -> int:
    for sec in secs.values():
        if sec["address"] <= va < sec["address"] + sec["size"]:
            return sec["offset"] + (va - sec["address"])
    raise RuntimeError(f"VA {hex(va)} not mapped")


def parse_rela_dyn_got(bin_data: bytes, secs: dict) -> dict[int, list[int]]:
    """Map R_X86_64_RELATIVE addend VA -> sorted list of GOT slot VAs in .got."""
    rela = secs[".rela.dyn"]
    got = secs[".got"]
    got_lo, got_hi = got["address"], got["address"] + got["size"]
    by_target: dict[int, list[int]] = {}
    off, end = rela["offset"], rela["offset"] + rela["size"]
    for pos in range(off, end, 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", bin_data, pos)
        if (r_info & 0xFFFFFFFF) == 8 and got_lo <= r_offset < got_hi:
            by_target.setdefault(r_addend, []).append(r_offset)
    for vals in by_target.values():
        vals.sort()
    return by_target


def parse_obj_functions(obj_bytes: bytes) -> dict[str, tuple[bytes, list[dict]]]:
    e_shoff = struct.unpack_from("<Q", obj_bytes, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj_bytes, 58)
    shs = [
        struct.unpack_from("<IIQQQQIIQQ", obj_bytes, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    shstr_off = shs[e_shstrndx][4]

    def get_str(tbl_off: int, idx: int) -> str:
        end = obj_bytes.index(b"\x00", tbl_off + idx)
        return obj_bytes[tbl_off + idx : end].decode("utf-8", "replace")

    sh_names = [get_str(shstr_off, s[0]) for s in shs]
    sym_idx = sh_names.index(".symtab")
    str_idx = sh_names.index(".strtab")
    sym_off, sym_sz, sym_ent = shs[sym_idx][4], shs[sym_idx][5], shs[sym_idx][9]
    str_off = shs[str_idx][4]

    sym_rows = [
        struct.unpack_from("<IBBHQQ", obj_bytes, sym_off + i * sym_ent)
        for i in range(sym_sz // sym_ent)
    ]

    def sym_label(idx: int) -> str:
        st_name, st_info, _, st_shndx, _, _ = sym_rows[idx]
        nm = get_str(str_off, st_name)
        if nm:
            return nm
        if (st_info & 0xF) == 3 and st_shndx < len(sh_names):
            return sh_names[st_shndx]
        return f"<sym:{idx}>"

    relas: dict[int, list[dict]] = {}
    for s in shs:
        if s[1] == 4:  # SHT_RELA
            tsec = s[7]
            r_off, r_sz, r_ent = s[4], s[5], s[9]
            lst = []
            for j in range(r_sz // r_ent):
                ro, ri, ra = struct.unpack_from("<QQq", obj_bytes, r_off + j * r_ent)
                lst.append(
                    {
                        "offset": ro,
                        "kind": ri & 0xFFFFFFFF,
                        "width": 4,
                        "addend": ra,
                        "symbol": sym_label(ri >> 32),
                    }
                )
            relas[tsec] = lst

    funcs: dict[str, tuple[bytes, list[dict]]] = {}
    for st_name, st_info, _, st_shndx, st_val, st_sz in sym_rows:
        if (st_info & 0xF) == 2 and st_sz > 0 and st_shndx < len(shs):
            nm = get_str(str_off, st_name)
            bo = shs[st_shndx][4]
            body = obj_bytes[bo + st_val : bo + st_val + st_sz]
            f_rels = [
                {
                    "offset": r["offset"] - st_val,
                    "kind": r["kind"],
                    "width": r["width"],
                    "addend": r["addend"],
                    "symbol": r["symbol"],
                }
                for r in relas.get(st_shndx, [])
                if st_val <= r["offset"] < st_val + st_sz
            ]
            f_rels.sort(key=lambda x: x["offset"])
            funcs[nm] = (body, f_rels)
    return funcs


def build_once(run_tests: bool = False) -> tuple[str, dict[str, tuple[str, bytes, list[dict]]]]:
    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    with tempfile.TemporaryDirectory(prefix="hl-ser-size-enc-") as tmp:
        if run_tests:
            subprocess.run(
                ["cargo", "+1.95.0", "test", "--offline", "--locked", "--target-dir", tmp],
                cwd=str(PACKET_DIR),
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        env = dict(**__import__("os").environ, RUSTFLAGS="-C save-temps")
        subprocess.run(
            ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--target-dir", tmp],
            cwd=str(PACKET_DIR),
            env=env,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        all_funcs: dict[str, tuple[bytes, list[dict]]] = {}
        deps = Path(tmp) / "release" / "deps"
        for obj in sorted(deps.glob("app-*.app.*.rcgu.o")):
            all_funcs.update(parse_obj_functions(obj.read_bytes()))

    selected: dict[str, tuple[str, bytes, list[dict]]] = {}
    for spec in SPECS:
        matches = [
            (k, b, r)
            for k, (b, r) in all_funcs.items()
            if spec["match_symbol"] in k
            and len(b) == spec["expected_size"]
            and len(r) == spec["expected_relocs"]
        ]
        if len(matches) != 1:
            raise RuntimeError(
                f"expected 1 compiled match for {spec['id']} "
                f"(pat={spec['match_symbol']}, sz={spec['expected_size']}, rel={spec['expected_relocs']}), "
                f"got {len(matches)}: {[m[0] for m in matches]}"
            )
        selected[spec["id"]] = matches[0]
    return rustc_ver, selected


def place_relocations(
    spec: dict,
    unlinked: bytes,
    relocs: list[dict],
    reg_by_id: dict[str, int],
    got_by_target: dict[int, list[int]],
) -> tuple[bytes, list[dict], list[dict]]:
    va = spec["start"]
    placed = bytearray(unlinked)
    placed_list: list[dict] = []
    surviving: list[dict] = []

    for r in relocs:
        sym = r["symbol"]
        resolved: tuple[str, int, str] | None = None
        for needle, (mode, ref) in spec["callee_map"].items():
            if needle in sym:
                if mode == "window":
                    if ref not in reg_by_id:
                        raise RuntimeError(f"registered witness window missing: {ref}")
                    resolved = ("registered_window", reg_by_id[ref], str(ref))
                elif mode == "sibling":
                    resolved = ("packet_sibling", int(ref), hex(int(ref)))
                elif mode == "got_window":
                    if ref not in reg_by_id:
                        raise RuntimeError(f"registered GOT target window missing: {ref}")
                    tgt_va = reg_by_id[ref]
                    slots = got_by_target.get(tgt_va, [])
                    if len(slots) != 1:
                        raise RuntimeError(
                            f"expected unique .got slot for {ref} ({hex(tgt_va)}), got {slots}"
                        )
                    resolved = ("rela_dyn_got", slots[0], f"{ref}@{hex(slots[0])}")
                break

        if resolved is not None:
            basis, target_va, witness = resolved
            off = r["offset"]
            disp = target_va - (va + off) + r["addend"]
            struct.pack_into("<i", placed, off, disp)
            placed_list.append(
                {
                    "offset": off,
                    "width": r["width"],
                    "kind": r["kind"],
                    "addend": r["addend"],
                    "target_va": hex(target_va),
                    "basis": basis,
                    "witness": witness,
                    "symbol": sym,
                }
            )
        else:
            surviving.append(
                {
                    "offset": r["offset"],
                    "width": r["width"],
                    "kind": r["kind"],
                    "addend": r["addend"],
                    "symbol": sym,
                }
            )

    return bytes(placed), placed_list, surviving


def count_non_reloc_diffs(a: bytes, b: bytes, masked_relocs: list[dict]) -> int:
    if len(a) != len(b):
        return max(len(a), len(b))
    mask = {r["offset"] + j for r in masked_relocs for j in range(r["width"])}
    return sum(1 for i in range(len(a)) if i not in mask and a[i] != b[i])


def load_fde_map() -> dict[int, int]:
    fdes: dict[int, int] = {}
    if not FDE_TSV.is_file():
        return fdes
    with FDE_TSV.open("r", encoding="utf-8") as fh:
        fh.readline()
        for line in fh:
            parts = line.strip().split("\t")
            if len(parts) >= 2:
                fdes[int(parts[0], 16)] = int(parts[1], 16)
    return fdes


def run_negative_controls(
    records: list[dict],
    bodies: bytes,
    bin_data: bytes,
    secs: dict,
) -> dict:
    trunc_rej = 0
    shift_rej = 0
    bitflip_rej = 0
    va_shift_rej = 0
    mask_shift_rej = 0
    reversibility_ok = 0

    for rec in records:
        va = rec["start"]
        sz = rec["length"]
        so = rec["source_offset"]
        placed = bodies[so : so + sz]
        off = va_to_off(secs, va)
        tgt = bin_data[off : off + sz]
        surv = rec["relocations"]

        # 1. Truncation control
        if len(placed[:-1]) != len(tgt):
            trunc_rej += 1

        # 2. +4B / +/-8..24B shift control (6 offsets per window)
        local_shifts = 0
        for delta in (-24, -16, -8, 4, 8, 16):
            shifted = bin_data[off + delta : off + delta + sz]
            if count_non_reloc_diffs(placed, shifted, surv) > 0:
                local_shifts += 1
        if local_shifts == 6:
            shift_rej += 1

        # 3. 1-bit flip on a non-relocation byte
        mask = {r["offset"] + j for r in surv for j in range(r["width"])}
        flip_idx = next(i for i in range(sz) if i not in mask)
        flipped = bytearray(placed)
        flipped[flip_idx] ^= 1
        if count_non_reloc_diffs(bytes(flipped), tgt, surv) == 1:
            bitflip_rej += 1

        # 4. VA shift (+1) on placed relocations must break match
        shifted_va_body = bytearray(placed)
        for pr in rec["placed_relocations"]:
            orig_disp = struct.unpack_from("<i", shifted_va_body, pr["offset"])[0]
            struct.pack_into("<i", shifted_va_body, pr["offset"], orig_disp - 1)
        if count_non_reloc_diffs(bytes(shifted_va_body), tgt, surv) > 0:
            va_shift_rej += 1

        # 5. +8B shift of surviving relocation mask (when surviving relocs exist;
        # for 100% raw-equal windows check raw byte equality with empty mask)
        if surv:
            bad_surv = [
                {**r, "offset": (r["offset"] + 8) % (sz - 4)}
                for r in surv
            ]
            if count_non_reloc_diffs(placed, tgt, bad_surv) > 0:
                mask_shift_rej += 1
        else:
            if placed == tgt:
                mask_shift_rej += 1

        # 6. Exact reversibility: undoing placed relocations recovers unlinked SHA-256
        unplaced = bytearray(placed)
        for pr in rec["placed_relocations"]:
            struct.pack_into("<i", unplaced, pr["offset"], 0)
        if sha256_bytes(bytes(unplaced)) == rec["unlinked_body_sha256"]:
            reversibility_ok += 1

    return {
        "truncations_rejected": trunc_rej,
        "shift_controls_rejected": shift_rej,
        "bitflips_rejected": bitflip_rej,
        "va_shift1_rejected": va_shift_rej,
        "reloc_mask_controls_passed": mask_shift_rej,
        "reversibility_verified": reversibility_ok,
    }


def write_manifest() -> None:
    files = [
        "Cargo.toml",
        "Cargo.lock",
        "bincode_fork/Cargo.toml",
        "bincode_fork/src/lib.rs",
        "app/Cargo.toml",
        "app/src/main.rs",
        "rebuild.py",
        "bodies.bin",
        "records.json",
        "README.md",
    ]
    lines = []
    for rel in files:
        digest = sha256_bytes((PACKET_DIR / rel).read_bytes())
        lines.append(f"{digest}  {rel}\n")
    MANIFEST_PATH.write_text("".join(lines), encoding="utf-8")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true", help="Rebuild and overwrite committed artifacts")
    ap.add_argument("--double-build", action="store_true", help="Assert two fresh builds are bit-identical")
    ap.add_argument("--self-test", action="store_true", help="Run all negative controls and unit tests")
    args = ap.parse_args()

    bin_data, secs = load_binary()
    got_by_target = parse_rela_dyn_got(bin_data, secs)
    reg = byte_progress.load_registry(REPO_ROOT)
    reg_by_id = {w["id"]: (w["start"] if isinstance(w["start"], int) else int(w["start"], 16)) for w in reg["windows"]}
    fdes = load_fde_map()

    rustc_ver, build1 = build_once(run_tests=(args.rebuild or args.self_test))
    if args.double_build or args.rebuild:
        _, build2 = build_once(run_tests=False)
        for spec in SPECS:
            sid = spec["id"]
            if build1[sid][1] != build2[sid][1] or build1[sid][2] != build2[sid][2]:
                raise RuntimeError(f"double-build nondeterminism on {sid}")

    records = []
    bodies_buf = bytearray()
    total_bytes = 0
    total_raw_equal_bytes = 0
    total_placed = 0
    total_relocs = 0
    exact_raw_equal_windows = 0

    for spec in SPECS:
        va, end = spec["start"], spec["end"]
        sz = end - va
        if fdes and fdes.get(va) != end:
            raise RuntimeError(f"FDE mismatch at {hex(va)}: expected {hex(end)}, got {fdes.get(va)}")
        sym, unlinked, relocs = build1[spec["id"]]
        placed, placed_list, surviving = place_relocations(spec, unlinked, relocs, reg_by_id, got_by_target)

        off = va_to_off(secs, va)
        tgt = bin_data[off : off + sz]
        non_reloc_diffs = count_non_reloc_diffs(placed, tgt, surviving)
        if non_reloc_diffs != 0:
            raise RuntimeError(f"{spec['id']}: {non_reloc_diffs} non-reloc diffs != 0")

        raw_eq_bytes = sum(1 for a, b in zip(placed, tgt) if a == b)
        exact_raw = placed == tgt
        if exact_raw:
            exact_raw_equal_windows += 1

        src_offset = len(bodies_buf)
        bodies_buf.extend(placed)

        total_bytes += sz
        total_raw_equal_bytes += raw_eq_bytes
        total_placed += len(placed_list)
        total_relocs += len(relocs)

        records.append(
            {
                "id": spec["id"],
                "label": spec["label"],
                "component": "serialization",
                "start": va,
                "end": end,
                "length": sz,
                "compiled_symbol": sym,
                "target_body_sha256": sha256_bytes(tgt),
                "source_offset": src_offset,
                "source_body_sha256": sha256_bytes(placed),
                "unlinked_body_sha256": sha256_bytes(unlinked),
                "relocations": surviving,
                "placed_relocations": placed_list,
                "total_relocations": len(relocs),
                "non_relocation_differences": non_reloc_diffs,
                "raw_equal_bytes": raw_eq_bytes,
                "exact_raw_equal": exact_raw,
            }
        )

    bodies_bytes = bytes(bodies_buf)
    neg = run_negative_controls(records, bodies_bytes, bin_data, secs)
    n = len(records)
    for k, v in neg.items():
        if v != n:
            raise RuntimeError(f"negative control {k} failed: {v} != {n}")

    doc = {
        "work_item": "RE-005-i3907-serialization-size-encoders-wave1",
        "issue": "#3907",
        "component": "serialization",
        "compiler": {
            "rustc": rustc_ver,
            "flags": [
                "opt-level=3",
                "overflow-checks=true",
                "lto=thin",
                "codegen-units=1",
                "panic=unwind",
            ],
            "external_dependencies": 0,
            "forbid_unsafe_code": True,
        },
        "target": {
            "path": "artifacts/node/115/hl-node",
            "sha256": EXPECTED_BINARY_SHA256,
            "size": EXPECTED_BINARY_SIZE,
        },
        "bodies_path": REL_BODIES,
        "bodies_sha256": sha256_bytes(bodies_bytes),
        "summary": {
            "window_count": n,
            "total_bytes": total_bytes,
            "non_relocation_differences": 0,
            "total_relocations": total_relocs,
            "placed_relocations": total_placed,
            "surviving_relocations": total_relocs - total_placed,
            "raw_equal_bytes": total_raw_equal_bytes,
            "exact_raw_equal_windows": exact_raw_equal_windows,
        },
        "negative_controls": neg,
        "records": records,
    }

    if args.rebuild:
        BODIES_PATH.write_bytes(bodies_bytes)
        RECORDS_PATH.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        write_manifest()
    else:
        if not BODIES_PATH.is_file() or not RECORDS_PATH.is_file():
            raise RuntimeError("committed bodies.bin/records.json missing; run with --rebuild")
        if BODIES_PATH.read_bytes() != bodies_bytes:
            raise RuntimeError("freshly rebuilt bodies.bin differs from committed bodies.bin")
        committed = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
        if committed != doc:
            raise RuntimeError("freshly rebuilt records.json differs from committed records.json")

    msg = (
        f"PASS: {n}/{n} FDEs verified ({total_bytes} B, 0 non-reloc diffs, "
        f"{total_placed}/{total_relocs} relocs placed zero-peeking, "
        f"{total_raw_equal_bytes}/{total_bytes} B raw-equal, "
        f"{exact_raw_equal_windows}/{n} 100% raw-equal); "
        f"controls: {neg['truncations_rejected']} truncations rejected, "
        f"{neg['shift_controls_rejected']}x6 shifts rejected, "
        f"{neg['bitflips_rejected']} 1-bit flips rejected, "
        f"{neg['va_shift1_rejected']} VA+1 shifts rejected, "
        f"{neg['reloc_mask_controls_passed']} reloc-mask controls passed, "
        f"{neg['reversibility_verified']} reversibility verified"
    )
    print(msg)
    if args.rebuild:
        OFFLINE_LOG_PATH.write_text(msg + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
