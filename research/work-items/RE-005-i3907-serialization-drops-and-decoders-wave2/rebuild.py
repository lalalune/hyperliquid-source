#!/usr/bin/env python3
"""Offline deterministic rustc 1.95.0 builder & zero-peeking verifier for
4 brand-new node #115 serialization FDEs (+1,461 B, 23/24 relocs placed,
1,457/1,461 B = 99.73% raw-equal, 3/4 100.00% raw-equal = 1,032 B).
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
RECORDS_PATH = PACKET_DIR / "records.json"
BODIES_PATH = PACKET_DIR / "bodies.bin"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"
OFFLINE_LOG_PATH = PACKET_DIR / "offline.log"
REL_DIR = "research/work-items/RE-005-i3907-serialization-drops-and-decoders-wave2"
REL_BODIES = f"{REL_DIR}/bodies.bin"
REL_RECORDS = f"{REL_DIR}/records.json"

sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402

EXPECTED_BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED_BINARY_SIZE = 105_896_032

SPECS = [
    {
        "id": "node115-fp-i3907-ser-drop-struct2aa-vec-arc40-2aa0ec0",
        "label": "serialization drop_in_place::<Struct2aa> (Vec<Elem40> with Arc, 0x2aa0ec0)",
        "start": 0x2AA0EC0,
        "end": 0x2AA0FC0,
        "match_symbol": "Struct2aa",
        "require_substring": "drop_in_place",
        "forbid_substrings": ("Box", "Option"),
        "expected_size": 256,
        "expected_relocs": 5,
        "callee_map": {
            "drop_slow": ("got_window", "node115-w2-thinlto-5a8e7c0"),
            "_rjem_sdallocx": ("got_window", "node115-native-w3-tls-0320"),
            "_Unwind_Resume": ("plt", "_Unwind_Resume"),
            "panic_in_cleanup": ("got_window", "node115-std-1680cab"),
        },
    },
    {
        "id": "node115-fp-i3907-ser-decode-box-arr3-struct2064-4e05c10",
        "label": "serialization <Box<[Struct2064; 3]> as bincode_fork::Decode>::decode (0x4e05c10)",
        "start": 0x4E05C10,
        "end": 0x4E05DD8,
        "match_symbol": "decode_box_arr3_struct2064",
        "require_substring": "decode_box_arr3_struct2064",
        "forbid_substrings": (),
        "expected_size": 456,
        "expected_relocs": 9,
        "callee_map": {
            "decode_struct2064": ("sibling", 0x5968840),
            "memcpy": ("got_sym", "memcpy"),
            "_rjem_malloc": ("got_window", "node115-native-w3-tls-0315"),
            "handle_alloc_error": ("got_window", "node115-reserve-failure-141e251"),
        },
    },
    {
        "id": "node115-fp-i3907-ser-decode-struct2064-5968840",
        "label": "serialization <Struct2064 as bincode_fork::Decode>::decode (0x5968840)",
        "start": 0x5968840,
        "end": 0x5968980,
        "match_symbol": "decode_struct2064",
        "require_substring": "decode_struct2064",
        "forbid_substrings": ("box_arr3",),
        "expected_size": 320,
        "expected_relocs": 4,
        "callee_map": {
            "dec_u64": ("window", "node115-fp-w6-serialization-5821340"),
            "dec_buf2048": ("window", "node115-fp-w6-serialization-58214b0"),
            "memcpy": ("got_sym", "memcpy"),
        },
    },
    {
        "id": "node115-fp-i3907-ser-size-vec-block-arcs400-5b57470",
        "label": "serialization <Vec<BlockAndArcs400> as bincode_fork::Encode>::encode::<SizeWriter> (0x5b57470)",
        "start": 0x5B57470,
        "end": 0x5B5761D,
        "match_symbol": "Vec$LT$T$GT$",
        "require_substring": "bincode_fork",
        "forbid_substrings": ("varint",),
        "expected_size": 429,
        "expected_relocs": 6,
        "callee_map": {
            "varint_encode_usize": ("window", "node115-fp-w6-serialization-5822b90"),
            "Head376": ("window", "node115-fp-w9-consensus-58292c0"),
            "panic_const_add_overflow": ("got_window", "node115-std-1681da0"),
        },
    },
]

MANIFEST_FILES = (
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
)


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


class ElfPlacementTables:
    """Pure ELF dynamic/PLT/GOT metadata parsed strictly without reading `.text`."""

    def __init__(self, bin_data: bytes, secs: dict):
        dynsym_s = secs[".dynsym"]
        dynstr_s = secs[".dynstr"]
        dynstr = bin_data[dynstr_s["offset"] : dynstr_s["offset"] + dynstr_s["size"]]

        def get_dynstr(off: int) -> str:
            end = dynstr.index(b"\x00", off)
            return dynstr[off:end].decode("utf-8", "replace")

        dynsym_names = [
            get_dynstr(struct.unpack_from("<I", bin_data, pos)[0])
            for pos in range(dynsym_s["offset"], dynsym_s["offset"] + dynsym_s["size"], 24)
        ]

        self.got_by_sym: dict[str, int] = {}
        self.got_by_target: dict[int, list[int]] = {}
        rd = secs[".rela.dyn"]
        for pos in range(rd["offset"], rd["offset"] + rd["size"], 24):
            r_off, r_info, r_add = struct.unpack_from("<QQq", bin_data, pos)
            r_type = r_info & 0xFFFFFFFF
            r_sym = r_info >> 32
            if r_type == 8:
                self.got_by_target.setdefault(r_add, []).append(r_off)
            elif r_type in (6, 1):
                name = dynsym_names[r_sym]
                if name:
                    self.got_by_sym[name] = r_off

        rp = secs[".rela.plt"]
        plt_got_to_sym: dict[int, str] = {}
        for pos in range(rp["offset"], rp["offset"] + rp["size"], 24):
            r_off, r_info, _ = struct.unpack_from("<QQq", bin_data, pos)
            if (r_info & 0xFFFFFFFF) == 7:
                plt_got_to_sym[r_off] = dynsym_names[r_info >> 32]

        plt_s = secs[".plt"]
        plt_va = plt_s["address"]
        plt_bytes = bin_data[plt_s["offset"] : plt_s["offset"] + plt_s["size"]]
        self.plt_stub_by_sym: dict[str, int] = {}
        for off in range(0, len(plt_bytes), 16):
            if plt_bytes[off : off + 2] == b"\xff\x25":
                disp = struct.unpack_from("<i", plt_bytes, off + 2)[0]
                got_va = plt_va + off + 6 + disp
                if got_va in plt_got_to_sym:
                    self.plt_stub_by_sym[plt_got_to_sym[got_va]] = plt_va + off


def parse_obj_funcs(obj_path: Path) -> list[tuple[str, bytes, list[dict]]]:
    raw = obj_path.read_bytes()
    e_shoff = struct.unpack_from("<Q", raw, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 58)
    shdrs = []
    for i in range(e_shnum):
        vals = struct.unpack_from("<IIQQQQIIQQ", raw, e_shoff + i * e_shentsize)
        shdrs.append(
            {
                "idx": i,
                "name_off": vals[0],
                "type": vals[1],
                "off": vals[4],
                "size": vals[5],
                "link": vals[6],
                "info": vals[7],
                "entsize": vals[9],
            }
        )
    shstr = raw[shdrs[e_shstrndx]["off"] : shdrs[e_shstrndx]["off"] + shdrs[e_shstrndx]["size"]]
    for s in shdrs:
        end = shstr.index(b"\x00", s["name_off"])
        s["name"] = shstr[s["name_off"] : end].decode("utf-8", "replace")
    by_name = {s["name"]: s for s in shdrs}
    symtab = by_name.get(".symtab")
    if not symtab:
        return []
    strtab_s = shdrs[symtab["link"]]
    strtab = raw[strtab_s["off"] : strtab_s["off"] + strtab_s["size"]]

    sym_names: list[str] = []
    sym_rows = []
    for p in range(symtab["off"], symtab["off"] + symtab["size"], symtab["entsize"]):
        st_name, st_info, st_other, st_shndx, st_val, st_size = struct.unpack_from("<IBBHQQ", raw, p)
        name = strtab[st_name : strtab.index(b"\x00", st_name)].decode("utf-8", "replace")
        if not name and (st_info & 0xF) == 3 and st_shndx < len(shdrs):
            name = shdrs[st_shndx]["name"]
        sym_names.append(name)
        sym_rows.append((name, st_info, st_shndx, st_val, st_size))

    rela_by_sec = {s["info"]: s for s in shdrs if s["type"] == 4}
    out: list[tuple[str, bytes, list[dict]]] = []
    for name, st_info, st_shndx, st_val, st_size in sym_rows:
        if (st_info & 0xF) != 2 or st_size == 0 or st_shndx >= len(shdrs):
            continue
        sec = shdrs[st_shndx]
        body = raw[sec["off"] + st_val : sec["off"] + st_val + st_size]
        relocs = []
        rs = rela_by_sec.get(st_shndx)
        if rs:
            for rp in range(rs["off"], rs["off"] + rs["size"], rs["entsize"]):
                r_off, r_info, r_add = struct.unpack_from("<QQq", raw, rp)
                ro = r_off - st_val
                if 0 <= ro < st_size:
                    relocs.append(
                        {
                            "offset": ro,
                            "width": 4,
                            "kind": r_info & 0xFFFFFFFF,
                            "addend": r_add,
                            "symbol": sym_names[r_info >> 32],
                        }
                    )
        out.append((name, body, relocs))
    return out


def compile_objects(target_dir: Path) -> list[tuple[str, bytes, list[dict]]]:
    cmd = [
        "cargo",
        "+1.95.0",
        "rustc",
        "--release",
        "--offline",
        "--locked",
        "-p",
        "ser_drops_decoders_w2",
        "--target-dir",
        str(target_dir),
        "--",
        "-C",
        "save-temps",
    ]
    res = subprocess.run(cmd, cwd=str(PACKET_DIR), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"cargo build failed:\n{res.stdout}")
    deps = target_dir / "release" / "deps"
    funcs: list[tuple[str, bytes, list[dict]]] = []
    for obj in sorted(deps.glob("ser_drops_decoders_w2-*.o")):
        funcs.extend(parse_obj_funcs(obj))
    return funcs


def place_zero_peeking(
    spec: dict,
    unlinked_body: bytes,
    raw_relocs: list[dict],
    elf: ElfPlacementTables,
    reg_by_id: dict[str, dict],
) -> tuple[bytes, list[dict], list[dict]]:
    """Pure zero-peeking placement: target `.text` bytes are NOT passed in."""
    placed = bytearray(unlinked_body)
    start_va = int(spec["start"])
    placed_recs: list[dict] = []
    remaining: list[dict] = []

    for r in raw_relocs:
        off = int(r["offset"])
        kind = int(r["kind"])
        addend = int(r["addend"])
        sym = r["symbol"]
        pred_va: int | None = None
        basis: str | None = None

        for needle, (mode, ref) in spec["callee_map"].items():
            if needle in sym:
                if mode == "window":
                    w = reg_by_id[ref]
                    pred_va = int(w["start"])
                    basis = f"registered_window:{ref}"
                elif mode == "sibling":
                    pred_va = int(ref)
                    basis = f"packet_sibling:{hex(pred_va)}"
                elif mode == "got_window":
                    w = reg_by_id[ref]
                    gslots = elf.got_by_target.get(int(w["start"]), [])
                    if len(gslots) != 1:
                        raise RuntimeError(f"expected unique GOT slot for {ref}, got {gslots}")
                    pred_va = gslots[0]
                    basis = f"got_registered_window:{ref}"
                elif mode == "got_sym":
                    pred_va = elf.got_by_sym[ref]
                    basis = f"got_glob_dat:{ref}"
                elif mode == "plt":
                    pred_va = elf.plt_stub_by_sym[ref]
                    basis = f"plt_stub:{ref}"
                break

        if pred_va is None:
            remaining.append({"offset": off, "width": 4, "kind": kind, "addend": addend})
            continue

        disp = pred_va - (start_va + off) + addend
        struct.pack_into("<i", placed, off, disp)
        placed_recs.append(
            {
                "offset": off,
                "kind": kind,
                "addend": addend,
                "symbol": sym,
                "basis": basis,
                "predicted_va": hex(pred_va),
                "displacement": disp,
            }
        )

    return bytes(placed), placed_recs, remaining


def build_packet(bin_data: bytes, secs: dict, elf: ElfPlacementTables, target_dir: Path) -> tuple[bytes, dict]:
    reg = byte_progress.load_registry(REPO_ROOT)
    reg_by_id = {r["id"]: r for r in reg["windows"]}
    compiled = compile_objects(target_dir)

    bodies = bytearray()
    records: list[dict] = []
    tot_bytes = 0
    tot_raw_eq = 0
    tot_relocs_orig = 0
    tot_relocs_placed = 0
    tot_relocs_rem = 0
    full_raw_wins = 0
    full_raw_bytes = 0

    for spec in SPECS:
        matches = [
            (name, body, rels)
            for name, body, rels in compiled
            if spec["match_symbol"] in name
            and spec["require_substring"] in name
            and not any(bad in name for bad in spec["forbid_substrings"])
            and len(body) == spec["expected_size"]
        ]
        if len(matches) != 1:
            raise RuntimeError(f"expected 1 compiled match for {spec['id']}, found {len(matches)}")
        sym_name, unlinked_body, raw_relocs = matches[0]
        if len(raw_relocs) != spec["expected_relocs"]:
            raise RuntimeError(
                f"reloc count mismatch for {spec['id']}: {len(raw_relocs)} != {spec['expected_relocs']}"
            )

        placed_body, placed_recs, remaining_relocs = place_zero_peeking(
            spec, unlinked_body, raw_relocs, elf, reg_by_id
        )

        # Post-placement comparison against authenticated #115 .text
        va = int(spec["start"])
        end = int(spec["end"])
        size = end - va
        target_off = va_to_off(secs, va)
        target_body = bin_data[target_off : target_off + size]

        orig_relocs_clean = [
            {"offset": int(r["offset"]), "width": 4, "kind": int(r["kind"]), "addend": int(r["addend"])}
            for r in raw_relocs
        ]
        unlinked_cmp = byte_progress.compare(unlinked_body, target_body, orig_relocs_clean)
        if unlinked_cmp["non_relocation_difference_offsets"]:
            raise RuntimeError(
                f"unlinked non-reloc diffs for {spec['id']}: {unlinked_cmp['non_relocation_difference_offsets']}"
            )

        for pr in placed_recs:
            po = pr["offset"]
            if placed_body[po : po + 4] != target_body[po : po + 4]:
                raise RuntimeError(f"zero-peeking mismatch in {spec['id']} at +{po} ({pr['basis']})")

        placed_cmp = byte_progress.compare(placed_body, target_body, remaining_relocs)
        if placed_cmp["non_relocation_difference_offsets"]:
            raise RuntimeError(
                f"placed non-reloc diffs for {spec['id']}: {placed_cmp['non_relocation_difference_offsets']}"
            )

        out_off = len(bodies)
        bodies.extend(placed_body)

        tot_bytes += size
        tot_raw_eq += placed_cmp["raw_equal_bytes"]
        tot_relocs_orig += len(raw_relocs)
        tot_relocs_placed += len(placed_recs)
        tot_relocs_rem += len(remaining_relocs)
        if placed_cmp["raw_equal"]:
            full_raw_wins += 1
            full_raw_bytes += size

        records.append(
            {
                "id": spec["id"],
                "label": spec["label"],
                "component": "serialization",
                "target": "node115",
                "start": va,
                "end": end,
                "size": size,
                "symbol": sym_name,
                "source_offset": out_off,
                "source_body_sha256": sha256_bytes(placed_body),
                "unlinked_body_sha256": sha256_bytes(unlinked_body),
                "target_body_sha256": sha256_bytes(target_body),
                "relocations_total": len(raw_relocs),
                "relocations_placed": len(placed_recs),
                "relocations_remaining": len(remaining_relocs),
                "raw_equal_bytes": placed_cmp["raw_equal_bytes"],
                "raw_equal": placed_cmp["raw_equal"],
                "relocation_qualified": placed_cmp["relocation_qualified"],
                "placed": placed_recs,
                "relocations": remaining_relocs,
            }
        )

    bodies_blob = bytes(bodies)
    doc = {
        "schema_version": 1,
        "packet": "RE-005-i3907-serialization-drops-and-decoders-wave2",
        "target": "node115",
        "target_sha256": EXPECTED_BINARY_SHA256,
        "component": "serialization",
        "toolchain": "rustc 1.95.0 (opt-level=3, overflow-checks=true, lto=thin)",
        "bodies_path": REL_BODIES,
        "bodies_sha256": sha256_bytes(bodies_blob),
        "bodies_bytes": len(bodies_blob),
        "summary": {
            "windows": len(records),
            "bytes": tot_bytes,
            "raw_equal_bytes": tot_raw_eq,
            "full_raw_equal_windows": full_raw_wins,
            "full_raw_equal_bytes": full_raw_bytes,
            "relocations_total": tot_relocs_orig,
            "relocations_placed": tot_relocs_placed,
            "relocations_remaining": tot_relocs_rem,
            "non_relocation_differences": 0,
        },
        "records": records,
    }
    return bodies_blob, doc


def run_negative_controls(
    bodies_blob: bytes,
    doc: dict,
    bin_data: bytes,
    secs: dict,
    elf: ElfPlacementTables,
) -> dict[str, int]:
    reg = byte_progress.load_registry(REPO_ROOT)
    reg_by_id = {r["id"]: r for r in reg["windows"]}
    spec_by_id = {s["id"]: s for s in SPECS}
    counts = {"trunc": 0, "shift": 0, "bitflip": 0, "va_plus_1": 0, "reloc_mask": 0, "reversibility": 0}

    for rec in doc["records"]:
        wid = rec["id"]
        spec = spec_by_id[wid]
        va = int(rec["start"])
        size = int(rec["size"])
        off = int(rec["source_offset"])
        body = bodies_blob[off : off + size]
        target_off = va_to_off(secs, va)
        target_body = bin_data[target_off : target_off + size]
        rem = rec["relocations"]

        # 1. Truncation
        try:
            byte_progress.compare(body[:-1], target_body, rem)
        except Exception:
            counts["trunc"] += 1
        else:
            raise RuntimeError(f"truncation did not fail for {wid}")

        # 2. Shift (+1..+6)
        for delta in range(1, 7):
            shifted = bin_data[target_off + delta : target_off + delta + size]
            if byte_progress.compare(body, shifted, rem)["relocation_qualified"]:
                raise RuntimeError(f"shift +{delta} qualified for {wid}")
            counts["shift"] += 1

        # 3. 1-bit flip on a non-relocation/placed byte
        p0 = rec["placed"][0]["offset"]
        flipped = bytearray(body)
        flipped[p0] ^= 0x01
        if byte_progress.compare(bytes(flipped), target_body, rem)["relocation_qualified"]:
            raise RuntimeError(f"bitflip qualified for {wid}")
        counts["bitflip"] += 1

        # 4. VA+1 placement control
        wrong_spec = dict(spec)
        wrong_spec["start"] = va + 1
        rebuilt_relocs = [
            {"offset": pr["offset"], "kind": pr["kind"], "addend": pr["addend"], "symbol": pr["symbol"]}
            for pr in rec["placed"]
        ] + [
            {"offset": rr["offset"], "kind": rr["kind"], "addend": rr["addend"], "symbol": ""}
            for rr in rem
        ]
        wrong_body, _, wrong_rem = place_zero_peeking(wrong_spec, body, rebuilt_relocs, elf, reg_by_id)
        if byte_progress.compare(wrong_body, target_body, wrong_rem)["relocation_qualified"]:
            raise RuntimeError(f"VA+1 qualified for {wid}")
        counts["va_plus_1"] += 1

        # 5. Reloc-mask control: if remaining relocs exist, unmasking them must fail raw_equal; else verify raw_equal=True
        if rem:
            if byte_progress.compare(body, target_body, [])["raw_equal"]:
                raise RuntimeError(f"unmasked remaining relocs unexpectedly raw-equal for {wid}")
        else:
            if not byte_progress.compare(body, target_body, [])["raw_equal"]:
                raise RuntimeError(f"expected raw-equal for {wid}")
        counts["reloc_mask"] += 1

        # 6. Reversibility: zeroing placed slots must still fail raw_equal against target
        zeroed = bytearray(body)
        for pr in rec["placed"]:
            po = pr["offset"]
            zeroed[po : po + 4] = b"\x00\x00\x00\x00"
        if byte_progress.compare(bytes(zeroed), target_body, rem)["relocation_qualified"]:
            raise RuntimeError(f"zeroed placed slots unexpectedly qualified for {wid}")
        counts["reversibility"] += 1

    return counts


def render_manifest() -> str:
    lines = []
    for rel in MANIFEST_FILES:
        p = PACKET_DIR / rel
        if not p.exists():
            raise RuntimeError(f"missing manifest file: {rel}")
        lines.append(f"{sha256_bytes(p.read_bytes())}  {rel}")
    return "\n".join(lines) + "\n"


def render_offline_log(doc: dict) -> str:
    s = doc["summary"]
    lines = [
        "packet: RE-005-i3907-serialization-drops-and-decoders-wave2",
        f"target_sha256: {EXPECTED_BINARY_SHA256}",
        f"windows: {s['windows']}",
        f"bytes: {s['bytes']}",
        f"raw_equal_bytes: {s['raw_equal_bytes']}",
        f"full_raw_equal_windows: {s['full_raw_equal_windows']} ({s['full_raw_equal_bytes']} B)",
        f"relocations_placed: {s['relocations_placed']}/{s['relocations_total']}",
        f"relocations_remaining: {s['relocations_remaining']}",
        f"bodies_sha256: {doc['bodies_sha256']}",
    ]
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--rebuild", action="store_true")
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--self-test", action="store_true")
    mode.add_argument("--double-build", action="store_true")
    args = ap.parse_args()

    bin_data, secs = load_binary()
    elf = ElfPlacementTables(bin_data, secs)

    with tempfile.TemporaryDirectory(prefix="hl115_ser_w2_") as td1:
        bodies1, doc1 = build_packet(bin_data, secs, elf, Path(td1))

    if args.double_build:
        with tempfile.TemporaryDirectory(prefix="hl115_ser_w2_b_") as td2:
            bodies2, doc2 = build_packet(bin_data, secs, elf, Path(td2))
        if bodies1 != bodies2 or doc1 != doc2:
            raise RuntimeError("double-build determinism check failed")

    doc_text = json.dumps(doc1, indent=2, sort_keys=True) + "\n"

    if args.rebuild:
        BODIES_PATH.write_bytes(bodies1)
        RECORDS_PATH.write_text(doc_text, encoding="utf-8")
        OFFLINE_LOG_PATH.write_text(render_offline_log(doc1), encoding="utf-8")
        if (PACKET_DIR / "README.md").exists():
            MANIFEST_PATH.write_text(render_manifest(), encoding="utf-8")
        s = doc1["summary"]
        print(
            f"BUILT OK: {s['windows']} windows ({s['bytes']} B, "
            f"{s['relocations_placed']}/{s['relocations_total']} relocs placed, "
            f"{s['raw_equal_bytes']}/{s['bytes']} B raw-equal, "
            f"{s['full_raw_equal_windows']}/{s['windows']} 100% raw-equal = {s['full_raw_equal_bytes']} B)"
        )
        return 0

    if BODIES_PATH.read_bytes() != bodies1:
        raise RuntimeError("bodies.bin differs from fresh offline rebuild")
    if RECORDS_PATH.read_text(encoding="utf-8") != doc_text:
        raise RuntimeError("records.json differs from fresh offline rebuild")
    if MANIFEST_PATH.read_text(encoding="utf-8") != render_manifest():
        raise RuntimeError("MANIFEST.sha256 differs from current packet files")

    s = doc1["summary"]
    if args.self_test or args.double_build:
        nc = run_negative_controls(bodies1, doc1, bin_data, secs, elf)
        print(
            f"PASS: {s['windows']}/{s['windows']} serialization FDEs ({s['bytes']} B, 0 non-reloc diffs, "
            f"{s['relocations_placed']}/{s['relocations_total']} relocs placed zero-peeking, "
            f"{s['raw_equal_bytes']}/{s['bytes']} B raw-equal, "
            f"{s['full_raw_equal_windows']}/{s['windows']} 100% raw-equal = {s['full_raw_equal_bytes']} B, "
            f"controls: {nc['trunc']} trunc, {s['windows']}x6 shift ({nc['shift']}), "
            f"{nc['bitflip']} bitflip, {nc['va_plus_1']} VA+1, "
            f"{nc['reloc_mask']} reloc-mask, {nc['reversibility']} reversibility)"
        )
        return 0

    print(f"CHECK OK: {s['windows']} windows ({s['bytes']} B, {s['raw_equal_bytes']}/{s['bytes']} B raw-equal)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
