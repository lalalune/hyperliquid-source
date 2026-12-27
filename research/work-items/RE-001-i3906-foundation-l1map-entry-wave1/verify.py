#!/usr/bin/env python3
"""Deterministic verifier & builder for RE-001-i3906-foundation-l1map-entry-wave1 (node #115).

Rebuilds the clean-room `#![forbid(unsafe_code)]` Rust sources (`crate/src/lib.rs` and
`crate_two/{a,b}.rs`, zero external dependencies) with `rustc +1.95.0`, verifies exact
zero-diff relocation-qualified matches against all 13 uncovered first-party
`base/src/l1_map/entry.rs` `.eh_frame` `.text` FDE extents in node #115, verifies
`.data.rel.ro` `core::panic::Location` attribution (`base/src/l1_map/entry.rs`), and
runs 4-class negative controls (`bit_flip`, `reloc_shift`, `bad_kind`, `truncation`).

Modes:
  --write           rebuild, verify, write bodies.bin, records.json, MANIFEST.sha256
  --double-build    with --write or --verify: compile twice into separate tempdirs and
                    assert byte-identical compiled bodies & relocations
  --self-test       offline verification from committed bodies.bin + records.json + target
                    (no compiler required; prints deterministic JSON summary)
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def find_repo_root(start: Path) -> Path:
    for p in (start, *start.parents):
        if (p / "tools" / "byte_progress.py").is_file() and (
            p / "artifacts" / "node" / "115" / "hl-node"
        ).is_file():
            return p
    raise RuntimeError("repository root not found")


ROOT = find_repo_root(HERE)
sys.path.insert(0, str(ROOT / "tools"))

import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

WORK_ITEM = "RE-001-i3906-foundation-l1map-entry-wave1"
PACKET_REL = f"research/work-items/{WORK_ITEM}"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
LOCATION_FILE = "base/src/l1_map/entry.rs"
SUPPORTED_RELOCS = (2, 4, 9, 41, 42)

# Exact 13 target FDEs, sorted by start VA
TARGET_SPECS = [
    {
        "id": "node115-foundation-i3906-l1map-w1-0x2422a40",
        "start": 0x2422A40,
        "end": 0x2422B66,
        "lane": "two_crate",
        "symbol_substr": "od_v272",
        "label": "foundation base/src/l1_map/entry.rs Entry::or_default<(), V272> (CGU 1)",
    },
    {
        "id": "node115-foundation-i3906-l1map-w1-0x2424a20",
        "start": 0x2424A20,
        "end": 0x2424C2F,
        "lane": "one_crate",
        "symbol_substr": "or_insert",
        "label": "foundation base/src/l1_map/entry.rs Entry::or_insert<[u64; 4], V72UnwindDrop>",
    },
    {
        "id": "node115-foundation-i3906-l1map-w1-0x3f14dc0",
        "start": 0x3F14DC0,
        "end": 0x3F14F1A,
        "lane": "two_crate",
        "symbol_substr": "od_vd2_8",
        "label": "foundation base/src/l1_map/entry.rs Entry::or_default<(), (VecDeque<u64>, VecDeque<u64>)>",
    },
    {
        "id": "node115-foundation-i3906-l1map-w1-0x3f15c10",
        "start": 0x3F15C10,
        "end": 0x3F15DB0,
        "lane": "one_crate",
        "symbol_substr": "or_default",
        "label": "foundation base/src/l1_map/entry.rs Entry::or_default<K16E2, V32Exact>",
    },
    {
        "id": "node115-foundation-i3906-l1map-w1-0x3f164a0",
        "start": 0x3F164A0,
        "end": 0x3F166D0,
        "lane": "one_crate",
        "symbol_substr": "or_default",
        "label": "foundation base/src/l1_map/entry.rs Entry::or_default<K64E6, V72>",
    },
    {
        "id": "node115-foundation-i3906-l1map-w1-0x3f16f70",
        "start": 0x3F16F70,
        "end": 0x3F170CA,
        "lane": "two_crate",
        "symbol_substr": "od_vd2_4",
        "label": "foundation base/src/l1_map/entry.rs Entry::or_default<(), (VecDeque<u32>, VecDeque<u32>)>",
    },
    {
        "id": "node115-foundation-i3906-l1map-w1-0x3f17750",
        "start": 0x3F17750,
        "end": 0x3F178AA,
        "lane": "two_crate",
        "symbol_substr": "od_vd2_1",
        "label": "foundation base/src/l1_map/entry.rs Entry::or_default<(), (VecDeque<u8>, VecDeque<u8>)> (CGU 1)",
    },
    {
        "id": "node115-foundation-i3906-l1map-w1-0x3f17f20",
        "start": 0x3F17F20,
        "end": 0x3F1807A,
        "lane": "two_crate",
        "symbol_substr": "od_vd2_1",
        "label": "foundation base/src/l1_map/entry.rs Entry::or_default<(), (VecDeque<u8>, VecDeque<u8>)> (CGU 2)",
    },
    {
        "id": "node115-foundation-i3906-l1map-w1-0x3f18320",
        "start": 0x3F18320,
        "end": 0x3F184B4,
        "lane": "one_crate",
        "symbol_substr": "or_default_vi",
        "label": "foundation base/src/l1_map/entry.rs Entry::or_default<K16ReprU8, Vec<u64>> (CGU 1)",
    },
    {
        "id": "node115-foundation-i3906-l1map-w1-0x3f184c0",
        "start": 0x3F184C0,
        "end": 0x3F185D8,
        "lane": "two_crate",
        "symbol_substr": "od_v40",
        "label": "foundation base/src/l1_map/entry.rs Entry::or_default<(), V40FlagFirst>",
    },
    {
        "id": "node115-foundation-i3906-l1map-w1-0x3f18ca0",
        "start": 0x3F18CA0,
        "end": 0x3F18E48,
        "lane": "one_crate",
        "symbol_substr": "or_default",
        "label": "foundation base/src/l1_map/entry.rs Entry::or_default<u64, V88>",
    },
    {
        "id": "node115-foundation-i3906-l1map-w1-0x3f18f90",
        "start": 0x3F18F90,
        "end": 0x3F19124,
        "lane": "one_crate",
        "symbol_substr": "or_default_vi",
        "label": "foundation base/src/l1_map/entry.rs Entry::or_default<K16ReprU8, Vec<u64>> (CGU 2)",
    },
    {
        "id": "node115-foundation-i3906-l1map-w1-0x4da5820",
        "start": 0x4DA5820,
        "end": 0x4DA5946,
        "lane": "two_crate",
        "symbol_substr": "od_v272",
        "label": "foundation base/src/l1_map/entry.rs Entry::or_default<(), V272> (CGU 2)",
    },
]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_target() -> tuple[bytes, dict, dict[int, int], set[int]]:
    img = (ROOT / TARGET_REL).read_bytes()
    if len(img) != TARGET_SIZE or sha256(img) != TARGET_SHA256:
        raise RuntimeError("node #115 target digest or size mismatch")
    secs = sections(img)
    text = next(s for s in secs if s["name"] == ".text")
    rela_dyn = next(s for s in secs if s["name"] == ".rela.dyn")

    # Program headers for vaddr -> file offset
    e_phoff = struct.unpack_from("<Q", img, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", img, 54)
    segs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, _, p_offset, p_vaddr, _, p_filesz, _, _ = struct.unpack_from(
            "<IIQQQQQQ", img, off
        )
        if p_type == 1:
            segs.append((p_vaddr, p_vaddr + p_filesz, p_offset))

    def v2f(va: int) -> int | None:
        for s0, e0, o0 in segs:
            if s0 <= va < e0:
                return o0 + (va - s0)
        return None

    # Find all core::panic::Location structs pointing to base/src/l1_map/entry.rs
    needle = LOCATION_FILE.encode("ascii")
    str_vas: set[int] = set()
    pos = 0
    while True:
        idx = img.find(needle, pos)
        if idx < 0:
            break
        for s0, e0, o0 in segs:
            if o0 <= idx < o0 + (e0 - s0):
                str_vas.add(s0 + (idx - o0))
                break
        pos = idx + 1

    loc_vas: set[int] = set()
    ro, rs = rela_dyn["offset"], rela_dyn["size"]
    for off in range(ro, ro + rs, 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", img, off)
        if (r_info & 0xFFFFFFFF) == 8 and r_addend in str_vas:
            fo = v2f(r_offset)
            if fo is not None and fo + 24 <= len(img):
                _, ln, line, col = struct.unpack_from("<QQII", img, fo)
                if ln == len(needle) and 1 <= line <= 500 and 1 <= col <= 200:
                    loc_vas.add(r_offset)

    _, fdes, _ = fde_extents(img)
    fde_map = {f["start"]: f["end"] for f in fdes if f["section"] == ".text"}
    return img, text, fde_map, loc_vas


def has_entry_location_ref(body: bytes, start_va: int, loc_vas: set[int]) -> list[str]:
    hits: list[str] = []
    n = len(body) - 7
    for i in range(n + 1):
        b0 = body[i]
        if (b0 == 0x48 or b0 == 0x4C) and body[i + 1] == 0x8D and (body[i + 2] & 0xC7) == 0x05:
            disp = struct.unpack_from("<i", body, i + 3)[0]
            target = start_va + i + 7 + disp
            if target in loc_vas:
                hits.append(f"0x{target:x}")
    return sorted(set(hits))


def parse_obj_functions(obj_bytes: bytes) -> list[dict]:
    e_shoff = struct.unpack_from("<Q", obj_bytes, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj_bytes, 58)
    shstr_off = struct.unpack_from("<Q", obj_bytes, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        (
            sh_name,
            sh_type,
            sh_flags,
            sh_addr,
            sh_offset,
            sh_size,
            sh_link,
            sh_info,
            sh_addralign,
            sh_entsize,
        ) = struct.unpack_from("<IIQQQQIIQQ", obj_bytes, off)
        end = obj_bytes.find(b"\x00", shstr_off + sh_name)
        name = obj_bytes[shstr_off + sh_name : end].decode("latin1")
        secs.append((i, name, sh_type, sh_offset, sh_size, sh_link, sh_info))

    symtab = next(s for s in secs if s[2] == 2)
    strtab = secs[symtab[5]]
    relas_by_sec: dict[int, list[dict]] = {}
    for s in secs:
        if s[2] == 4:
            rlist = []
            for off in range(s[3], s[3] + s[4], 24):
                r_offset, r_info, r_addend = struct.unpack_from("<QQq", obj_bytes, off)
                rlist.append(
                    {
                        "offset": int(r_offset),
                        "kind": int(r_info & 0xFFFFFFFF),
                        "width": 4,
                        "addend": int(r_addend),
                    }
                )
            relas_by_sec[s[6]] = rlist

    out = []
    for off in range(symtab[3], symtab[3] + symtab[4], 24):
        st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from(
            "<IBBHQQ", obj_bytes, off
        )
        if (st_info & 0xF) == 2 and st_size > 0 and st_shndx < len(secs):
            end = obj_bytes.find(b"\x00", strtab[3] + st_name)
            name = obj_bytes[strtab[3] + st_name : end].decode("latin1")
            sec = secs[st_shndx]
            body = obj_bytes[sec[3] + st_value : sec[3] + st_value + st_size]
            rels = sorted(
                [
                    {
                        "offset": int(r["offset"] - st_value),
                        "kind": int(r["kind"]),
                        "width": 4,
                        "addend": int(r["addend"]),
                    }
                    for r in relas_by_sec.get(st_shndx, [])
                    if st_value <= r["offset"] < st_value + st_size
                ],
                key=lambda x: x["offset"],
            )
            out.append({"symbol": name, "body": body, "relocations": rels})
    return out


def compile_once(td: Path) -> dict[str, list[dict]]:
    # Lane 1: 1-crate cgu=1 --emit=obj
    one_obj = td / "one.o"
    subprocess.run(
        [
            "rustc",
            "+1.95.0",
            "--edition=2021",
            "--crate-type=lib",
            "--crate-name=foundation_l1map_entry_w1",
            "-C",
            "opt-level=3",
            "-C",
            "overflow-checks=on",
            "-C",
            "relocation-model=pie",
            "-C",
            "lto=off",
            "-C",
            "codegen-units=1",
            "--emit=obj",
            str(HERE / "crate" / "src" / "lib.rs"),
            "-o",
            str(one_obj),
        ],
        check=True,
    )

    # Lane 2: 2-crate thin-LTO --crate-type=bin -C save-temps
    rlib_a = td / "libl1map_entry_two_a.rlib"
    subprocess.run(
        [
            "rustc",
            "+1.95.0",
            "--edition=2021",
            "--crate-type=rlib",
            "--crate-name=l1map_entry_two_a",
            "-C",
            "opt-level=3",
            "-C",
            "overflow-checks=on",
            "-C",
            "relocation-model=pie",
            "-C",
            "lto=off",
            "-C",
            "codegen-units=1",
            str(HERE / "crate_two" / "a.rs"),
            "-o",
            str(rlib_a),
        ],
        check=True,
    )
    two_dir = td / "two_out"
    two_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            "rustc",
            "+1.95.0",
            "--edition=2021",
            "--crate-type=bin",
            "--crate-name=l1map_entry_two_b",
            "--extern",
            f"l1map_entry_two_a={rlib_a}",
            "-C",
            "opt-level=3",
            "-C",
            "overflow-checks=on",
            "-C",
            "relocation-model=pie",
            "-C",
            "lto=thin",
            "-C",
            "codegen-units=1",
            "-C",
            "save-temps",
            str(HERE / "crate_two" / "b.rs"),
            "-o",
            str(two_dir / "b.bin"),
        ],
        check=True,
    )

    two_funcs: list[dict] = []
    for rcgu in sorted(glob.glob(str(two_dir / "*.rcgu.o"))):
        two_funcs.extend(parse_obj_functions(Path(rcgu).read_bytes()))

    return {
        "one_crate": parse_obj_functions(one_obj.read_bytes()),
        "two_crate": two_funcs,
    }


def match_specs(compiled: dict[str, list[dict]], img: bytes, text: dict, fde_map: dict[int, int], loc_vas: set[int]) -> tuple[bytes, list[dict]]:
    bodies = bytearray()
    records = []
    for spec in TARGET_SPECS:
        s0, e0 = spec["start"], spec["end"]
        sz = e0 - s0
        if fde_map.get(s0) != e0:
            raise RuntimeError(f"Target FDE mismatch at 0x{s0:x}: expected 0x{e0:x}, got {fde_map.get(s0)}")
        t_off = text["offset"] + s0 - text["address"]
        tgt = img[t_off : t_off + sz]
        locs = has_entry_location_ref(tgt, s0, loc_vas)
        if not locs:
            raise RuntimeError(f"Missing base/src/l1_map/entry.rs Location reference in 0x{s0:x}..0x{e0:x}")

        matched = None
        for cand in compiled[spec["lane"]]:
            if len(cand["body"]) != sz or spec["symbol_substr"] not in cand["symbol"]:
                continue
            if any(r["kind"] not in SUPPORTED_RELOCS for r in cand["relocations"]):
                continue
            cmp = byte_progress.compare(cand["body"], tgt, cand["relocations"])
            if cmp["relocation_qualified"] and cmp["non_relocation_difference_offsets"] == []:
                matched = (cand, cmp)
                break
        if matched is None:
            raise RuntimeError(f"No 0-diff match for {spec['id']} (0x{s0:x}..0x{e0:x}, {sz} B)")

        cand, cmp = matched
        src_off = len(bodies)
        bodies.extend(cand["body"])
        records.append(
            {
                "id": spec["id"],
                "label": spec["label"],
                "component": "foundation",
                "target": "node115",
                "start": s0,
                "end": e0,
                "size": sz,
                "lane": spec["lane"],
                "symbol": cand["symbol"],
                "location_refs": locs,
                "source_offset": src_off,
                "source_body_sha256": sha256(cand["body"]),
                "target_body_sha256": sha256(tgt),
                "relocations": cand["relocations"],
                "relocation_count": len(cand["relocations"]),
                "relocation_bytes": cmp["relocation_bytes"],
                "non_relocation_bytes": cmp["non_relocation_bytes"],
                "equal_non_relocation_bytes": cmp["equal_non_relocation_bytes"],
                "non_relocation_diffs": cmp["non_relocation_bytes"] - cmp["equal_non_relocation_bytes"],
                "raw_equal_bytes": cmp["raw_equal_bytes"],
            }
        )
    return bytes(bodies), records


def run_negative_controls(blob: bytes, records: list[dict], img: bytes, text: dict) -> dict[str, int]:
    neg = {
        "bit_flip_rejected": 0,
        "reloc_shift_rejected": 0,
        "bad_kind_rejected": 0,
        "truncation_rejected": 0,
    }
    for rec in records:
        body = blob[rec["source_offset"] : rec["source_offset"] + rec["size"]]
        t_off = text["offset"] + rec["start"] - text["address"]
        tgt = img[t_off : t_off + rec["size"]]
        rels = rec["relocations"]
        rmask = {r["offset"] + k for r in rels for k in range(4)}

        # 1. Flip a non-relocation byte
        flip_idx = next(i for i in range(len(body)) if i not in rmask)
        mut = bytearray(body)
        mut[flip_idx] ^= 0x01
        cmp1 = byte_progress.compare(bytes(mut), tgt, rels)
        if not cmp1["relocation_qualified"]:
            neg["bit_flip_rejected"] += 1

        # 2. Shift first relocation by +1 byte
        shifted = [dict(r) for r in rels]
        shifted[0]["offset"] = (shifted[0]["offset"] + 1) % (len(body) - 4)
        try:
            cmp2 = byte_progress.compare(body, tgt, shifted)
            if not cmp2["relocation_qualified"]:
                neg["reloc_shift_rejected"] += 1
        except ValueError:
            neg["reloc_shift_rejected"] += 1

        # 3. Unsupported relocation kind
        bad = [dict(r) for r in rels]
        bad[0]["kind"] = 99
        try:
            byte_progress.compare(body, tgt, bad)
        except ValueError:
            neg["bad_kind_rejected"] += 1

        # 4. Truncated compiled body
        try:
            byte_progress.compare(body[:-1], tgt, rels)
        except ValueError:
            neg["truncation_rejected"] += 1

    return neg


def write_manifest() -> None:
    entries = []
    for p in sorted(HERE.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(HERE).as_posix()
        if rel == "MANIFEST.sha256" or rel.startswith("crate/target/") or "/__pycache__/" in f"/{rel}":
            continue
        entries.append(f"{sha256(p.read_bytes())}  {rel}")
    (HERE / "MANIFEST.sha256").write_text("\n".join(entries) + "\n", encoding="utf-8")


def summarize(records: list[dict]) -> dict:
    return {
        "window_count": len(records),
        "total_bytes": sum(r["size"] for r in records),
        "relocation_count": sum(r["relocation_count"] for r in records),
        "relocation_bytes": sum(r["relocation_bytes"] for r in records),
        "non_relocation_bytes": sum(r["non_relocation_bytes"] for r in records),
        "equal_non_relocation_bytes": sum(r["equal_non_relocation_bytes"] for r in records),
        "non_relocation_diffs": sum(r["non_relocation_diffs"] for r in records),
        "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in records),
    }


EXPECTED_README_MD_EXACT = ['# RE-001-i3906-foundation-l1map-entry-wave1', '', 'Clean-room `#![forbid(unsafe_code)]` Rust reconstruction of **13** previously uncovered first-party', '`base/src/l1_map/entry.rs` (`Entry::or_default` and `Entry::or_insert`) `.eh_frame` `.text` FDEs', '(`+4,987 B`, `0` non-relocation byte differences across `4,691 / 4,691` non-relocation bytes and', '`74` ELF relocations) in Linux x86-64 node `#115` (`artifacts/node/115/hl-node`, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).', '', '## Attribution & Scope', '', '- **Component:** `foundation` (Issue `#3906`)', '- **First-party attribution gate:** Every target FDE carries a verified RIP-relative reference', '  to a `.data.rel.ro` `core::panic::Location` record whose file string is `base/src/l1_map/entry.rs`.', '- **Zero external dependencies:** Both `crate/` (1-crate `codegen-units = 1`, `6` FDEs / `2,735 B`)', '  and `crate_two/` (2-crate thin-LTO cross-CGU ZST-key lane, `7` FDEs / `2,252 B`) use only Rust `std`', '  under `#![forbid(unsafe_code)]` and `rustc +1.95.0`.', '', '## Reconstructed FDEs (13 Windows, 4,987 Bytes)', '', '| Start VA | End VA | Size | Lane | Relocs | Semantic Shape |', '| --- | --- | ---: | --- | ---: | --- |', '| `0x2422a40` | `0x2422b66` | 294 B | `two_crate` | 6 | `Entry::or_default<(), V272>` (CGU 1) |', '| `0x2424a20` | `0x2424c2f` | 527 B | `one_crate` | 12 | `Entry::or_insert<[u64; 4], V72UnwindDrop>` |', '| `0x3f14dc0` | `0x3f14f1a` | 346 B | `two_crate` | 5 | `Entry::or_default<(), (VecDeque<u64>, VecDeque<u64>)>` |', '| `0x3f15c10` | `0x3f15db0` | 416 B | `one_crate` | 5 | `Entry::or_default<K16E2, V32Exact>` |', '| `0x3f164a0` | `0x3f166d0` | 560 B | `one_crate` | 5 | `Entry::or_default<K64E6, V72>` |', '| `0x3f16f70` | `0x3f170ca` | 346 B | `two_crate` | 5 | `Entry::or_default<(), (VecDeque<u32>, VecDeque<u32>)>` |', '| `0x3f17750` | `0x3f178aa` | 346 B | `two_crate` | 5 | `Entry::or_default<(), (VecDeque<u8>, VecDeque<u8>)>` (CGU 1) |', '| `0x3f17f20` | `0x3f1807a` | 346 B | `two_crate` | 5 | `Entry::or_default<(), (VecDeque<u8>, VecDeque<u8>)>` (CGU 2) |', '| `0x3f18320` | `0x3f184b4` | 404 B | `one_crate` | 5 | `Entry::or_default<K16ReprU8, Vec<u64>>` (CGU 1) |', '| `0x3f184c0` | `0x3f185d8` | 280 B | `two_crate` | 5 | `Entry::or_default<(), V40FlagFirst>` |', '| `0x3f18ca0` | `0x3f18e48` | 424 B | `one_crate` | 5 | `Entry::or_default<u64, V88>` |', '| `0x3f18f90` | `0x3f19124` | 404 B | `one_crate` | 5 | `Entry::or_default<K16ReprU8, Vec<u64>>` (CGU 2) |', '| `0x4da5820` | `0x4da5946` | 294 B | `two_crate` | 6 | `Entry::or_default<(), V272>` (CGU 2) |', '', '## Verification', '', '```bash', 'python3 -O -B research/work-items/RE-001-i3906-foundation-l1map-entry-wave1/verify.py --write --double-build', 'python3 -O -B -m unittest tests/test_foundation_i3906_l1map_entry_wave1_115.py', 'cargo +1.95.0 test --manifest-path research/work-items/RE-001-i3906-foundation-l1map-entry-wave1/crate/Cargo.toml --offline --locked', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def main() -> None:
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
        raise AssertionError('README.md exact mismatch')
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--double-build", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    img, text, fde_map, loc_vas = load_target()

    if args.self_test:
        doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
        blob = (HERE / "bodies.bin").read_bytes()
        assert sha256(blob) == doc["bodies_sha256"], "bodies.bin sha256 mismatch"
        for rec in doc["records"]:
            s0, e0 = rec["start"], rec["end"]
            assert fde_map.get(s0) == e0, f"FDE boundary mismatch at 0x{s0:x}"
            body = blob[rec["source_offset"] : rec["source_offset"] + rec["size"]]
            assert sha256(body) == rec["source_body_sha256"]
            t_off = text["offset"] + s0 - text["address"]
            tgt = img[t_off : t_off + rec["size"]]
            assert sha256(tgt) == rec["target_body_sha256"]
            locs = has_entry_location_ref(tgt, s0, loc_vas)
            assert locs and locs == rec["location_refs"]
            cmp = byte_progress.compare(body, tgt, rec["relocations"])
            assert cmp["relocation_qualified"]
            assert cmp["non_relocation_difference_offsets"] == []
        neg = run_negative_controls(blob, doc["records"], img, text)
        print(json.dumps({"summary": summarize(doc["records"]), "negative_controls": neg}, indent=2))
        return

    with tempfile.TemporaryDirectory(prefix="l1map_w1_b1_") as d1:
        c1 = compile_once(Path(d1))
        bodies1, recs1 = match_specs(c1, img, text, fde_map, loc_vas)

    if args.double_build:
        with tempfile.TemporaryDirectory(prefix="l1map_w1_b2_") as d2:
            c2 = compile_once(Path(d2))
            bodies2, recs2 = match_specs(c2, img, text, fde_map, loc_vas)
        if bodies1 != bodies2 or recs1 != recs2:
            raise RuntimeError("Double-build nondeterminism detected")

    neg = run_negative_controls(bodies1, recs1, img, text)
    for k, v in neg.items():
        if v != len(recs1):
            raise RuntimeError(f"Negative control {k} failed: {v}/{len(recs1)}")

    summary = summarize(recs1)
    doc = {
        "work_item": WORK_ITEM,
        "component": "foundation",
        "issue": 3906,
        "target": {
            "id": "node115",
            "path": TARGET_REL,
            "sha256": TARGET_SHA256,
            "size": TARGET_SIZE,
        },
        "attribution_file": LOCATION_FILE,
        "rustc_toolchain": "1.95.0",
        "bodies_path": f"{PACKET_REL}/bodies.bin",
        "bodies_sha256": sha256(bodies1),
        "summary": summary,
        "negative_controls": neg,
        "records": recs1,
    }

    if args.write:
        (HERE / "bodies.bin").write_bytes(bodies1)
        (HERE / "records.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        write_manifest()

    print(json.dumps({"summary": summary, "negative_controls": neg, "double_build": args.double_build}, indent=2))


if __name__ == "__main__":
    main()
