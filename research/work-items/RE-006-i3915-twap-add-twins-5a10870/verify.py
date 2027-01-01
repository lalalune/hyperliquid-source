#!/usr/bin/env python3
"""RE-006 #3915: clean-room reconstruction & strictly zero-peeking placement
verification of Node #115 `orderbook` TWAP add twins:
  - 0x5a10870..0x5a10b05 (661 B, perp TwapTracker::add_twap, 8/10 relocs placed)
  - 0x5a10b10..0x5a10da5 (661 B, spot TwapTracker::add_twap, 7/10 relocs placed)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from fde_extents import fde_extents  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TOOLCHAIN = "rustc 1.95.0 (59807616e 2026-04-14)"
EVIDENCE_REL = "research/work-items/RE-006-i3915-twap-add-twins-5a10870/comparison.json"

R_X86_64_PLT32 = 4
R_X86_64_GLOB_DAT = 6
R_X86_64_RELATIVE = 8
R_X86_64_GOTPCREL_TYPES = {9, 41, 42}

# Strictly non-orderbook registered window anchors (zero target orderbook .text reads).
ANCHOR_PANIC_CLEANUP = ("node115-std-1680cab", "foundation")

SPECS = [
    {
        "id": "node115-fp-i3915-twap-add-perp-5a10870",
        "key": "add_twap_perp",
        "label": "orderbook TwapTracker::add_twap (perp, 0x5a10870, 661 B)",
        "start": 0x5A10870,
        "end": 0x5A10B05,
        "source_offset": 0,
        "anchors": {
            "to_ftwap": ("node115-node115-perp-running-twap-record-5182b60", "assets"),
            "entry": ("node115-fp-foundation-map-lookup-4dc5ad0", "foundation"),
            "or_default": ("node115-w20-fp-base-node-forks-foundation-4da6d70", "foundation"),
            "insert": ("node115-alt-l1map-insert-4dd1790", "foundation"),
            "grow_one_fn": ("node115-harness-rematch-05-59630a0", "foundation"),
        },
        "expected_placed": 8,
        "expected_surviving": 2,
    },
    {
        "id": "node115-fp-i3915-twap-add-spot-5a10b10",
        "key": "add_twap_spot",
        "label": "orderbook TwapTracker::add_twap (spot, 0x5a10b10, 661 B)",
        "start": 0x5A10B10,
        "end": 0x5A10DA5,
        "source_offset": 661,
        "anchors": {
            "entry": ("node115-fp-foundation-map-lookup-4dc2040", "foundation"),
            "or_default": ("node115-fp-w5-foundation-4da7360", "foundation"),
            "insert": ("node115-alt-l1map-insert-4dd7800", "foundation"),
            "grow_one_fn": ("node115-w2-thinlto-5962310", "foundation"),
        },
        "expected_placed": 7,
        "expected_surviving": 3,
    },
]


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def parse_elf_sections(data: bytes) -> list[dict]:
    require(data[:4] == b"\x7fELF" and data[4] == 2 and data[5] == 1, "not ELF64 LE")
    (e_shoff,) = struct.unpack_from("<Q", data, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    raw_secs = [
        struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    shstr_off = raw_secs[e_shstrndx][4]
    out = []
    for idx, (
        sh_name, sh_type, sh_flags, sh_addr, sh_off, sh_size,
        sh_link, sh_info, sh_align, sh_entsize,
    ) in enumerate(raw_secs):
        end = data.index(b"\0", shstr_off + sh_name)
        out.append({
            "index": idx,
            "name": data[shstr_off + sh_name : end].decode("utf-8", "replace"),
            "type": sh_type,
            "flags": sh_flags,
            "addr": sh_addr,
            "offset": sh_off,
            "size": sh_size,
            "link": sh_link,
            "info": sh_info,
            "entsize": sh_entsize,
        })
    return out


def read_text_slice(raw: bytes, secs: list[dict], start_va: int, end_va: int) -> bytes:
    text = next(s for s in secs if s["name"] == ".text")
    rel = start_va - text["addr"]
    require(0 <= rel and rel + (end_va - start_va) <= text["size"], "VA out of .text")
    off = text["offset"] + rel
    return raw[off : off + (end_va - start_va)]


def resolve_plt_zero_peeking(raw: bytes, secs: list[dict], sym_name: str) -> int:
    rela_plt = next(s for s in secs if s["name"] == ".rela.plt")
    plt = next(s for s in secs if s["name"] == ".plt")
    dynsym = next(s for s in secs if s["name"] == ".dynsym")
    dynstr = next(s for s in secs if s["name"] == ".dynstr")
    hits = []
    for idx, pos in enumerate(
        range(rela_plt["offset"], rela_plt["offset"] + rela_plt["size"], rela_plt["entsize"])
    ):
        _r_offset, r_info, _r_addend = struct.unpack_from("<QQq", raw, pos)
        sym_i = r_info >> 32
        (st_name,) = struct.unpack_from("<I", raw, dynsym["offset"] + sym_i * dynsym["entsize"])
        end = raw.index(b"\0", dynstr["offset"] + st_name)
        name = raw[dynstr["offset"] + st_name : end].decode("utf-8", "replace")
        if name == sym_name:
            hits.append(plt["addr"] + 16 * (idx + 1))
    require(len(hits) == 1, f"expected unique .plt entry for {sym_name}, found {hits}")
    return hits[0]


def resolve_glob_dat_got_zero_peeking(raw: bytes, secs: list[dict], sym_name: str) -> int:
    rela_dyn = next(s for s in secs if s["name"] == ".rela.dyn")
    dynsym = next(s for s in secs if s["name"] == ".dynsym")
    dynstr = next(s for s in secs if s["name"] == ".dynstr")
    hits = []
    for pos in range(rela_dyn["offset"], rela_dyn["offset"] + rela_dyn["size"], rela_dyn["entsize"]):
        r_offset, r_info, _r_addend = struct.unpack_from("<QQq", raw, pos)
        if (r_info & 0xFFFFFFFF) == R_X86_64_GLOB_DAT:
            sym_i = r_info >> 32
            (st_name,) = struct.unpack_from("<I", raw, dynsym["offset"] + sym_i * dynsym["entsize"])
            end = raw.index(b"\0", dynstr["offset"] + st_name)
            name = raw[dynstr["offset"] + st_name : end].decode("utf-8", "replace")
            if name == sym_name:
                hits.append(r_offset)
    require(len(hits) == 1, f"expected unique GLOB_DAT for {sym_name}, found {hits}")
    return hits[0]


def resolve_got_relative_zero_peeking(raw: bytes, secs: list[dict], target_va: int) -> int:
    rela_dyn = next(s for s in secs if s["name"] == ".rela.dyn")
    got = next(s for s in secs if s["name"] == ".got")
    got_lo, got_hi = got["addr"], got["addr"] + got["size"]
    hits = []
    for pos in range(rela_dyn["offset"], rela_dyn["offset"] + rela_dyn["size"], rela_dyn["entsize"]):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", raw, pos)
        if (r_info & 0xFFFFFFFF) == R_X86_64_RELATIVE and got_lo <= r_offset < got_hi:
            if r_addend == target_va:
                hits.append(r_offset)
    require(
        len(hits) == 1,
        f"expected unique .got R_X86_64_RELATIVE slot for {target_va:#x}, found {[hex(h) for h in hits]}",
    )
    return hits[0]


def load_registered_windows() -> list[dict]:
    bw = json.loads((ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))
    wins = list(bw.get("windows", []))
    for shard in bw.get("shards", []):
        p = ROOT / shard["path"] if isinstance(shard, dict) else ROOT / shard
        wins.extend(json.loads(p.read_text(encoding="utf-8")).get("windows", []))
    return wins


def resolve_anchor(
    reg_by_id: dict[str, dict], anchor_id: str, expected_component: str
) -> int:
    win = reg_by_id.get(anchor_id)
    require(win is not None, f"missing registered anchor {anchor_id}")
    require(
        win.get("component") == expected_component and win.get("component") != "orderbook",
        f"anchor {anchor_id} component mismatch: {win.get('component')}",
    )
    start = int(win["start"])
    end = int(win["end"])
    for spec in SPECS:
        require(
            not (start < spec["end"] and end > spec["start"]),
            f"anchor {anchor_id} overlaps target {spec['id']}",
        )
    return start


def parse_obj_functions(obj: bytes) -> list[tuple[str, bytes, list[dict]]]:
    if obj[:4] != b"\x7fELF":
        return []
    (e_shoff,) = struct.unpack_from("<Q", obj, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj, 58)
    e_shnum = e_shnum or struct.unpack_from("<IIQQQQIIQQ", obj, e_shoff)[5]
    shs = [struct.unpack_from("<IIQQQQIIQQ", obj, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr_off = shs[e_shstrndx][4]
    sec_names = [
        obj[shstr_off + s[0] : obj.index(b"\0", shstr_off + s[0])].decode("utf-8", "replace")
        for s in shs
    ]
    symtab = next(s for s in shs if s[1] == 2)
    strtab = shs[symtab[6]][4]
    xs = next((s for s in shs if s[1] == 18), None)
    rela_by_sec = {s[7]: s for s in shs if s[1] == 4}

    syms: list[tuple[str, int, int, int, int]] = []
    for i in range(symtab[5] // 24):
        st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from(
            "<IBBHQQ", obj, symtab[4] + i * 24
        )
        if st_shndx == 0xFFFF and xs is not None:
            (st_shndx,) = struct.unpack_from("<I", obj, xs[4] + 4 * i)
        stype = st_info & 0xF
        if stype == 3 and 0 < st_shndx < len(shs):
            name = sec_names[st_shndx]
        else:
            name = obj[strtab + st_name : obj.index(b"\0", strtab + st_name)].decode(
                "utf-8", "replace"
            )
        syms.append((name, stype, st_shndx, st_value, st_size))

    out = []
    for name, stype, st_shndx, st_value, st_size in syms:
        if stype != 2 or not st_size:
            continue
        if not (0 < st_shndx < e_shnum and st_value == 0 and st_size == shs[st_shndx][5]):
            continue
        sec = shs[st_shndx]
        body = obj[sec[4] : sec[4] + sec[5]]
        rels = []
        rsec = rela_by_sec.get(st_shndx)
        if rsec is not None:
            for pos in range(rsec[4], rsec[4] + rsec[5], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", obj, pos)
                kind = r_info & 0xFFFFFFFF
                rsym = syms[r_info >> 32][0]
                rels.append({
                    "offset": int(r_off),
                    "width": 4,
                    "kind": int(kind),
                    "addend": int(r_add),
                    "symbol": rsym,
                })
        rels.sort(key=lambda r: r["offset"])
        out.append((name, body, rels))
    return out


def clean_cargo_env(target_dir: Path, cargo_home: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("CARGO_PROFILE")}
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["CARGO_HOME"] = str(cargo_home)
    return env


def run_rust_tests(manifest_path: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="re006-twap-add-test-") as td:
        tmp = Path(td)
        env = clean_cargo_env(tmp / "target", tmp / "cargo-home")
        r = subprocess.run(
            [
                "cargo", "+1.95.0", "test",
                "--manifest-path", str(manifest_path),
                "--offline", "--locked",
            ],
            env=env,
            capture_output=True,
            text=True,
        )
        require(r.returncode == 0, f"cargo test failed:\n{r.stdout}\n{r.stderr}")
        require("4 passed; 0 failed" in r.stdout, f"expected 4 passing Rust tests:\n{r.stdout}")


def compile_twins(
    manifest_path: Path, target_dir: Path, cargo_home: Path
) -> dict[str, tuple[str, bytes, list[dict]]]:
    env = clean_cargo_env(target_dir, cargo_home)
    env["RUSTFLAGS"] = "-C save-temps -C relocation-model=pic"
    r = subprocess.run(
        [
            "cargo", "+1.95.0", "build", "--release",
            "--manifest-path", str(manifest_path),
            "--offline", "--locked",
        ],
        env=env,
        capture_output=True,
        text=True,
    )
    require(r.returncode == 0, f"cargo release build failed:\n{r.stderr[-3000:]}")
    deps = target_dir / "release" / "deps"
    found: dict[str, tuple[str, bytes, list[dict]]] = {}
    for o_path in sorted(deps.glob("twap_add_twins-*.rcgu.o")):
        for sym, body, rels in parse_obj_functions(o_path.read_bytes()):
            for spec in SPECS:
                key = spec["key"]
                if key in sym:
                    require(key not in found, f"duplicate compiled symbol for {key}")
                    found[key] = (sym, body, rels)
    for spec in SPECS:
        require(spec["key"] in found, f"missing compiled symbol {spec['key']}")
    return found


def place_zero_peeking(
    spec: dict,
    unlinked: bytes,
    rels: list[dict],
    target_vas: dict[str, int],
) -> tuple[bytes, list[dict], list[dict]]:
    buf = bytearray(unlinked)
    placed_log: list[dict] = []
    surviving: list[dict] = []
    fde_start = spec["start"]

    for r in rels:
        sym = r["symbol"]
        kind = r["kind"]
        off = r["offset"]
        add = r["addend"]

        role: str | None = None
        if kind == R_X86_64_PLT32:
            if "to_ftwap" in sym:
                if "to_ftwap" in target_vas:
                    role = "to_ftwap"
                else:
                    # Spot `to_ftwap` (0x5182640) belongs to `orderbook`; honestly retained.
                    surviving.append({"offset": off, "width": 4, "kind": kind, "addend": add})
                    continue
            elif "4Heap4push" in sym:
                # `heap_push` (0x4ecb990) belongs to `orderbook`; honestly retained.
                surviving.append({"offset": off, "width": 4, "kind": kind, "addend": add})
                continue
            elif "OuterMap5entry" in sym:
                role = "entry"
            elif "MapEntry10or_default" in sym:
                role = "or_default"
            elif "InnerMap6insert" in sym:
                role = "insert"
            elif "drop_in_place" in sym:
                # `drop_in_place<BufferedMutation>` is uncovered in #115; honestly retained.
                surviving.append({"offset": off, "width": 4, "kind": kind, "addend": add})
                continue
            elif sym == "_Unwind_Resume":
                role = "_Unwind_Resume"
        elif kind in R_X86_64_GOTPCREL_TYPES:
            if "grow_one" in sym:
                role = "grow_one_got"
            elif sym == "memcpy":
                role = "memcpy_got"
            elif "panic_in_cleanup" in sym:
                role = "panic_in_cleanup_got"

        require(role is not None, f"unclassified relocation off={off:#x} kind={kind} sym={sym!r}")
        dst_va = target_vas[role]
        disp = dst_va + add - (fde_start + off)
        require(-0x80000000 <= disp <= 0x7FFFFFFF, f"disp32 overflow for {role}: {disp}")
        struct.pack_into("<i", buf, off, disp)
        placed_log.append({
            "offset": off,
            "width": 4,
            "kind": kind,
            "addend": add,
            "role": role,
            "target_va": dst_va,
        })

    require(
        len(placed_log) == spec["expected_placed"]
        and len(surviving) == spec["expected_surviving"],
        f"{spec['id']}: expected {spec['expected_placed']} placed / {spec['expected_surviving']} surviving, "
        f"got {len(placed_log)} / {len(surviving)}",
    )
    return bytes(buf), placed_log, surviving


def run_source_negative_control(target_map: dict[str, bytes], seed_target_dir: Path) -> None:
    """Mutate `n_slices: 1` to `n_slices: 0` in `src/main.rs`; verify both twins diverge."""
    with tempfile.TemporaryDirectory(prefix="re006-twap-add-neg-") as td:
        tmp = Path(td)
        harness_copy = tmp / "harness"
        shutil.copytree(HERE / "harness", harness_copy)
        # Re-point relative vendor paths in copied Cargo.toml files to repo root.
        root_str = str(ROOT)
        for rel_toml, up in [("Cargo.toml", "../../../.."), ("dep/Cargo.toml", "../../../../..")]:
            p = harness_copy / rel_toml
            p.write_text(p.read_text(encoding="utf-8").replace(f'"{up}/src/', f'"{root_str}/src/'), encoding="utf-8")

        src_p = harness_copy / "src" / "main.rs"
        orig = src_p.read_text(encoding="utf-8")
        needle = "            n_slices: 1,"
        require(orig.count(needle) == 1, "negative-control needle not unique")
        src_p.write_text(orig.replace(needle, "            n_slices: 0,", 1), encoding="utf-8")

        mut_target = tmp / "target"
        shutil.copytree(seed_target_dir, mut_target)
        for old_o in (mut_target / "release" / "deps").glob("twap_add_twins-*.rcgu.o"):
            old_o.unlink()

        found = compile_twins(harness_copy / "Cargo.toml", mut_target, tmp / "cargo-home")
        for spec in SPECS:
            _sym, mut_body, mut_rels = found[spec["key"]]
            target_bytes = target_map[spec["id"]]
            mask = {k for r in mut_rels for k in range(r["offset"], r["offset"] + 4)}
            diffs = sum(
                1
                for i in range(min(len(mut_body), len(target_bytes)))
                if i not in mask and mut_body[i] != target_bytes[i]
            )
            require(
                len(mut_body) != len(target_bytes) or diffs > 0,
                f"compiled source negative control unexpectedly matched {spec['id']}",
            )


def verify_records_against_target(
    raw: bytes,
    secs: list[dict],
    bodies: bytes,
    records: list[dict],
    run_controls: bool = False,
) -> dict:
    require(len(records) == len(SPECS), f"expected {len(SPECS)} records, got {len(records)}")
    total_bytes = 0
    total_raw_equal = 0
    per_record = []

    for spec, rec in zip(SPECS, records):
        require(rec["id"] == spec["id"], f"unexpected id {rec['id']}")
        require(rec["component"] == "orderbook", "unexpected component")
        require(
            isinstance(rec["start"], int) and isinstance(rec["end"], int),
            "start/end must be ints",
        )
        require(
            rec["start"] == spec["start"] and rec["end"] == spec["end"],
            f"VA range mismatch for {spec['id']}",
        )
        size = spec["end"] - spec["start"]
        src_off = rec["source_offset"]
        require(
            isinstance(src_off, int) and src_off == spec["source_offset"],
            f"source_offset mismatch for {spec['id']}: {src_off!r}",
        )
        body = bodies[src_off : src_off + size]
        require(len(body) == size, f"body slice length mismatch for {spec['id']}")
        require(
            rec["source_body_sha256"] == sha256_hex(body),
            f"source_body_sha256 mismatch for {spec['id']}",
        )

        rels = rec["relocations"]
        require(
            len(rels) == spec["expected_surviving"],
            f"{spec['id']}: expected {spec['expected_surviving']} surviving relocs, got {len(rels)}",
        )
        for r in rels:
            require(
                isinstance(r["offset"], int)
                and r["width"] == 4
                and isinstance(r["kind"], int)
                and isinstance(r["addend"], int),
                f"bad relocation schema: {r}",
            )

        target_bytes = read_text_slice(raw, secs, spec["start"], spec["end"])
        mask = {k for r in rels for k in range(r["offset"], r["offset"] + r["width"])}
        non_reloc_diffs = [
            i for i in range(size) if i not in mask and body[i] != target_bytes[i]
        ]
        require(
            len(non_reloc_diffs) == 0,
            f"{spec['id']}: non-reloc byte diffs at {[hex(i) for i in non_reloc_diffs[:10]]}",
        )
        raw_eq = sum(1 for a, b in zip(body, target_bytes) if a == b)
        require(
            raw_eq >= size - 4 * len(rels),
            f"{spec['id']}: raw_equal={raw_eq}, expected >= {size - 4 * len(rels)}",
        )

        if run_controls:
            # 1) Unmasked byte-flip control
            flip_i = next(i for i in range(size) if i not in mask)
            corrupt = bytearray(body)
            corrupt[flip_i] ^= 0xFF
            corrupt_diffs = sum(
                1 for i in range(size) if i not in mask and corrupt[i] != target_bytes[i]
            )
            require(corrupt_diffs == 1, f"{spec['id']}: byte-flip control failed")

            # 2) Relocation-omission control on every surviving relocation
            for drop_idx, dropped in enumerate(rels):
                reduced_mask = {
                    k
                    for j, r in enumerate(rels)
                    if j != drop_idx
                    for k in range(r["offset"], r["offset"] + r["width"])
                }
                om_diffs = sum(
                    1 for i in range(size) if i not in reduced_mask and body[i] != target_bytes[i]
                )
                require(
                    om_diffs > 0,
                    f"{spec['id']}: reloc-omission control at {dropped['offset']:#x} did not fail",
                )

        total_bytes += size
        total_raw_equal += raw_eq
        per_record.append({
            "id": spec["id"],
            "start": spec["start"],
            "end": spec["end"],
            "size": size,
            "raw_equal_bytes": raw_eq,
            "surviving_relocations": len(rels),
            "non_reloc_diffs": 0,
        })

    return {
        "total_bytes": total_bytes,
        "raw_equal_bytes": total_raw_equal,
        "raw_equal_pct": round(100.0 * total_raw_equal / total_bytes, 2),
        "records": per_record,
    }


def verify_manifest() -> int:
    manifest_p = HERE / "MANIFEST.sha256"
    require(manifest_p.is_file(), "missing MANIFEST.sha256")
    lines = [ln.strip() for ln in manifest_p.read_text(encoding="utf-8").splitlines() if ln.strip()]
    require(len(lines) > 0, "empty MANIFEST.sha256")
    for ln in lines:
        digest, rel = ln.split("  ", 1)
        p = HERE / rel
        require(p.is_file(), f"MANIFEST missing file {rel}")
        actual = sha256_hex(p.read_bytes())
        require(actual == digest, f"MANIFEST mismatch for {rel}: {actual} != {digest}")
    return len(lines)


def write_manifest(rel_paths: list[str]) -> None:
    lines = []
    for rel in sorted(rel_paths):
        p = HERE / rel
        lines.append(f"{sha256_hex(p.read_bytes())}  {rel}")
    (HERE / "MANIFEST.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--rebuild", action="store_true", help="Compile harness offline and verify (or with --write, regenerate) artifacts")
    ap.add_argument("--write", action="store_true", help="With --rebuild, write regenerated artifacts and MANIFEST.sha256 (default: read-only check)")
    ap.add_argument("--check", action="store_true", help="Verify stored artifacts path-independently")
    ap.add_argument("--double-build", action="store_true", help="Run deterministic second build and verify bit-identical bodies")
    ap.add_argument("--controls", action="store_true", help="Run fail-closed negative controls")
    args = ap.parse_args()

    if not args.rebuild and not args.check:
        args.check = True

    target_p = ROOT / TARGET_REL
    require(target_p.is_file(), f"missing target binary {target_p}")
    raw = target_p.read_bytes()
    require(sha256_hex(raw) == TARGET_SHA256, "target Node #115 SHA-256 mismatch")
    secs = parse_elf_sections(raw)

    # Verify exact .eh_frame FDE boundaries for both twins.
    fdes = {r["start"]: r["end"] for r in fde_extents(raw)[1] if r["section"] == ".text"}
    for spec in SPECS:
        require(
            fdes.get(spec["start"]) == spec["end"],
            f"FDE mismatch for {spec['id']}: got {fdes.get(spec['start'])}",
        )

    # Verify zero live overlaps with any other registered window (ignoring self if promoted).
    reg_windows = load_registered_windows()
    reg_by_id = {w["id"]: w for w in reg_windows}
    for spec in SPECS:
        overlaps = [
            w["id"]
            for w in reg_windows
            if w.get("evidence") != EVIDENCE_REL
            and w["id"] != spec["id"]
            and not (w["end"] <= spec["start"] or w["start"] >= spec["end"])
        ]
        require(not overlaps, f"{spec['id']} overlaps live windows: {overlaps}")

    if args.rebuild:
        tc = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
        require(tc == TOOLCHAIN, f"toolchain mismatch: {tc!r} != {TOOLCHAIN!r}")

        manifest_path = HERE / "harness" / "Cargo.toml"
        run_rust_tests(manifest_path)

        # Strictly zero-peeking relocation target resolution (ZERO target .text reads).
        unwind_plt = resolve_plt_zero_peeking(raw, secs, "_Unwind_Resume")
        memcpy_got = resolve_glob_dat_got_zero_peeking(raw, secs, "memcpy")
        panic_cleanup_va = resolve_anchor(reg_by_id, *ANCHOR_PANIC_CLEANUP)
        panic_cleanup_got = resolve_got_relative_zero_peeking(raw, secs, panic_cleanup_va)

        per_spec_target_vas: dict[str, dict[str, int]] = {}
        for spec in SPECS:
            vas: dict[str, int] = {
                "_Unwind_Resume": unwind_plt,
                "memcpy_got": memcpy_got,
                "panic_in_cleanup_got": panic_cleanup_got,
            }
            for role, (aid, comp) in spec["anchors"].items():
                va = resolve_anchor(reg_by_id, aid, comp)
                if role == "grow_one_fn":
                    vas["grow_one_got"] = resolve_got_relative_zero_peeking(raw, secs, va)
                else:
                    vas[role] = va
            per_spec_target_vas[spec["id"]] = vas

        with tempfile.TemporaryDirectory(prefix="re006-twap-add-build1-") as td1:
            t1 = Path(td1)
            found1 = compile_twins(manifest_path, t1 / "target", t1 / "cargo-home")

            bodies_parts: list[bytes] = []
            records: list[dict] = []
            comparison_records: list[dict] = []
            target_map: dict[str, bytes] = {}

            for spec in SPECS:
                sym, unlinked, rels = found1[spec["key"]]
                size = spec["end"] - spec["start"]
                require(len(unlinked) == size, f"{spec['id']}: compiled len {len(unlinked)} != {size}")
                require(len(rels) == 10, f"{spec['id']}: expected 10 relocs, got {len(rels)}")

                placed, placed_log, surviving = place_zero_peeking(
                    spec, unlinked, rels, per_spec_target_vas[spec["id"]]
                )
                bodies_parts.append(placed)
                target_map[spec["id"]] = read_text_slice(raw, secs, spec["start"], spec["end"])

                records.append({
                    "id": spec["id"],
                    "component": "orderbook",
                    "issue": 3915,
                    "label": spec["label"],
                    "start": spec["start"],
                    "end": spec["end"],
                    "source_offset": spec["source_offset"],
                    "source_body_sha256": sha256_hex(placed),
                    "relocations": surviving,
                })
                comparison_records.append({
                    "id": spec["id"],
                    "compiled_symbol": f"twap_add_twins::TwapTracker::{spec['key']}",
                    "start": spec["start"],
                    "end": spec["end"],
                    "size": size,
                    "total_relocations": len(rels),
                    "placed_relocations": placed_log,
                    "surviving_relocations": surviving,
                    "source_offset": spec["source_offset"],
                    "source_body_sha256": sha256_hex(placed),
                })

            bodies = b"".join(bodies_parts)

            if args.double_build:
                with tempfile.TemporaryDirectory(prefix="re006-twap-add-build2-") as td2:
                    t2 = Path(td2)
                    found2 = compile_twins(manifest_path, t2 / "target", t2 / "cargo-home")
                    for spec in SPECS:
                        _, b1, r1 = found1[spec["key"]]
                        _, b2, r2 = found2[spec["key"]]
                        require(b1 == b2, f"non-deterministic build body for {spec['id']}")
                        require(
                            [(r["offset"], r["kind"], r["addend"]) for r in r1]
                            == [(r["offset"], r["kind"], r["addend"]) for r in r2],
                            f"non-deterministic relocs for {spec['id']}",
                        )

            summary = verify_records_against_target(raw, secs, bodies, records, run_controls=args.controls)

            if args.controls:
                run_source_negative_control(target_map, t1 / "target")

        records_doc = {
            "schema": "node115-re-records-v1",
            "target": TARGET_REL,
            "target_sha256": TARGET_SHA256,
            "toolchain": TOOLCHAIN,
            "bodies": "bodies.bin",
            "bodies_sha256": sha256_hex(bodies),
            "records": records,
        }
        comparison_doc = {
            "packet": "RE-006-i3915-twap-add-twins-5a10870",
            "component": "orderbook",
            "issue": 3915,
            "target": TARGET_REL,
            "target_sha256": TARGET_SHA256,
            "toolchain": TOOLCHAIN,
            "zero_peeking": {
                "target_text_reads_during_prediction": 0,
                "anchors_strictly_non_orderbook": True,
                "elf_dynamic_tables_used": [".rela.plt", ".rela.dyn", ".dynsym", ".dynstr", ".got", ".plt"],
            },
            "bodies_sha256": sha256_hex(bodies),
            "summary": summary,
            "records": comparison_records,
        }
        if args.write:
            (HERE / "bodies.bin").write_bytes(bodies)
            (HERE / "records.json").write_text(
                json.dumps(records_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            (HERE / "comparison.json").write_text(
                json.dumps(comparison_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            manifest_files = [
                "README.md",
                "bodies.bin",
                "comparison.json",
                "harness/Cargo.lock",
                "harness/Cargo.toml",
                "harness/dep/Cargo.toml",
                "harness/dep/src/lib.rs",
                "harness/src/main.rs",
                "records.json",
                "verify.py",
            ]
            write_manifest(manifest_files)
        else:
            verify_manifest()
            require(
                (HERE / "bodies.bin").read_bytes() == bodies,
                "rebuilt bodies.bin differs from committed bodies.bin",
            )
            require(
                json.loads((HERE / "records.json").read_text(encoding="utf-8")) == records_doc,
                "rebuilt records.json differs from committed records.json",
            )
            require(
                json.loads((HERE / "comparison.json").read_text(encoding="utf-8")) == comparison_doc,
                "rebuilt comparison.json differs from committed comparison.json",
            )
        print(
            f"REBUILD OK: 2 twins, {summary['total_bytes']} B, "
            f"{summary['raw_equal_bytes']}/{summary['total_bytes']} B ({summary['raw_equal_pct']}%) raw-equal, "
            f"0 non-reloc diffs, bodies_sha256={sha256_hex(bodies)}"
        )

    if args.check:
        n_manifest = verify_manifest()
        bodies = (HERE / "bodies.bin").read_bytes()
        rec_doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
        require(rec_doc["target_sha256"] == TARGET_SHA256, "records target_sha256 mismatch")
        require(rec_doc["bodies_sha256"] == sha256_hex(bodies), "records bodies_sha256 mismatch")
        summary = verify_records_against_target(
            raw, secs, bodies, rec_doc["records"], run_controls=args.controls
        )
        print(
            f"CHECK OK: {n_manifest} MANIFEST files, 2 twins, {summary['total_bytes']} B, "
            f"{summary['raw_equal_bytes']}/{summary['total_bytes']} B ({summary['raw_equal_pct']}%) raw-equal, "
            f"0 non-reloc diffs"
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
