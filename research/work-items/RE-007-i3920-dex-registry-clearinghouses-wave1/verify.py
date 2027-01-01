#!/usr/bin/env python3
"""Offline deterministic verifier & builder for RE-007-i3920-dex-registry-clearinghouses-wave1.

Compiles `ext.rs` + `main.rs` (`#![forbid(unsafe_code)]`, zero external deps) twice
with `rustc +1.95.0 --edition=2021 -C opt-level=3 -C overflow-checks=yes
-C relocation-model=pie -C codegen-units=1`, runs built-in Rust unit tests, verifies
bit-for-bit deterministic codegen across both builds, compares both previously
uncompared `dex-registry` (#3920) FDEs against Node #115 `artifacts/node/115/hl-node`,
verifies ELF relocation targets, runs negative/corruption controls, and emits
`bodies.bin`, `windows.json`, and an optional byte-window delta JSON.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

from elf_index import sections  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
PACKET_REL = "research/work-items/RE-007-i3920-dex-registry-clearinghouses-wave1"

RUSTC_FLAGS = [
    "+1.95.0",
    "--edition=2021",
    "-C",
    "opt-level=3",
    "-C",
    "overflow-checks=yes",
    "-C",
    "relocation-model=pie",
    "-C",
    "codegen-units=1",
]

TARGETS = [
    {
        "id": "node115-i3920-dexreg-register-cgu3-557d9f0",
        "symbol_substr": "dexreg_registerNt",
        "label": "dex-registry: clearinghouses generic dexreg_register<St> (+0x7c0) CGU3 copy (0x557d9f0)",
        "start": 0x557D9F0,
        "end": 0x557DBB7,
        "expected_relocs": 10,
    },
    {
        "id": "node115-i3920-dexreg-is-active-434fae0",
        "symbol_substr": "dexreg_is_active",
        "label": "dex-registry: clearinghouses dexreg_is_active query (0x434fae0)",
        "start": 0x434FAE0,
        "end": 0x434FC29,
        "expected_relocs": 9,
    },
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_pt_load(elf: bytes) -> list[tuple[int, int, int]]:
    e_phoff = struct.unpack_from("<Q", elf, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", elf, 54)
    segs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, _f, p_offset, p_vaddr, _, p_filesz, _, _ = struct.unpack_from("<IIQQQQQQ", elf, off)
        if p_type == 1:
            segs.append((p_vaddr, p_vaddr + p_filesz, p_offset))
    return segs


def read_va(elf: bytes, segs: list[tuple[int, int, int]], va: int, size: int) -> bytes:
    for s, e, o in segs:
        if s <= va and va + size <= e:
            return elf[o + (va - s) : o + (va - s) + size]
    raise ValueError(f"VA 0x{va:x}..0x{va+size:x} outside PT_LOAD")


def extract_funcs(obj_bytes: bytes, substrs: list[str]) -> dict[str, tuple[bytes, list[dict]]]:
    shoff = struct.unpack_from("<Q", obj_bytes, 40)[0]
    shentsize, shnum, _ = struct.unpack_from("<HHH", obj_bytes, 58)
    shs = [struct.unpack_from("<IIQQQQIIQQ", obj_bytes, shoff + i * shentsize) for i in range(shnum)]
    symtab = next(sh for sh in shs if sh[1] == 2)
    strtab_sh = shs[symtab[6]]
    strtab = obj_bytes[strtab_sh[4] : strtab_sh[4] + strtab_sh[5]]

    def sym_name(idx: int) -> str:
        o = struct.unpack_from("<I", obj_bytes, symtab[4] + idx * symtab[9])[0]
        return strtab[o : strtab.index(0, o)].decode("utf-8", errors="replace")

    relocs_by_sec: dict[int, list[tuple[int, int, str, int]]] = {}
    for sh in shs:
        if sh[1] == 4:
            lst = relocs_by_sec.setdefault(sh[7], [])
            for p in range(sh[4], sh[4] + sh[5], sh[9]):
                r_off, r_info, r_addend = struct.unpack_from("<QQq", obj_bytes, p)
                lst.append((r_off, r_info & 0xFFFFFFFF, sym_name(r_info >> 32), r_addend))

    found: dict[str, tuple[bytes, list[dict]]] = {}
    n_syms = symtab[5] // symtab[9]
    for i in range(n_syms):
        st_name, st_info, _other, st_shndx, st_val, st_size = struct.unpack_from(
            "<IBBHQQ", obj_bytes, symtab[4] + i * symtab[9]
        )
        if (st_info & 0xF) != 2 or st_size == 0:
            continue
        full = strtab[st_name : strtab.index(0, st_name)].decode("utf-8", errors="replace")
        for sub in substrs:
            if sub in full:
                sec = shs[st_shndx]
                body = obj_bytes[sec[4] + st_val : sec[4] + st_val + st_size]
                rs = [
                    {
                        "offset": r_off - st_val,
                        "width": 4,
                        "type": r_type,
                        "addend": r_addend,
                        "symbol": r_sym,
                    }
                    for r_off, r_type, r_sym, r_addend in sorted(relocs_by_sec.get(st_shndx, []))
                    if st_val <= r_off < st_val + st_size
                ]
                found[sub] = (body, rs)
    return found


def compile_once(out_dir: Path, substrs: list[str], run_tests: bool = False) -> dict[str, tuple[bytes, list[dict]]]:
    ext_lib = out_dir / "libext.rlib"
    subprocess.run(
        [
            "rustc",
            *RUSTC_FLAGS,
            "--crate-name",
            "ext",
            "--crate-type=rlib",
            "-o",
            str(ext_lib),
            str(PACKET_DIR / "ext.rs"),
        ],
        check=True,
    )
    if run_tests:
        test_bin = out_dir / "clearinghouses_test"
        subprocess.run(
            [
                "rustc",
                *RUSTC_FLAGS,
                "--test",
                "--extern",
                f"ext={ext_lib}",
                "-o",
                str(test_bin),
                str(PACKET_DIR / "main.rs"),
            ],
            check=True,
        )
        subprocess.run([str(test_bin)], check=True, stdout=subprocess.DEVNULL)

    obj = out_dir / "main.o"
    subprocess.run(
        [
            "rustc",
            *RUSTC_FLAGS,
            "--crate-type=bin",
            "--extern",
            f"ext={ext_lib}",
            "-C",
            "symbol-mangling-version=v0",
            "--emit=obj",
            "-o",
            str(obj),
            str(PACKET_DIR / "main.rs"),
        ],
        check=True,
    )
    found = extract_funcs(obj.read_bytes(), substrs)
    missing = set(substrs) - set(found)
    if missing:
        raise RuntimeError(f"Missing symbols: {sorted(missing)}")
    return found


def compare_masked(cand: bytes, tgt: bytes, reloc_offsets: list[int]) -> list[int]:
    if len(cand) != len(tgt):
        return [-1]
    masked = {b for o in reloc_offsets for b in range(o, o + 4)}
    return [i for i in range(len(cand)) if i not in masked and cand[i] != tgt[i]]


def run_build_and_verify(
    repo_root: Path,
    write: bool = False,
    self_test: bool = True,
) -> tuple[bytes, dict, dict]:
    for fn in ("ext.rs", "main.rs"):
        if "#![forbid(unsafe_code)]" not in (PACKET_DIR / fn).read_text(encoding="utf-8"):
            raise RuntimeError(f"Missing #![forbid(unsafe_code)] in {fn}")

    elf = (repo_root / TARGET_REL).read_bytes()
    if len(elf) != TARGET_SIZE or sha256_bytes(elf) != TARGET_SHA256:
        raise RuntimeError("Target binary digest/size mismatch")
    segs = parse_pt_load(elf)
    secs = {s["name"]: s for s in sections(elf)}
    got_lo, got_hi = secs[".got"]["address"], secs[".got"]["address"] + secs[".got"]["size"]
    plt_lo, plt_hi = secs[".plt"]["address"], secs[".plt"]["address"] + secs[".plt"]["size"]
    text_lo, text_hi = secs[".text"]["address"], secs[".text"]["address"] + secs[".text"]["size"]

    substrs = [t["symbol_substr"] for t in TARGETS]
    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()

    with tempfile.TemporaryDirectory(prefix="s6-dx-b1-") as d1, tempfile.TemporaryDirectory(
        prefix="s6-dx-b2-"
    ) as d2:
        b1 = compile_once(Path(d1), substrs, run_tests=True)
        b2 = compile_once(Path(d2), substrs, run_tests=False)
        for sub in substrs:
            if b1[sub][0] != b2[sub][0] or b1[sub][1] != b2[sub][1]:
                raise RuntimeError(f"Non-deterministic double-build for {sub}")

    bodies_buf = bytearray()
    records = []
    delta_windows = []
    tot_bytes = tot_raw = tot_relocs = neg_controls = 0

    for t in TARGETS:
        cand, relocs = b1[t["symbol_substr"]]
        va, end = t["start"], t["end"]
        sz = end - va
        tgt = read_va(elf, segs, va, sz)
        if len(cand) != sz:
            raise RuntimeError(f"Size mismatch for {t['id']}: {len(cand)} != {sz}")
        if len(relocs) != t["expected_relocs"]:
            raise RuntimeError(f"Reloc count mismatch for {t['id']}: {len(relocs)} != {t['expected_relocs']}")

        rel_offs = [r["offset"] for r in relocs]
        diffs = compare_masked(cand, tgt, rel_offs)
        if diffs:
            raise RuntimeError(f"Non-relocation diffs for {t['id']}: {diffs}")

        decoded_relocs = []
        for r in relocs:
            off = r["offset"]
            disp = struct.unpack_from("<i", tgt, off)[0]
            dst = va + off + 4 + disp
            if r["type"] in (9, 41, 42) and not (got_lo <= dst < got_hi):
                raise RuntimeError(f"GOT target 0x{dst:x} outside .got at 0x{va:x}+0x{off:x}")
            if r["type"] == 4 and not ((text_lo <= dst < text_hi) or (plt_lo <= dst < plt_hi)):
                raise RuntimeError(f"Call target 0x{dst:x} outside .text/.plt at 0x{va:x}+0x{off:x}")
            decoded_relocs.append(
                {
                    "offset": off,
                    "width": 4,
                    "type": r["type"],
                    "addend": r["addend"],
                    "target_va": f"0x{dst:x}",
                }
            )

        if self_test:
            # 1. End shift (+1 byte)
            if not compare_masked(cand, read_va(elf, segs, va, sz + 1), rel_offs):
                raise RuntimeError(f"End-shift control failed for {t['id']}")
            neg_controls += 1
            # 2. Entry opcode flip
            bad_e = bytearray(tgt)
            bad_e[0] ^= 0xFF
            if not compare_masked(cand, bytes(bad_e), rel_offs):
                raise RuntimeError(f"Entry-flip control failed for {t['id']}")
            neg_controls += 1
            # 3. Interior non-reloc byte flip
            masked_set = {b for o in rel_offs for b in range(o, o + 4)}
            interior = next(i for i in range(1, sz) if i not in masked_set)
            bad_i = bytearray(tgt)
            bad_i[interior] ^= 0x01
            if not compare_masked(cand, bytes(bad_i), rel_offs):
                raise RuntimeError(f"Interior-flip control failed for {t['id']}")
            neg_controls += 1
            # 4. GOT target bounds corruption control
            got_r = next(r for r in relocs if r["type"] in (9, 41, 42))
            bad_g = bytearray(tgt)
            bad_g[got_r["offset"] + 3] ^= 0x7F
            bad_dst = va + got_r["offset"] + 4 + struct.unpack_from("<i", bad_g, got_r["offset"])[0]
            if got_lo <= bad_dst < got_hi:
                raise RuntimeError(f"GOT-corruption control failed for {t['id']}")
            neg_controls += 1

        raw_eq = sum(1 for a, b in zip(cand, tgt) if a == b)
        body_off = len(bodies_buf)
        bodies_buf.extend(cand)
        tot_bytes += sz
        tot_raw += raw_eq
        tot_relocs += len(relocs)

        records.append(
            {
                "id": t["id"],
                "label": t["label"],
                "start": va,
                "end": end,
                "start_hex": f"0x{va:x}",
                "end_hex": f"0x{end:x}",
                "size": sz,
                "source_offset": body_off,
                "source_body_sha256": sha256_bytes(cand),
                "target_body_sha256": sha256_bytes(tgt),
                "raw_equal_bytes": raw_eq,
                "relocations": decoded_relocs,
                "non_relocation_diffs": 0,
            }
        )
        rec_idx = len(records) - 1
        delta_windows.append(
            {
                "id": t["id"],
                "label": t["label"],
                "component": "dex-registry",
                "target": "node115",
                "start": va,
                "end": end,
                "target_body_sha256": sha256_bytes(tgt),
                "source": {
                    "path": f"{PACKET_REL}/bodies.bin",
                    "encoding": "binary",
                    "offset": body_off,
                    "body_sha256": sha256_bytes(cand),
                },
                "source_kind": "rebuilt-rust",
                "boundary_basis": "eh_frame-fde",
                "evidence": f"{PACKET_REL}/windows.json",
                "relocations": {
                    "path": f"{PACKET_REL}/windows.json",
                    "pointer": ["records", rec_idx, "relocations"],
                },
            }
        )

    bodies_final = bytes(bodies_buf)
    doc = {
        "schema_version": 1,
        "work_item": "RE-007-i3920-dex-registry-clearinghouses-wave1",
        "issue": "#3920",
        "component": "dex-registry",
        "target_release": "node-115",
        "target_path": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "compiler": {
            "rustc": rustc_ver,
            "flags": RUSTC_FLAGS,
            "ext_sha256": sha256_bytes((PACKET_DIR / "ext.rs").read_bytes()),
            "main_sha256": sha256_bytes((PACKET_DIR / "main.rs").read_bytes()),
            "forbid_unsafe_code": True,
            "external_crates": [],
            "double_build_deterministic": True,
        },
        "summary": {
            "fdes": len(records),
            "total_bytes": tot_bytes,
            "raw_equal_bytes": tot_raw,
            "relocations": tot_relocs,
            "relocation_bytes": tot_relocs * 4,
            "equal_non_relocation_bytes": tot_bytes - tot_relocs * 4,
            "non_relocation_diffs": 0,
            "negative_controls_rejected": neg_controls,
            "bodies_bin_sha256": sha256_bytes(bodies_final),
        },
        "records": records,
    }
    doc_bytes = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    delta = {
        "evidence_sha256": {
            f"{PACKET_REL}/bodies.bin": sha256_bytes(bodies_final),
            f"{PACKET_REL}/windows.json": sha256_bytes(doc_bytes),
        },
        "windows": delta_windows,
    }
    if write:
        (PACKET_DIR / "bodies.bin").write_bytes(bodies_final)
        (PACKET_DIR / "windows.json").write_bytes(doc_bytes)
    return bodies_final, doc, delta


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    bodies, doc, _delta = run_build_and_verify(
        REPO_ROOT, write=args.write, self_test=args.self_test or args.check
    )
    s = doc["summary"]
    print(
        f"DEX-REGISTRY CLEARINGHOUSES WAVE1: fdes={s['fdes']} bytes={s['total_bytes']} "
        f"raw_equal={s['raw_equal_bytes']} relocs={s['relocations']} "
        f"non_reloc_equal={s['equal_non_relocation_bytes']}/{s['equal_non_relocation_bytes']} "
        f"diffs={s['non_relocation_diffs']} neg_controls={s['negative_controls_rejected']}"
    )
    if args.check:
        if (PACKET_DIR / "bodies.bin").read_bytes() != bodies:
            raise SystemExit("bodies.bin mismatch")
        if json.loads((PACKET_DIR / "windows.json").read_text(encoding="utf-8")) != doc:
            raise SystemExit("windows.json mismatch")
        print("CHECK PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
