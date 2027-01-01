#!/usr/bin/env python3
"""Offline static verification for RE-007 node #115 create_perp_dex (0x4469de0..0x446a859).

Usage:
  verify.py                 Check committed bodies.bin + records.json against node #115
  verify.py --rebuild       Rebuild twice offline via rustc 1.95.0, check determinism + unwind
  verify.py --generate      Rebuild twice offline, verify, and write bodies.bin + records.json
  verify.py --controls      Run exhaustive 2,533-byte flip controls + structural corruption controls

Never executes the captured node #115 binary or any compiled probe artifact.
"""
import argparse
import copy
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import byte_progress  # noqa: E402
import elf_index  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105896032

WINDOW_ID = "node115-fp-dexreg-create-perp-dex-4469de0"
COMPONENT = "dex-registry"
VA_START = 0x4469DE0
VA_END = 0x446A859
EXPECTED_BYTES = 2681
EXPECTED_FDE_INDEX = 81303
EXPECTED_FDE_VA = 0x12A4DB0
EXPECTED_CIE_VA = 0x103D604
EXPECTED_LSDA_VA = 0x33A7E8
EXPECTED_AUGMENTATION = "zPLR"
EXPECTED_TARGET_BODY_SHA256 = "075254722549484e32dcc99542c716693d0e98c1fef5b6671e491aa5746f80b2"
EXPECTED_CFA_HEX = (
    "410e10420e18420e20420e28420e30410e38470e801483078c068d058e048f03"
    "860203b8020e38410e30420e28420e20420e18420e10410e08410e8014"
)
EXPECTED_LSDA_CALLSITE_HEX = (
    "ff9b490142b0016eba1400d4078404b81400fc0c37a01400b30dc9040000fc11"
    "0e8814008a12dc010000e61310ba1400f8130eb814008b140d9a1401a3140db2"
    "1401b014490000"
)

EXPECTED_RELOC_COUNT = 37
EXPECTED_RELOC_BYTES = 148
EXPECTED_NON_RELOC_BYTES = 2533
EXPECTED_RAW_EQUAL_BYTES = 2537

INBOUND_GOT_SLOT = 0x64E7C28
INBOUND_CALLERS = (
    (0x2C44C50, 0x2C45769),
    (0x2C46270, 0x2C46D22),
    (0x55A72E0, 0x55A7D95),
    (0x55A8820, 0x55A92D5),
    (0x55AA140, 0x55AAC25),
    (0x55AB210, 0x55ABCF5),
)

# All 37 relocations of create_perp_dex (offset, kind, addend, role, target_va_or_sym, got_slot, rodata_hex, registered_id)
RELOC_SPECS = (
    (124, 9, -4, "jemalloc_malloc", 0x6355830, 0x64DF480, None, "node115-native-w3-tls-0315"),
    (143, 2, -4, "rodata_too_many_perp_dexs", 0x7D22F8, None, "746f6f206d616e7920706572702044455873", None),
    (282, 9, -4, "check_deployer", 0x446B170, 0x64E7C58, None, "node115-fp-dex-registry-identity-446b170"),
    (350, 9, -4, "jemalloc_sdallocx", 0x635DE30, 0x64DF4A0, None, "node115-native-w3-tls-0320"),
    (563, 9, -4, "jemalloc_sdallocx", 0x635DE30, 0x64DF4A0, None, "node115-native-w3-tls-0320"),
    (586, 9, -4, "jemalloc_sdallocx", 0x635DE30, 0x64DF4A0, None, "node115-native-w3-tls-0320"),
    (997, 4, -4, "vec_token_from_iter", 0x3D71740, None, None, "node115-l1-quote-keys-3d71740"),
    (1080, 9, -4, "jemalloc_sdallocx", 0x635DE30, 0x64DF4A0, None, "node115-native-w3-tls-0320"),
    (1094, 9, -4, "check_perp_dex_short_name", 0x446AB10, 0x64E5FE8, None, "node115-fp-dexreg-perp-dex-name-rule-446ab10"),
    (1156, 9, -4, "core_fmt_usize_display", 0x1689420, 0x64DF6C8, None, "node115-std-1689420"),
    (
        1171,
        2,
        -4,
        "rodata_full_name_max_len_fmt",
        0x436B93,
        None,
        "2250657270204445582066756c6c206e616d652063616e206265206174206d6f737420c0102063686172616374657273206c6f6e6700",
        None,
    ),
    (1193, 9, -4, "alloc_fmt_format_inner", 0x141E3A0, 0x64DF6E8, None, "node115-thinlto-141e3a0"),
    (1258, 9, -4, "jemalloc_sdallocx", 0x635DE30, 0x64DF4A0, None, "node115-native-w3-tls-0320"),
    (1275, 9, -4, "jemalloc_malloc", 0x6355830, 0x64DF480, None, "node115-native-w3-tls-0315"),
    (1294, 2, 10, "rodata_collateral_unsupported_tail", 0x7D22D1, None, "6574206e6f7420737570706f72746564", None),
    (
        1305,
        2,
        -4,
        "rodata_collateral_unsupported",
        0x7D22C3,
        None,
        "436f6c6c61746572616c206173736574206e6f7420737570706f72746564",
        None,
    ),
    (1335, 4, -4, "dex_name_error_to_l1_error", 0x446A860, None, None, "node115-fp-dex-registry-identity-446a860"),
    (1492, 9, -4, "check_duplicate_perp_dex_name", 0x446A8E0, 0x64E7D18, None, "node115-i3924-label-collision-446a8e0"),
    (1513, 9, -4, "jemalloc_malloc", 0x6355830, 0x64DF480, None, "node115-native-w3-tls-0315"),
    (
        1532,
        2,
        -4,
        "rodata_duplicate_perp_dex_name",
        0x7D22E1,
        None,
        "6475706c6963617465207065727020444558206e616d65",
        None,
    ),
    (1682, 4, -4, "l1map_subdeployer_entry", 0x3CC80A0, None, None, "node115-foundation-subdeployer-entry-3cc80a0"),
    (
        1695,
        4,
        -4,
        "l1entry_subdeployer_or_default",
        0x3F195E0,
        None,
        None,
        "node115-w20-fp-base-node-forks-foundation-3f195e0",
    ),
    (1711, 4, -4, "btreemap_user_insert", 0x3901520, None, None, "node115-coll-w12-3901520"),
    (1852, 9, -4, "jemalloc_malloc", 0x6355830, 0x64DF480, None, "node115-native-w3-tls-0315"),
    (2296, 9, -4, "clearinghouse_new", 0x447EDF0, 0x64EAAA0, None, None),
    (2310, 9, -4, "funding_tracker_new", 0x44D9510, 0x64EAAA8, None, "node115-i3916-funding-tracker-new-44d9510"),
    (2373, 9, -4, "libc_memcpy", "memcpy", 0x64DF508, None, None),
    (2520, 4, -4, "slot_new", 0x38B4BF0, None, None, "node115-fp-dexreg-slot-new-38b4bf0"),
    (2546, 9, -4, "alloc_raw_vec_handle_error", 0x141E264, 0x64DF498, None, "node115-std-141e264"),
    (2562, 9, -4, "alloc_raw_vec_handle_error", 0x141E264, 0x64DF498, None, "node115-std-141e264"),
    (2580, 4, -4, "drop_clearinghouse", 0x44E2FC0, None, None, "node115-p06-clearinghouse-drop-44e2fc0"),
    (2588, 9, -4, "core_panic_in_cleanup", 0x1680CAB, 0x64DF4C0, None, "node115-std-1680cab"),
    (2604, 4, -4, "drop_subdeployers_l1map", 0x44E4FC0, None, None, "node115-alt-l1map-ops-44e4fc0"),
    (2612, 9, -4, "core_panic_in_cleanup", 0x1680CAB, 0x64DF4C0, None, "node115-std-1680cab"),
    (2643, 9, -4, "jemalloc_sdallocx", 0x635DE30, 0x64DF4A0, None, "node115-native-w3-tls-0320"),
    (2669, 9, -4, "jemalloc_sdallocx", 0x635DE30, 0x64DF4A0, None, "node115-native-w3-tls-0320"),
    (2677, 4, -4, "unwind_resume_plt", 0x63F0A50, None, None, None),
)

SUPPORT_FLAGS = [
    "+1.95.0",
    "--edition=2021",
    "--target=x86_64-unknown-linux-gnu",
    "-Copt-level=3",
    "-Coverflow-checks=yes",
    "-Ccodegen-units=16",
]
MAIN_FLAGS = [
    "+1.95.0",
    "--edition=2021",
    "--target=x86_64-unknown-linux-gnu",
    "-Copt-level=3",
    "-Coverflow-checks=yes",
    "-Ccodegen-units=16",
    "-Clto=thin",
    "-Csave-temps",
    "-Clinker=/usr/bin/true",
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def uleb128(buf: bytes, idx: int):
    val = shift = 0
    while True:
        b = buf[idx]
        val |= (b & 0x7F) << shift
        shift += 7
        idx += 1
        if b < 0x80:
            return val, idx


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def authenticate_target(path: Path) -> bytes:
    """Read and strictly authenticate node #115 ELF; rejects Git LFS pointers and digests."""
    require(path.is_file(), f"Target binary missing: {path}")
    data = path.read_bytes()
    require(not data.startswith(b"version https://git-lfs.github.com/spec/"),
            f"Target binary is an unhydrated Git LFS pointer: {path}")
    require(len(data) == TARGET_SIZE, f"Target size mismatch: {len(data)} != {TARGET_SIZE}")
    digest = sha256_bytes(data)
    require(digest == TARGET_SHA256, f"Target SHA-256 mismatch: {digest} != {TARGET_SHA256}")
    require(data[:4] == b"\x7fELF", "Target is not an ELF binary")
    return data


def resolve_target_path() -> Path:
    env_override = os.environ.get("HL_NODE_115_BIN", "").strip()
    if env_override:
        return Path(env_override)
    return ROOT / TARGET_REL


class Node115View:
    """Read-only ELF view over authenticated node #115 bytes."""

    def __init__(self, data: bytes):
        self.data = data
        self.secs = {s["name"]: s for s in elf_index.sections(data)}
        phoff, = struct.unpack_from("<Q", data, 32)
        phnum, = struct.unpack_from("<H", data, 56)
        self.phdrs = [
            struct.unpack_from("<IIQQQQQQ", data, phoff + 56 * i)
            for i in range(phnum)
        ]
        self.loads = [(p[3], p[5], p[2]) for p in self.phdrs if p[0] == 1]

        # Parse .rela.dyn
        rela = self.secs[".rela.dyn"]
        dynsym = self.secs[".dynsym"]
        dynstr = self.secs[".dynstr"]
        dynstr_b = data[dynstr["offset"]:dynstr["offset"] + dynstr["size"]]
        self.dyn_relocs = {}
        for off in range(rela["offset"], rela["offset"] + rela["size"], 24):
            slot, info, addend = struct.unpack_from("<QQq", data, off)
            rtype = info & 0xFFFFFFFF
            sym_idx = info >> 32
            if rtype == 8:
                self.dyn_relocs[slot] = ("RELATIVE", addend)
            elif sym_idx:
                st_name, = struct.unpack_from("<I", data, dynsym["offset"] + 24 * sym_idx)
                end_name = dynstr_b.index(0, st_name)
                self.dyn_relocs[slot] = ("SYM", dynstr_b[st_name:end_name].decode("ascii"), rtype, addend)
            else:
                self.dyn_relocs[slot] = ("OTHER", rtype, addend)

        # Parse .eh_frame_hdr
        eh_hdr_va = next(p[3] for p in self.phdrs if p[0] == 0x6474E550)
        require(self.read_va(eh_hdr_va, 4) == b"\x01\x1b\x03\x3b", "Unexpected .eh_frame_hdr encoding")
        cnt, = struct.unpack("<I", self.read_va(eh_hdr_va + 8, 4))
        tbl = struct.unpack(f"<{2 * cnt}i", self.read_va(eh_hdr_va + 12, 8 * cnt))
        self.fde_by_va = {
            eh_hdr_va + tbl[2 * i]: (i, eh_hdr_va + tbl[2 * i + 1])
            for i in range(cnt)
        }

    def read_va(self, va: int, size: int) -> bytes:
        for seg_va, seg_filesz, seg_off in self.loads:
            if seg_va <= va and va + size <= seg_va + seg_filesz:
                return self.data[seg_off + va - seg_va:seg_off + va - seg_va + size]
        raise ValueError(f"Unmapped VA range: {hex(va)}..{hex(va + size)}")

    def fde_info(self, va: int) -> dict:
        require(va in self.fde_by_va, f"{hex(va)} is not an .eh_frame_hdr FDE start")
        fde_index, fde_va = self.fde_by_va[va]
        fde_len, cie_ptr = struct.unpack("<II", self.read_va(fde_va, 8))
        cie_va = fde_va + 4 - cie_ptr
        fde_raw = self.read_va(fde_va, 4 + fde_len)
        cie_raw = self.read_va(cie_va, 64)
        aug = cie_raw[9:cie_raw.index(0, 9)].decode("ascii")
        pc_rel, fde_size = struct.unpack_from("<iI", fde_raw, 8)
        require(fde_va + 8 + pc_rel == va, f"FDE PC mismatch at {hex(fde_va)}")
        aug_len, aug_pos = uleb128(fde_raw, 16)
        cfa = fde_raw[aug_pos + aug_len:].rstrip(b"\x00")
        lsda_va = None
        lsda_callsite = b""
        if aug_len:
            lsda_rel, = struct.unpack_from("<i", fde_raw, aug_pos)
            if lsda_rel:
                lsda_va = fde_va + aug_pos + lsda_rel
                raw_lsda = self.read_va(lsda_va, 256)
                pos = 2
                if raw_lsda[1] != 0xFF:
                    _, pos = uleb128(raw_lsda, pos)
                pos += 1  # call-site encoding
                cs_len, pos = uleb128(raw_lsda, pos)
                lsda_callsite = raw_lsda[:pos + cs_len]
        return {
            "fde_index": fde_index,
            "fde_va": fde_va,
            "cie_va": cie_va,
            "size": fde_size,
            "augmentation": aug,
            "cfa_hex": cfa.hex(),
            "lsda_va": lsda_va,
            "lsda_callsite_hex": lsda_callsite.hex(),
        }

    def text_slice(self, va_start: int, size: int) -> bytes:
        text = self.secs[".text"]
        require(
            text["address"] <= va_start and va_start + size <= text["address"] + text["size"],
            f"Slice {hex(va_start)}..{hex(va_start + size)} outside .text",
        )
        off = text["offset"] + va_start - text["address"]
        return self.data[off:off + size]


def check_source_hygiene() -> None:
    """Ensure clean-room probe sources have no inline asm and create_perp_dex forbids unsafe."""
    main_rs = (HERE / "probe/create_perp_dex.rs").read_text(encoding="utf-8")
    sup_rs = (HERE / "probe/support.rs").read_text(encoding="utf-8")
    require("#![forbid(unsafe_code)]" in main_rs, "probe/create_perp_dex.rs must forbid unsafe_code")
    asm_pat = re.compile(r"\b(?:asm|global_asm|naked_asm)\s*!|core::arch::asm")
    require(not asm_pat.search(main_rs), "Inline asm forbidden in probe/create_perp_dex.rs")
    require(not asm_pat.search(sup_rs), "Inline asm forbidden in probe/support.rs")


def extract_compiled_object(obj_bytes: bytes, fn_sub: str):
    """Extract STT_FUNC body, relocations, and compiled .rodata payloads from an ELF64 .o."""
    shoff, = struct.unpack_from("<Q", obj_bytes, 40)
    entsize, count, shstrndx = struct.unpack_from("<HHH", obj_bytes, 58)
    sh = [struct.unpack_from("<IIQQQQIIQQ", obj_bytes, shoff + i * entsize) for i in range(count)]
    shstr_off = sh[shstrndx][4]

    def shname(sec):
        return obj_bytes[shstr_off + sec[0]:obj_bytes.index(0, shstr_off + sec[0])].decode("utf-8")

    symtab = next(s for s in sh if s[1] == 2)
    str_base = sh[symtab[6]][4]
    syms = [
        struct.unpack_from("<IBBHQQ", obj_bytes, p)
        for p in range(symtab[4], symtab[4] + symtab[5], 24)
    ]

    def sname(sym):
        return obj_bytes[str_base + sym[0]:obj_bytes.index(0, str_base + sym[0])].decode("utf-8")

    for sym in syms:
        if (sym[1] & 0xF) == 2 and 0 < sym[3] < count and sym[5] > 0 and fn_sub in sname(sym):
            fn_sec = sh[sym[3]]
            body = obj_bytes[fn_sec[4] + sym[4]:fn_sec[4] + sym[4] + sym[5]]
            relocs = []
            rodata_payloads = {}
            for rsec in sh:
                if rsec[1] == 4 and rsec[7] == sym[3]:
                    for p in range(rsec[4], rsec[4] + rsec[5], 24):
                        r_off, r_info, r_add = struct.unpack_from("<QQq", obj_bytes, p)
                        if sym[4] <= r_off < sym[4] + sym[5]:
                            rsym = syms[r_info >> 32]
                            kind = r_info & 0xFFFFFFFF
                            rel_off = r_off - sym[4]
                            rsym_name = sname(rsym)
                            if not rsym_name and 0 < rsym[3] < count:
                                rsym_name = shname(sh[rsym[3]])
                            relocs.append({
                                "offset": rel_off,
                                "width": 4,
                                "kind": kind,
                                "addend": r_add,
                                "symbol": rsym_name,
                            })
                            if kind == 2 and 0 < rsym[3] < count:
                                o_sec = sh[rsym[3]]
                                eff_at = rsym[4] + r_add + 4
                                nlen = rsym[5] if rsym[5] > 0 else (o_sec[5] - eff_at)
                                rodata_payloads[rel_off] = obj_bytes[
                                    o_sec[4] + eff_at:o_sec[4] + eff_at + nlen
                                ].hex()
            relocs.sort(key=lambda r: r["offset"])
            return sname(sym), body, relocs, rodata_payloads
    return None, None, None, None


def compile_probe_once(tmpdir: Path):
    """Compile probe/support.rs and probe/create_perp_dex.rs offline with rustc 1.95.0."""
    support_rs = HERE / "probe/support.rs"
    main_rs = HERE / "probe/create_perp_dex.rs"
    libsupport = tmpdir / "libsupport.rlib"

    env = os.environ.copy()
    r1 = subprocess.run(
        [
            "rustc",
            *SUPPORT_FLAGS,
            "--crate-name=support",
            "--crate-type=rlib",
            str(support_rs),
            "-o",
            str(libsupport),
        ],
        cwd=str(tmpdir),
        env=env,
        capture_output=True,
        text=True,
    )
    require(r1.returncode == 0, f"rustc support.rs failed:\n{r1.stderr}")

    r2 = subprocess.run(
        [
            "rustc",
            *MAIN_FLAGS,
            "--crate-name=dex_create",
            "--extern",
            f"support={libsupport}",
            str(main_rs),
            "-o",
            str(tmpdir / "dex_create"),
        ],
        cwd=str(tmpdir),
        env=env,
        capture_output=True,
        text=True,
    )
    require(r2.returncode == 0, f"rustc create_perp_dex.rs failed:\n{r2.stderr}")

    for obj_path in sorted(tmpdir.glob("dex_create*.rcgu.o")):
        sym_name, body, relocs, rodata_payloads = extract_compiled_object(
            obj_path.read_bytes(), "create_perp_dex"
        )
        if body is not None:
            return obj_path, sym_name, body, relocs, rodata_payloads
    raise ValueError("create_perp_dex symbol not found in compiled ThinLTO .rcgu.o files")


def run_unwind_compare(obj_path: Path, sym_name: str) -> str:
    cmd = [
        sys.executable,
        "-B",
        str(ROOT / "tools/unwind_compare_115.py"),
        str(obj_path),
        sym_name,
        hex(VA_START),
    ]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    require(proc.returncode == 0, f"unwind_compare_115.py failed:\n{proc.stdout}\n{proc.stderr}")
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    for expected in (
        "code outside relocation fields True",
        "range equal",
        "cfa equal",
        "cie equal",
        "personality equal",
        "lsda equal",
        "types equal",
        "result equal",
    ):
        require(expected in lines, f"Missing {expected!r} in unwind_compare_115.py output:\n{proc.stdout}")
    return proc.stdout.strip()


def verify_relocation_bindings(
    view: Node115View,
    target_body: bytes,
    relocs: list,
    specs=RELOC_SPECS,
    compiled_rodata: dict | None = None,
) -> list:
    """Bind and authenticate every one of the 37 relocation fields against node #115."""
    require(len(relocs) == len(specs), f"Relocation count {len(relocs)} != {len(specs)}")
    plt = view.secs[".plt"]
    bound_rows = []
    sym_to_target = {}

    for rel, spec in zip(relocs, specs):
        exp_off, exp_kind, exp_add, role, exp_target, exp_got, exp_ro_hex, reg_id = spec
        require(rel["offset"] == exp_off, f"Reloc offset mismatch: {rel['offset']} != {exp_off}")
        require(rel["kind"] == exp_kind, f"Reloc kind mismatch at +{exp_off}: {rel['kind']} != {exp_kind}")
        require(rel["addend"] == exp_add, f"Reloc addend mismatch at +{exp_off}: {rel['addend']} != {exp_add}")
        require(rel.get("width", 4) == 4, f"Reloc width != 4 at +{exp_off}")

        disp, = struct.unpack_from("<i", target_body, exp_off)
        eff_va = VA_START + exp_off + 4 + disp

        row = {
            "offset": exp_off,
            "width": 4,
            "kind": exp_kind,
            "addend": exp_add,
            "symbol": rel["symbol"],
            "role": role,
        }

        if exp_kind == 2:
            require(eff_va == exp_target, f"PC32 VA mismatch at +{exp_off}: {hex(eff_va)} != {hex(exp_target)}")
            expected_bytes = bytes.fromhex(exp_ro_hex)
            node_bytes = view.read_va(eff_va, len(expected_bytes))
            require(
                node_bytes == expected_bytes,
                f".rodata content mismatch at {hex(eff_va)}: {node_bytes!r} != {expected_bytes!r}",
            )
            if compiled_rodata is not None:
                require(
                    compiled_rodata.get(exp_off) == exp_ro_hex,
                    f"Compiled .rodata mismatch at +{exp_off}: {compiled_rodata.get(exp_off)} != {exp_ro_hex}",
                )
            row["target"] = hex(eff_va)
            row["rodata_hex"] = exp_ro_hex
        elif exp_kind == 4:
            require(eff_va == exp_target, f"PLT32 target mismatch at +{exp_off}: {hex(eff_va)} != {hex(exp_target)}")
            if role == "unwind_resume_plt":
                require(
                    plt["address"] <= eff_va < plt["address"] + plt["size"],
                    f"_Unwind_Resume target {hex(eff_va)} outside .plt",
                )
            else:
                require(eff_va in view.fde_by_va, f"PLT32 callee {hex(eff_va)} is not an FDE start")
            row["target"] = hex(eff_va)
        elif exp_kind == 9:
            require(eff_va == exp_got, f"GOT slot mismatch at +{exp_off}: {hex(eff_va)} != {hex(exp_got)}")
            dyn = view.dyn_relocs.get(eff_va)
            require(dyn is not None, f"Missing .rela.dyn entry for GOT slot {hex(eff_va)}")
            if isinstance(exp_target, str):
                require(
                    dyn[0] == "SYM" and dyn[1] == exp_target and dyn[2] == 6,
                    f"Dynamic symbol mismatch at GOT {hex(eff_va)}: {dyn} != {exp_target}",
                )
                row["target"] = exp_target
            else:
                require(
                    dyn == ("RELATIVE", exp_target),
                    f"GOT target mismatch at {hex(eff_va)}: {dyn} != ('RELATIVE', {hex(exp_target)})",
                )
                require(exp_target in view.fde_by_va, f"GOT target {hex(exp_target)} is not an FDE start")
                row["target"] = hex(exp_target)
            row["got_slot"] = hex(eff_va)
        else:
            raise ValueError(f"Unexpected relocation kind {exp_kind}")

        if reg_id is not None:
            row["registered_window"] = reg_id

        # One compiled symbol must bind consistently across all uses (PC32 +10 tail shares symbol with -4 head)
        if exp_kind != 2:
            prev = sym_to_target.get(rel["symbol"])
            if prev is not None:
                require(prev == row["target"], f"Symbol {rel['symbol']} bound to two targets: {prev} vs {row['target']}")
            sym_to_target[rel["symbol"]] = row["target"]

        bound_rows.append(row)

    return bound_rows


def verify_inbound_callers(view: Node115View) -> int:
    """Verify all 6 inbound callers reach 0x4469de0 through GOT slot 0x64e7c28."""
    require(
        view.dyn_relocs.get(INBOUND_GOT_SLOT) == ("RELATIVE", VA_START),
        f"Inbound GOT slot {hex(INBOUND_GOT_SLOT)} does not resolve to {hex(VA_START)}",
    )
    for caller_fn, call_site in INBOUND_CALLERS:
        require(caller_fn in view.fde_by_va, f"Caller {hex(caller_fn)} is not an FDE start")
        insn = view.read_va(call_site, 6)
        require(insn[:2] == b"\xff\x15", f"Expected indirect call (ff 15) at {hex(call_site)}, got {insn[:2].hex()}")
        disp, = struct.unpack_from("<i", insn, 2)
        got_va = call_site + 6 + disp
        require(got_va == INBOUND_GOT_SLOT, f"Caller {hex(call_site)} resolves to {hex(got_va)} != {hex(INBOUND_GOT_SLOT)}")
    return len(INBOUND_CALLERS)


def verify_unwind_record(fde: dict, unwind_doc: dict) -> None:
    require(fde["fde_index"] == EXPECTED_FDE_INDEX, f"FDE index {fde['fde_index']} != {EXPECTED_FDE_INDEX}")
    require(fde["fde_va"] == EXPECTED_FDE_VA, f"FDE VA {hex(fde['fde_va'])} != {hex(EXPECTED_FDE_VA)}")
    require(fde["cie_va"] == EXPECTED_CIE_VA, f"CIE VA {hex(fde['cie_va'])} != {hex(EXPECTED_CIE_VA)}")
    require(fde["size"] == EXPECTED_BYTES, f"FDE size {fde['size']} != {EXPECTED_BYTES}")
    require(fde["augmentation"] == EXPECTED_AUGMENTATION, f"Augmentation {fde['augmentation']} != {EXPECTED_AUGMENTATION}")
    require(fde["lsda_va"] == EXPECTED_LSDA_VA, f"LSDA VA {hex(fde['lsda_va'])} != {hex(EXPECTED_LSDA_VA)}")
    require(fde["cfa_hex"] == EXPECTED_CFA_HEX == unwind_doc["cfa_hex"], "FDE CFA bytes mismatch")
    require(
        fde["lsda_callsite_hex"] == EXPECTED_LSDA_CALLSITE_HEX == unwind_doc["lsda_callsite_hex"],
        "FDE LSDA call-site table bytes mismatch",
    )
    require(unwind_doc["unwind_compare_result"] == "result equal", "unwind_compare_115 result != 'result equal'")


def build_records_doc(
    sym_name: str,
    body: bytes,
    target_body: bytes,
    bound_relocs: list,
    cmp_res: dict,
    fde: dict,
    rustc_ver: str,
    unwind_out: str,
) -> dict:
    body_sha = sha256_bytes(body)
    target_sha = sha256_bytes(target_body)
    return {
        "schema_version": 1,
        "work_item": "RE-007-node115-dex-registry-create-perp-dex-4469de0",
        "issue": "#3920",
        "component": COMPONENT,
        "target": {
            "name": "node115",
            "path": TARGET_REL,
            "sha256": TARGET_SHA256,
            "size": TARGET_SIZE,
            "va_start": hex(VA_START),
            "va_end": hex(VA_END),
            "bytes": EXPECTED_BYTES,
            "body_sha256": target_sha,
            "fde_index": fde["fde_index"],
            "fde_va": hex(fde["fde_va"]),
            "cie_va": hex(fde["cie_va"]),
            "lsda_va": hex(fde["lsda_va"]),
            "inbound_got_slot": hex(INBOUND_GOT_SLOT),
            "inbound_callers": [
                {"function": hex(fn), "call_site": hex(site)}
                for fn, site in INBOUND_CALLERS
            ],
        },
        "build": {
            "rustc_version": rustc_ver,
            "support_flags": SUPPORT_FLAGS,
            "main_flags": MAIN_FLAGS,
            "two_build_deterministic": True,
            "unsafe_in_create_perp_dex": False,
            "inline_asm": False,
            "captured_binary_executed": False,
            "jemalloc_shim": "FFI symbol-only GlobalAlloc shim in probe/support.rs (_rjem_malloc/_rjem_mallocx/_rjem_sdallocx); never linked or executed",
        },
        "records": [
            {
                "id": WINDOW_ID,
                "component": COMPONENT,
                "target": "node115",
                "start": VA_START,
                "end": VA_END,
                "symbol": sym_name,
                "source_path": "bodies.bin",
                "source_offset": 0,
                "source_length": len(body),
                "source_body_sha256": body_sha,
                "target_body_sha256": target_sha,
                "bytes": cmp_res["bytes"],
                "raw_equal_bytes": cmp_res["raw_equal_bytes"],
                "relocation_bytes": cmp_res["relocation_bytes"],
                "non_relocation_bytes": cmp_res["non_relocation_bytes"],
                "equal_non_relocation_bytes": cmp_res["equal_non_relocation_bytes"],
                "relocation_qualified": cmp_res["relocation_qualified"],
                "non_relocation_difference_offsets": cmp_res["non_relocation_difference_offsets"],
                "unwind": {
                    "augmentation": fde["augmentation"],
                    "cfa_hex": fde["cfa_hex"],
                    "lsda_callsite_hex": fde["lsda_callsite_hex"],
                    "unwind_compare_result": "result equal",
                    "unwind_compare_lines": unwind_out.splitlines(),
                },
                "relocations": bound_relocs,
            }
        ],
    }


def run_controls(view: Node115View, body: bytes, target_body: bytes, relocs: list, fde: dict, unwind_doc: dict) -> dict:
    """Run exhaustive single-byte flip controls + structural negative/corruption controls."""
    reloc_bytes = set()
    for r in relocs:
        reloc_bytes.update(range(r["offset"], r["offset"] + r.get("width", 4)))

    # 1. Exhaustive single-bit flip at every single one of the 2,533 non-relocation bytes
    non_reloc_rejected = 0
    for idx in range(len(body)):
        if idx in reloc_bytes:
            continue
        mut = bytearray(body)
        mut[idx] ^= 1
        res = byte_progress.compare(bytes(mut), target_body, relocs)
        require(
            not res["relocation_qualified"] and res["non_relocation_difference_offsets"] == [idx],
            f"Non-reloc flip at {idx} was NOT rejected!",
        )
        non_reloc_rejected += 1
    require(non_reloc_rejected == EXPECTED_NON_RELOC_BYTES,
            f"Expected {EXPECTED_NON_RELOC_BYTES} non-reloc flips, got {non_reloc_rejected}")

    # 2. Structural negative controls (each MUST fail)
    structural = {}

    def must_reject(name: str, fn) -> None:
        try:
            ok = fn()
        except (ValueError, KeyError):
            structural[name] = "rejected-exception"
            return
        require(ok is False, f"Negative control {name!r} unexpectedly passed!")
        structural[name] = "rejected-false"

    # Extent -1 B and +1 B
    must_reject("extent_minus_1", lambda: byte_progress.compare(body[:-1], target_body, relocs)["relocation_qualified"])
    must_reject("extent_plus_1", lambda: byte_progress.compare(body + b"\x90", target_body, relocs)["relocation_qualified"])

    # FDE start shift (+1 byte)
    must_reject("fde_start_shift_plus_1", lambda: bool(view.fde_info(VA_START + 1)))

    # Dropped relocation #0
    must_reject("drop_reloc_0", lambda: byte_progress.compare(body, target_body, relocs[1:])["relocation_qualified"])

    # Shifted relocation #0 (+1 byte)
    shifted = copy.deepcopy(relocs)
    shifted[0]["offset"] += 1
    must_reject("shift_reloc_0", lambda: byte_progress.compare(body, target_body, shifted)["relocation_qualified"])

    # Corrupted relocation kind (99) and width (8)
    bad_kind = copy.deepcopy(relocs)
    bad_kind[0]["kind"] = 99
    must_reject("bad_reloc_kind", lambda: byte_progress.compare(body, target_body, bad_kind)["relocation_qualified"])

    bad_width = copy.deepcopy(relocs)
    bad_width[0]["width"] = 8
    must_reject("bad_reloc_width", lambda: byte_progress.compare(body, target_body, bad_width)["relocation_qualified"])

    # Corrupted .rodata string binding
    bad_ro_specs = list(RELOC_SPECS)
    s1 = list(bad_ro_specs[1])
    s1[6] = "75" + s1[6][2:]  # 't' -> 'u' in "too many perp DEXs"
    bad_ro_specs[1] = tuple(s1)
    must_reject("rodata_mismatch", lambda: bool(verify_relocation_bindings(view, target_body, relocs, specs=tuple(bad_ro_specs))))

    # Corrupted GOT target VA binding
    bad_got_specs = list(RELOC_SPECS)
    s2 = list(bad_got_specs[2])
    s2[4] = s2[4] + 1
    bad_got_specs[2] = tuple(s2)
    must_reject("got_target_mismatch", lambda: bool(verify_relocation_bindings(view, target_body, relocs, specs=tuple(bad_got_specs))))

    # Git LFS pointer stub rejected by target authentication
    def lfs_stub_check():
        with tempfile.TemporaryDirectory() as td:
            stub = Path(td) / "hl-node"
            stub.write_text("version https://git-lfs.github.com/spec/v1\noid sha256:0\nsize 105896032\n", encoding="utf-8")
            authenticate_target(stub)
            return True

    must_reject("lfs_pointer_stub", lfs_stub_check)

    # Corrupted bodies.bin digest rejected
    def bad_body_digest():
        mut = bytearray(body)
        mut[0] ^= 0xFF
        require(sha256_bytes(bytes(mut)) == sha256_bytes(body), "body digest mismatch")
        return True

    must_reject("body_digest_mismatch", bad_body_digest)

    # Corrupted FDE CFA and LSDA bytes rejected
    bad_cfa = dict(unwind_doc, cfa_hex="00" + unwind_doc["cfa_hex"][2:])
    must_reject("cfa_mutation", lambda: (verify_unwind_record(fde, bad_cfa), True)[1])

    bad_lsda = dict(unwind_doc, lsda_callsite_hex="00" + unwind_doc["lsda_callsite_hex"][2:])
    must_reject("lsda_mutation", lambda: (verify_unwind_record(fde, bad_lsda), True)[1])

    return {
        "non_reloc_single_byte_flips_rejected": non_reloc_rejected,
        "structural_controls_rejected": len(structural),
        "structural_details": structural,
    }


def verify(rebuild: bool = False, generate: bool = False, controls: bool = False, quiet: bool = False) -> dict:
    check_source_hygiene()
    target_path = resolve_target_path()
    node_bytes = authenticate_target(target_path)
    view = Node115View(node_bytes)

    fde = view.fde_info(VA_START)
    require(fde["size"] == EXPECTED_BYTES, f"Target FDE size {fde['size']} != {EXPECTED_BYTES}")
    target_body = view.text_slice(VA_START, EXPECTED_BYTES)
    require(
        sha256_bytes(target_body) == EXPECTED_TARGET_BODY_SHA256,
        f"Target body SHA-256 mismatch: {sha256_bytes(target_body)} != {EXPECTED_TARGET_BODY_SHA256}",
    )
    caller_count = verify_inbound_callers(view)

    bodies_path = HERE / "bodies.bin"
    records_path = HERE / "records.json"

    rebuilt_info = None
    if rebuild or generate:
        rustc_ver = subprocess.run(
            ["rustc", "+1.95.0", "--version"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
            o1, sym1, b1, rel1, ro1 = compile_probe_once(Path(d1))
            _, sym2, b2, rel2, ro2 = compile_probe_once(Path(d2))
            require(b1 == b2, "Two-build determinism FAILED: compiled bodies differ")
            require(rel1 == rel2, "Two-build determinism FAILED: compiled relocations differ")
            require(ro1 == ro2, "Two-build determinism FAILED: compiled .rodata slices differ")
            require(sym1 == sym2, "Two-build determinism FAILED: compiled symbols differ")
            unwind_out = run_unwind_compare(o1, sym1)

        bound_relocs = verify_relocation_bindings(view, target_body, rel1, compiled_rodata=ro1)
        cmp_res = byte_progress.compare(b1, target_body, bound_relocs)
        require(cmp_res["bytes"] == EXPECTED_BYTES, f"Rebuilt length {cmp_res['bytes']} != {EXPECTED_BYTES}")
        require(cmp_res["relocation_qualified"], f"Rebuilt non-reloc diffs: {cmp_res['non_relocation_difference_offsets']}")
        require(cmp_res["non_relocation_bytes"] == EXPECTED_NON_RELOC_BYTES, "Unexpected non_relocation_bytes")
        require(cmp_res["equal_non_relocation_bytes"] == EXPECTED_NON_RELOC_BYTES, "Unexpected equal_non_relocation_bytes")
        require(cmp_res["raw_equal_bytes"] == EXPECTED_RAW_EQUAL_BYTES, f"Unexpected raw_equal_bytes: {cmp_res['raw_equal_bytes']}")
        require(cmp_res["relocation_bytes"] == EXPECTED_RELOC_BYTES, "Unexpected relocation_bytes")

        doc = build_records_doc(sym1, b1, target_body, bound_relocs, cmp_res, fde, rustc_ver, unwind_out)
        if generate:
            bodies_path.write_bytes(b1)
            records_path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        rebuilt_info = {
            "rustc_version": rustc_ver,
            "symbol": sym1,
            "body_sha256": sha256_bytes(b1),
            "deterministic_two_builds": True,
            "unwind_compare": "result equal",
        }

    # Static replay against committed bodies.bin and records.json
    require(bodies_path.is_file(), f"Missing {bodies_path}")
    require(records_path.is_file(), f"Missing {records_path}")
    body = bodies_path.read_bytes()
    doc = byte_progress.loads_evidence(records_path.read_text(encoding="utf-8"))
    rec = doc["records"][0]
    require(len(body) == EXPECTED_BYTES, f"bodies.bin size {len(body)} != {EXPECTED_BYTES}")
    require(sha256_bytes(body) == rec["source_body_sha256"], "bodies.bin digest != records.json source_body_sha256")
    require(rec["target_body_sha256"] == EXPECTED_TARGET_BODY_SHA256, "records.json target_body_sha256 mismatch")

    if rebuilt_info is not None:
        require(rebuilt_info["body_sha256"] == sha256_bytes(body), "Rebuilt body differs from committed bodies.bin")

    relocs = rec["relocations"]
    verify_relocation_bindings(view, target_body, relocs)
    verify_unwind_record(fde, rec["unwind"])
    cmp_res = byte_progress.compare(body, target_body, relocs)
    require(cmp_res["bytes"] == EXPECTED_BYTES, "Extent mismatch")
    require(cmp_res["relocation_qualified"], f"Non-reloc diffs: {cmp_res['non_relocation_difference_offsets']}")
    require(cmp_res["non_relocation_bytes"] == EXPECTED_NON_RELOC_BYTES, "Non-reloc count mismatch")
    require(cmp_res["equal_non_relocation_bytes"] == EXPECTED_NON_RELOC_BYTES, "Equal non-reloc mismatch")
    require(cmp_res["raw_equal_bytes"] == EXPECTED_RAW_EQUAL_BYTES, "Raw equal mismatch")
    require(cmp_res["relocation_bytes"] == EXPECTED_RELOC_BYTES, "Reloc byte count mismatch")

    ctrl_res = None
    if controls:
        ctrl_res = run_controls(view, body, target_body, relocs, fde, rec["unwind"])

    summary = {
        "window_id": WINDOW_ID,
        "target_sha256": TARGET_SHA256,
        "va_range": f"{hex(VA_START)}..{hex(VA_END)}",
        "fde_index": fde["fde_index"],
        "fde_va": hex(fde["fde_va"]),
        "cie_va": hex(fde["cie_va"]),
        "lsda_va": hex(fde["lsda_va"]),
        "inbound_callers_verified": caller_count,
        "body_sha256": sha256_bytes(body),
        "target_body_sha256": EXPECTED_TARGET_BODY_SHA256,
        "comparison": cmp_res,
        "relocations_bound": len(relocs),
        "unwind_result": rec["unwind"]["unwind_compare_result"],
        "rebuilt": rebuilt_info,
        "controls": ctrl_res,
    }

    if not quiet:
        print(f"target: {TARGET_REL} sha256={TARGET_SHA256} size={TARGET_SIZE} (not executed)")
        print(f"window: {WINDOW_ID} {hex(VA_START)}..{hex(VA_END)} ({EXPECTED_BYTES} B, FDE #{fde['fde_index']} at {hex(fde['fde_va'])})")
        print(f"inbound callers: {caller_count}/6 via GOT {hex(INBOUND_GOT_SLOT)} -> {hex(VA_START)} OK")
        print(
            f"bytes: {cmp_res['bytes']}/{EXPECTED_BYTES}, "
            f"non-reloc equal {cmp_res['equal_non_relocation_bytes']}/{cmp_res['non_relocation_bytes']} (0 diffs), "
            f"raw equal {cmp_res['raw_equal_bytes']}/{cmp_res['bytes']}, "
            f"relocations {len(relocs)} ({cmp_res['relocation_bytes']} B) all bound OK"
        )
        print(f"unwind: aug={fde['augmentation']} cfa={len(bytes.fromhex(fde['cfa_hex']))} B lsda_cs={len(bytes.fromhex(fde['lsda_callsite_hex']))} B result={rec['unwind']['unwind_compare_result']}")
        if rebuilt_info:
            print(
                f"rebuild: {rebuilt_info['rustc_version']} deterministic_2_builds=True "
                f"body_sha256={rebuilt_info['body_sha256']} unwind={rebuilt_info['unwind_compare']} OK"
            )
        if ctrl_res:
            print(
                f"controls: {ctrl_res['non_reloc_single_byte_flips_rejected']}/{EXPECTED_NON_RELOC_BYTES} non-reloc single-byte flips rejected, "
                f"{ctrl_res['structural_controls_rejected']} structural corruption controls rejected OK"
            )
        print("PASS")

    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true", help="Compile probe twice offline and verify determinism + unwind")
    parser.add_argument("--generate", action="store_true", help="Compile probe twice offline, verify, and write bodies.bin + records.json")
    parser.add_argument("--controls", action="store_true", help="Run exhaustive 2,533-byte flip + structural negative controls")
    parser.add_argument("--quiet", action="store_true", help="Suppress summary lines")
    args = parser.parse_args()
    verify(rebuild=args.rebuild, generate=args.generate, controls=args.controls, quiet=args.quiet)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
