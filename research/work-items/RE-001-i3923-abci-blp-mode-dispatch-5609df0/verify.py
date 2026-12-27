#!/usr/bin/env python3
"""RE-001 (#3923 / #3908 / #3925): node #115 FDE 0x5609df0..0x5609fa1 (433 B)
static binary witness and clean-room rustc 1.95.0 reconstruction of the ABCI /
exchange BLP mode-priced book-match and settle dispatch wrapper.

Static ELF analysis only: the captured node #115 binary is never executed.
Compiled bytes are stored as plain UTF-8 hex (`body.hex`) so patches remain
100% text-only. Comparison result: exact 433/433 B extent, 413/413 non-relocation
bytes equal (`relocation_qualified = True`, `non_relocation_difference_offsets = []`)
across all five 4-byte RIP-relative relocation slots (3 direct E8 calls + 2 GOT
memcpy@GLIBC_2.14 calls). Does not edit research/byte-windows.json or any pinned
repository file.
"""
import argparse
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


def find_repo_root(start: Path) -> Path:
    override = os.environ.get("HL_REPO_ROOT")
    if override and (Path(override) / "tools/byte_progress.py").is_file():
        return Path(override)
    for p in (start, *start.parents):
        if (p / "tools/byte_progress.py").is_file() and (p / "tools/elf_index.py").is_file():
            return p
    raise SystemExit("Could not locate repository root")


ROOT = find_repo_root(HERE)
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_VA = 0x5609DF0
TARGET_END = 0x5609FA1
TARGET_SIZE = TARGET_END - TARGET_VA  # 433 B
TARGET_FDE_IDX = 107382
TARGET_FDE_VA = 0xF87000
TARGET_CIE_VA = 0xCA6ED8

CALLER_SITES = ['0x54d1f4c', '0x5581e16', '0x5581f07', '0x5581f90', '0x558204d', '0x5588501', '0x55885d9']
CALLER_SITES = [int(x, 16) for x in CALLER_SITES]
CALLER_FDE_SPECS = [(106789, 88930960, 88954788, None), (107113, 89660592, 89661818, None), (107116, 89686944, 89687649, 'node115-dcopy-55883a0')]

CALLEE_SPECS = [
    ("resolve_mode_price", 0x57CBE30, 0x57CC17A, 109657, "node115-i3908-spot-available-by-mode-57cbe30"),
    ("execute_book_match", 0x5492440, 0x5493013, 106638, None),
    ("settle_mode_outcome", 0x55A05D0, 0x55A07D3, 107166, "node115-node115-exchange-health-check-55a05d0"),
]

MEMCPY_GOT_VA = 0x64DF508
MEMCPY_GOT_REL_TYPE = 6  # R_X86_64_GLOB_DAT
MEMCPY_DYNSYM_NAME = "memcpy"

EXPECTED_WITNESS_SLOTS = [
    (0x045, 0x046, 4, "R_X86_64_PLT32", 0x57CBE30, "direct call 0x57cbe30 (node115-i3908-spot-available-by-mode-57cbe30)"),
    (0x0D4, 0x0D5, 4, "R_X86_64_PLT32", 0x5492440, "direct call 0x5492440 (FDE 106638, book-match step)"),
    (0x10A, 0x10C, 9, "R_X86_64_GOTPCREL", 0x64DF508, "GOT slot 0x64df508 (memcpy@GLIBC_2.14, first 0x10f-byte outcome copy)"),
    (0x145, 0x147, 9, "R_X86_64_GOTPCREL", 0x64DF508, "GOT slot 0x64df508 (memcpy@GLIBC_2.14, second 0x10f-byte outcome copy)"),
    (0x182, 0x183, 4, "R_X86_64_PLT32", 0x55A05D0, "direct call 0x55a05d0 (node115-node115-exchange-health-check-55a05d0)"),
]

TARGET_SEGMENTS = [(0, 70, '554157415641554154534881ecb80300004d89cd4489c54989d74989f64889fb48890c244c8da6800000004c8964240848895424104889e04889442418488d7424084489c7e8', 'prologue, token spill, PxCtx init, mode-price E8 call opcode'), (74, 213, '498b4e6048894c2448418b4e68894c2450498d8ec8060000410f10070f11442454418b771089742464488b34244889742438488944241848895424204c896c2408488b8424f003000048894424100fb68424f8030000884424680fb6842400040000884424694c8964242848894c243048c744244000000000488d7c2470488d542408498db670060000e8', 'TakerReq init (11 fields) and book-match E8 call opcode'), (217, 268, '4c8b6c2470440fb66424784983fd03750e66c703f10044886302e9a7000000488d742479488dbc24a9020000ba0f010000ff15', 'Err(SmallErr) tag 3 -> 0xf1 dispatch and first 0x10f memcpy@GOT opcode'), (272, 327, '4183fd02750a48c7430800000000eb6f4c89ac24900100004488a42498010000488dbc2499010000488db424a9020000ba0f010000ff15', 'Ok(None) tag 2 -> Ok(0) tail-merge and second 0x10f memcpy@GOT opcode'), (331, 387, '4c8ba42498020000418b471089842480000000410f10070f29442470488b1424400fb6cd488d7424704c8d8424900100004c89f74531c9e8', 'totals load, reused [rsp+0x70] user copy, settle arg setup and E8 call opcode'), (391, 433, '3c11750b4c89630866c703a201eb0966c703f100c643020c4881c4b80300005b415c415d415e415f5dc3', 'settle status 0x11 check -> Ok(total) (0x1a2) / Err (0xf1, 0x0c) and epilogue')]

TOOLCHAIN = "rustc 1.95.0 (59807616e 2026-04-14)"

RELOC_WIDTH_BY_KIND = {
    1: 8,   # R_X86_64_64
    2: 4,   # R_X86_64_PC32
    4: 4,   # R_X86_64_PLT32
    9: 4,   # R_X86_64_GOTPCREL
    10: 4,  # R_X86_64_32
    11: 4,  # R_X86_64_32S
    41: 4,  # R_X86_64_GOTPCRELX
    42: 4,  # R_X86_64_REX_GOTPCRELX
}

sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def format_hex(b: bytes) -> str:
    h = b.hex()
    return "\n".join(h[i:i + 32] for i in range(0, len(h), 32)) + "\n"


def read_body_hex(path: Path) -> bytes:
    return bytes.fromhex(path.read_text(encoding="utf-8"))


def portable_symbol(sym: str) -> str:
    sym = re.sub(r"\.llvm\.\d+", "", sym)
    return re.sub(r"17h[0-9a-f]{16}E$", "17hHASH_REDACTED_E", sym)


def resolve_target_binary() -> Path:
    default = ROOT / TARGET_REL
    if default.is_file() and default.stat().st_size > 1024:
        return default
    override = os.environ.get("HL_NODE_115_BIN")
    if override and Path(override).is_file() and Path(override).stat().st_size > 1024:
        return Path(override)
    raise ValueError(
        f"Target binary {default} is missing or an unpulled LFS pointer; "
        "pull Git LFS or set HL_NODE_115_BIN"
    )


def find_rel32_sites(data: bytes, secs: dict, target_va: int, opcode: bytes) -> list:
    text = secs[".text"]
    tva = text["address"]
    tbytes = data[text["offset"]:text["offset"] + text["size"]]
    oplen = len(opcode)
    sites = []
    pos = 0
    end = len(tbytes) - oplen - 4
    while True:
        idx = tbytes.find(opcode, pos)
        if idx < 0 or idx > end:
            break
        disp = struct.unpack_from("<i", tbytes, idx + oplen)[0]
        if tva + idx + oplen + 4 + disp == target_va:
            sites.append(tva + idx)
        pos = idx + 1
    return sites


def find_rela_dyn_refs(data: bytes, secs: dict, target_va: int) -> list:
    rela = secs[".rela.dyn"]
    slots = []
    for o in range(rela["offset"], rela["offset"] + rela["size"], 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, o)
        if (r_info & 0xFFFFFFFF) == 8 and r_addend == target_va:
            slots.append(r_offset)
    return slots


def check_memcpy_got_witness(data: bytes, secs: dict) -> None:
    rela = secs[".rela.dyn"]
    dynsym = secs[".dynsym"]
    dynstr = secs[".dynstr"]
    dynstr_bytes = data[dynstr["offset"]:dynstr["offset"] + dynstr["size"]]
    for o in range(rela["offset"], rela["offset"] + rela["size"], 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, o)
        if r_offset == MEMCPY_GOT_VA:
            rtype = r_info & 0xFFFFFFFF
            sym_idx = r_info >> 32
            if rtype != MEMCPY_GOT_REL_TYPE or r_addend != 0:
                raise ValueError(f"GOT 0x{MEMCPY_GOT_VA:x} unexpected rela: type={rtype} addend={r_addend}")
            st_name = struct.unpack_from("<I", data, dynsym["offset"] + sym_idx * 24)[0]
            end = dynstr_bytes.index(b"\x00", st_name)
            sym_name = dynstr_bytes[st_name:end].decode("ascii", "replace")
            if sym_name != MEMCPY_DYNSYM_NAME:
                raise ValueError(f"GOT 0x{MEMCPY_GOT_VA:x} resolved to '{sym_name}', expected '{MEMCPY_DYNSYM_NAME}'")
            return
    raise ValueError(f"GOT slot 0x{MEMCPY_GOT_VA:x} not found in .rela.dyn")


def parse_obj_func(obj_path: Path, name_needle: str):
    """Minimal pure-stdlib ELF64 relocatable object parser for func bytes + .rela."""
    buf = obj_path.read_bytes()
    if buf[:4] != b"\x7fELF" or buf[4] != 2 or buf[5] != 1:
        return []
    e_shoff = struct.unpack_from("<Q", buf, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", buf, 58)
    shdrs = []
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        sh = struct.unpack_from("<IIQQQQIIQQ", buf, o)
        shdrs.append({
            "name_off": sh[0], "type": sh[1], "flags": sh[2],
            "addr": sh[3], "offset": sh[4], "size": sh[5],
            "link": sh[6], "info": sh[7], "entsize": sh[9],
        })
    shstr = buf[shdrs[e_shstrndx]["offset"]:shdrs[e_shstrndx]["offset"] + shdrs[e_shstrndx]["size"]]
    for sh in shdrs:
        end = shstr.index(b"\x00", sh["name_off"])
        sh["name"] = shstr[sh["name_off"]:end].decode("utf-8", "replace")

    symtab = next((s for s in shdrs if s["type"] == 2), None)
    if symtab is None:
        return []
    strtab = shdrs[symtab["link"]]
    strbytes = buf[strtab["offset"]:strtab["offset"] + strtab["size"]]

    def sym_name(idx: int) -> str:
        so = symtab["offset"] + idx * symtab["entsize"]
        st_name, st_info, _other, st_shndx = struct.unpack_from("<IBBH", buf, so)
        if st_name == 0 and (st_info & 0xF) == 3 and st_shndx < len(shdrs):
            return shdrs[st_shndx]["name"]
        end = strbytes.index(b"\x00", st_name)
        return strbytes[st_name:end].decode("utf-8", "replace")

    matches = []
    nsyms = symtab["size"] // symtab["entsize"]
    for idx in range(nsyms):
        so = symtab["offset"] + idx * symtab["entsize"]
        st_name, st_info, _other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", buf, so)
        if (st_info & 0xF) != 2 or st_size == 0 or st_shndx >= len(shdrs):
            continue
        end = strbytes.index(b"\x00", st_name)
        name = strbytes[st_name:end].decode("utf-8", "replace")
        if name_needle not in name:
            continue
        sec = shdrs[st_shndx]
        body = buf[sec["offset"] + st_value:sec["offset"] + st_value + st_size]
        lsda = any(s["name"] == f".gcc_except_table.{name}" and s["size"] > 0 for s in shdrs)
        relocs = []
        for rsec in shdrs:
            if rsec["type"] == 4 and rsec["info"] == st_shndx:
                for ro in range(rsec["offset"], rsec["offset"] + rsec["size"], rsec["entsize"]):
                    r_offset, r_info, r_addend = struct.unpack_from("<QQq", buf, ro)
                    if st_value <= r_offset < st_value + st_size:
                        kind = r_info & 0xFFFFFFFF
                        if kind not in RELOC_WIDTH_BY_KIND:
                            raise ValueError(f"Unsupported x86-64 relocation kind {kind}")
                        relocs.append({
                            "offset": r_offset - st_value,
                            "kind": kind,
                            "width": RELOC_WIDTH_BY_KIND[kind],
                            "addend": r_addend,
                            "symbol": portable_symbol(sym_name(r_info >> 32)),
                        })
        relocs.sort(key=lambda r: r["offset"])
        matches.append({
            "symbol": portable_symbol(name),
            "section": sec["name"],
            "body": body,
            "has_lsda": lsda,
            "relocations": relocs,
        })
    return matches


def rebuild_object() -> dict:
    harness_dir = HERE / "harness"
    with tempfile.TemporaryDirectory() as td:
        env = {**os.environ, "CARGO_TARGET_DIR": td}
        env.pop("RUSTFLAGS", None)
        cmd = [
            "cargo", "+1.95.0", "rustc",
            "--release", "--offline", "--locked",
            "--", "-Csave-temps",
        ]
        subprocess.run(cmd, cwd=harness_dir, env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        hits = []
        for obj in sorted((Path(td) / "release/deps").glob("*.o")):
            hits.extend(parse_obj_func(obj, "dispatch_blp_mode_op"))
        if len(hits) != 1:
            raise ValueError(f"Expected 1 compiled dispatch_blp_mode_op symbol, found {len(hits)}")
        if hits[0]["has_lsda"]:
            raise ValueError("Expected LSDA = None on reconstructed dispatch_blp_mode_op")
        return hits[0]


def check_target_witnesses(tb: bytes) -> None:
    if len(tb) != TARGET_SIZE:
        raise ValueError(f"Target body length {len(tb)} != {TARGET_SIZE}")
    for lo, hi, want_hex, label in TARGET_SEGMENTS:
        if tb[lo:hi] != bytes.fromhex(want_hex):
            raise ValueError(f"Byte mismatch in {label} at +0x{lo:x}..+0x{hi:x}")
    for insn_off, rel_off, _kind, _kname, want_va, role in EXPECTED_WITNESS_SLOTS:
        disp = struct.unpack_from("<i", tb, rel_off)[0]
        got_va = TARGET_VA + rel_off + 4 + disp
        if got_va != want_va:
            raise ValueError(
                f"Witness disp at +0x{rel_off:x} (insn +0x{insn_off:x}, {role}) "
                f"resolved to 0x{got_va:x}, expected 0x{want_va:x}"
            )


def generate() -> None:
    bin_path = resolve_target_binary()
    data = bin_path.read_bytes()
    if sha(data) != TARGET_SHA256:
        raise ValueError(f"Target SHA-256 mismatch: {sha(data)}")
    secs = {s["name"]: s for s in sections(data)}
    text = secs[".text"]
    tb = data[text["offset"] + (TARGET_VA - text["address"]):text["offset"] + (TARGET_END - text["address"])]
    check_target_witnesses(tb)
    check_memcpy_got_witness(data, secs)

    direct_e8 = find_rel32_sites(data, secs, TARGET_VA, b"\xe8")
    tail_e9 = find_rel32_sites(data, secs, TARGET_VA, b"\xe9")
    rela_refs = find_rela_dyn_refs(data, secs, TARGET_VA)
    if direct_e8 != CALLER_SITES or tail_e9 or rela_refs:
        raise ValueError(f"Unexpected caller provenance: e8={[hex(x) for x in direct_e8]}, e9={tail_e9}, rela={rela_refs}")

    _, fdes, _ = fde_extents(data)
    fde_hits = [(i, f) for i, f in enumerate(fdes) if f["start"] == TARGET_VA]
    if (
        len(fde_hits) != 1
        or fde_hits[0][0] != TARGET_FDE_IDX
        or fde_hits[0][1]["end"] != TARGET_END
        or fde_hits[0][1].get("fde") != TARGET_FDE_VA
        or fde_hits[0][1].get("cie") != TARGET_CIE_VA
        or fde_hits[0][1].get("lsda") is not None
    ):
        raise ValueError(f"Unexpected target FDE: {fde_hits}")
    fde_idx, fde = fde_hits[0]

    caller_fdes_meta = []
    for cidx, cstart, cend, creg in CALLER_FDE_SPECS:
        ch = [(i, f) for i, f in enumerate(fdes) if f["start"] == cstart]
        if len(ch) != 1 or ch[0][0] != cidx or ch[0][1]["end"] != cend:
            raise ValueError(f"Unexpected caller FDE 0x{cstart:x}: {ch}")
        caller_fdes_meta.append({
            "fde_index": cidx,
            "va_start": f"0x{cstart:x}",
            "va_end": f"0x{cend:x}",
            "bytes": cend - cstart,
            "registered_window_id": creg,
        })

    callees_meta = {}
    for label, cva, cend, cidx, reg_id in CALLEE_SPECS:
        ch = [(i, f) for i, f in enumerate(fdes) if f["start"] == cva]
        if len(ch) != 1 or ch[0][0] != cidx or ch[0][1]["end"] != cend:
            raise ValueError(f"Unexpected callee FDE for {label} 0x{cva:x}: {ch}")
        callees_meta[label] = {
            "va_start": f"0x{cva:x}",
            "va_end": f"0x{cend:x}",
            "bytes": cend - cva,
            "fde_index": cidx,
            "registered_window_id": reg_id,
        }

    built = rebuild_object()
    sb = built["body"]
    (HERE / "body.hex").write_text(format_hex(sb), encoding="utf-8")

    res = compare(sb, tb, built["relocations"])
    if not res["relocation_qualified"]:
        raise ValueError(f"Expected relocation_qualified=True, got {res}")

    witnesses = []
    if len(built["relocations"]) != len(EXPECTED_WITNESS_SLOTS):
        raise ValueError(f"Expected {len(EXPECTED_WITNESS_SLOTS)} relocations, got {len(built['relocations'])}")
    for (insn_off, rel_off, want_kind, kind_name, tgt_va, role), rel in zip(
        EXPECTED_WITNESS_SLOTS, built["relocations"]
    ):
        if rel["offset"] != rel_off or rel["kind"] != want_kind:
            raise ValueError(f"Relocation mismatch: {rel} vs offset=0x{rel_off:x} kind={want_kind}")
        witnesses.append({
            "offset": rel_off,
            "insn_offset": insn_off,
            "kind": rel["kind"],
            "kind_name": kind_name,
            "width": rel["width"],
            "addend": rel["addend"],
            "target_va": f"0x{tgt_va:x}",
            "role": role,
        })

    doc = {
        "work_item": "RE-001-i3923-abci-blp-mode-dispatch-5609df0",
        "issue": "#3923",
        "related_issues": ["#3908", "#3925"],
        "prior_work_cited": ["RE-008-blp-mode-call-115", "RE-001-i3925-vaults-mode-order"],
        "component": "abci",
        "target": {
            "path": TARGET_REL,
            "sha256": TARGET_SHA256,
            "va_start": f"0x{TARGET_VA:x}",
            "va_end": f"0x{TARGET_END:x}",
            "file_offset": f"0x{text['offset'] + (TARGET_VA - text['address']):x}",
            "bytes": TARGET_SIZE,
            "body_sha256": sha(tb),
            "fde_index": fde_idx,
            "fde_va": f"0x{fde['fde']:x}",
            "cie_va": f"0x{fde['cie']:x}",
            "lsda": fde.get("lsda"),
            "direct_call_count": len(direct_e8),
            "direct_call_sites": [f"0x{x:x}" for x in direct_e8],
            "tail_call_count": len(tail_e9),
            "rela_dyn_ref_count": len(rela_refs),
            "caller_fdes": caller_fdes_meta,
        },
        "got_witnesses": {
            "memcpy": {
                "slot_va": f"0x{MEMCPY_GOT_VA:x}",
                "rela_type": "R_X86_64_GLOB_DAT",
                "dynsym": MEMCPY_DYNSYM_NAME,
            }
        },
        "callee_witnesses": callees_meta,
        "external_witnesses": witnesses,
        "compiled": {
            "toolchain": TOOLCHAIN,
            "sources": ["harness/src/main.rs"],
            "main_sha256": sha((HERE / "harness/src/main.rs").read_bytes()),
            "body_path": "body.hex",
            "body_encoding": "hex",
            "body_sha256": sha(sb),
            "symbol": built["symbol"],
            "bytes": len(sb),
            "has_lsda": built["has_lsda"],
            "build_command": [
                "cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                "--", "-Csave-temps",
            ],
            "relocations": built["relocations"],
        },
        "comparison": res,
        "relocation_qualified": bool(res["relocation_qualified"]),
        "registered_in_byte_windows": False,
        "notes": (
            f"Exact 433/433 B extent and 413/413 non-relocation byte match "
            f"({res['raw_equal_bytes']}/{res['bytes']} raw-equal, relocation_qualified=True) "
            "across all five 4-byte RIP-relative relocation slots (3 direct E8 calls + 2 GOT "
            "memcpy@GLIBC_2.14 calls). Uses #![forbid(unsafe_code)] and zero external crates; "
            "compiled bytes are stored as plain UTF-8 hex (body.hex). Twin of 0x5609fb0 "
            "(identical non-relocation body, differing only in settle callee 0x55a05d0 vs 0x55a03c0). "
            "No window is registered in research/byte-windows.json and no existing or pinned file is modified."
        ),
    }
    (HERE / "evidence.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print(
        f"Generated body.hex ({len(sb)} B) and evidence.json; "
        f"raw={res['raw_equal_bytes']}/{res['bytes']}, "
        f"non_reloc={res['equal_non_relocation_bytes']}/{res['non_relocation_bytes']}, "
        f"relocation_qualified={res['relocation_qualified']}"
    )


def verify(rebuild: bool = False, controls: bool = True, quiet: bool = False):
    doc = json.loads((HERE / "evidence.json").read_text(encoding="utf-8"))
    sb = read_body_hex(HERE / "body.hex")
    if sha(sb) != doc["compiled"]["body_sha256"]:
        raise ValueError("body.hex decoded SHA-256 does not match evidence.json")
    if sha((HERE / "harness/src/main.rs").read_bytes()) != doc["compiled"]["main_sha256"]:
        raise ValueError("harness/src/main.rs SHA-256 does not match evidence.json")

    bin_path = resolve_target_binary()
    data = bin_path.read_bytes()
    if sha(data) != TARGET_SHA256:
        raise ValueError(f"Target binary SHA-256 mismatch: {sha(data)}")

    secs = {s["name"]: s for s in sections(data)}
    check_memcpy_got_witness(data, secs)

    direct_e8 = find_rel32_sites(data, secs, TARGET_VA, b"\xe8")
    tail_e9 = find_rel32_sites(data, secs, TARGET_VA, b"\xe9")
    rela_refs = find_rela_dyn_refs(data, secs, TARGET_VA)
    if direct_e8 != CALLER_SITES or tail_e9 or rela_refs:
        raise ValueError(f"Caller mismatch: e8={[hex(x) for x in direct_e8]}, e9={tail_e9}, rela={rela_refs}")

    _, fdes, _ = fde_extents(data)
    fde_hits = [(i, f) for i, f in enumerate(fdes) if f["start"] == TARGET_VA]
    if (
        len(fde_hits) != 1
        or fde_hits[0][0] != TARGET_FDE_IDX
        or fde_hits[0][1]["end"] != TARGET_END
        or fde_hits[0][1].get("fde") != TARGET_FDE_VA
        or fde_hits[0][1].get("cie") != TARGET_CIE_VA
        or fde_hits[0][1].get("lsda") is not None
    ):
        raise ValueError(f"FDE mismatch for 0x{TARGET_VA:x}: {fde_hits}")
    if doc["target"].get("fde_va") != f"0x{TARGET_FDE_VA:x}":
        raise ValueError(f"evidence.json fde_va mismatch: {doc['target'].get('fde_va')} != 0x{TARGET_FDE_VA:x}")
    if doc["target"].get("cie_va") != f"0x{TARGET_CIE_VA:x}":
        raise ValueError(f"evidence.json cie_va mismatch: {doc['target'].get('cie_va')} != 0x{TARGET_CIE_VA:x}")
    readme_text = (HERE / "README.md").read_text(encoding="utf-8")
    if f"FDE VA `0x{TARGET_FDE_VA:x}`" not in readme_text or f"CIE 0x{TARGET_CIE_VA:x}" not in readme_text:
        raise ValueError("README.md FDE/CIE VA coordinates do not match evidence.json and ELF .eh_frame")

    for cidx, cstart, cend, _creg in CALLER_FDE_SPECS:
        ch = [(i, f) for i, f in enumerate(fdes) if f["start"] == cstart]
        if len(ch) != 1 or ch[0][0] != cidx or ch[0][1]["end"] != cend:
            raise ValueError(f"Caller FDE 0x{cstart:x} mismatch: {ch}")

    for label, cva, cend, cidx, _reg_id in CALLEE_SPECS:
        ch = [(i, f) for i, f in enumerate(fdes) if f["start"] == cva]
        if len(ch) != 1 or ch[0][0] != cidx or ch[0][1]["end"] != cend:
            raise ValueError(f"Callee FDE {label} 0x{cva:x} mismatch: {ch}")

    text = secs[".text"]
    tb = data[text["offset"] + (TARGET_VA - text["address"]):text["offset"] + (TARGET_END - text["address"])]
    if sha(tb) != doc["target"]["body_sha256"]:
        raise ValueError("Extracted target bytes SHA-256 mismatch")

    check_target_witnesses(tb)

    relocs = doc["compiled"]["relocations"]
    if len(relocs) != len(EXPECTED_WITNESS_SLOTS):
        raise ValueError(f"Expected {len(EXPECTED_WITNESS_SLOTS)} relocations, got {len(relocs)}")
    for r in relocs:
        expected_w = RELOC_WIDTH_BY_KIND.get(r["kind"])
        if expected_w is None or r["width"] != expected_w:
            raise ValueError(f"Relocation width mismatch for kind {r['kind']}: {r}")

    res = compare(sb, tb, relocs)
    if not res["relocation_qualified"] or res["non_relocation_bytes"] != 413 or res["equal_non_relocation_bytes"] != 413:
        raise ValueError(f"Comparison mismatch: {res}")

    if rebuild:
        built = rebuild_object()
        if built["body"] != sb:
            raise ValueError("Offline cargo +1.95.0 ThinLTO rebuild did not reproduce body.hex bit-for-bit")
        if built["relocations"] != relocs:
            raise ValueError(f"Rebuilt relocations mismatch: {built['relocations']} != {relocs}")

    rejected = []
    if controls:
        mutations = [
            ("prologue_sub_rsp_0x3b8", 0x0D, 0x01, "target"),
            ("mode_price_call_disp", 0x46, 0x01, "target"),
            ("book_match_call_disp", 0xD5, 0x01, "target"),
            ("memcpy_got_disp_1", 0x10C, 0x01, "target"),
            ("memcpy_got_disp_2", 0x147, 0x01, "target"),
            ("settle_call_disp", 0x183, 0x01, "target"),
            ("compiled_ok_tag_0x1a2", 0x192, 0x01, "source"),
        ]
        for name, off, xor_val, which in mutations:
            try:
                if which == "target":
                    bad_tb = bytearray(tb)
                    bad_tb[off] ^= xor_val
                    check_target_witnesses(bytes(bad_tb))
                else:
                    bad_sb = bytearray(sb)
                    bad_sb[off] ^= xor_val
                    bad_res = compare(bytes(bad_sb), tb, relocs)
                    if not bad_res["relocation_qualified"]:
                        raise ValueError(
                            f"relocation_qualified dropped to False "
                            f"(equal_non_reloc={bad_res['equal_non_relocation_bytes']}/{bad_res['non_relocation_bytes']})"
                        )
            except ValueError as exc:
                rejected.append((name, str(exc)))
            else:
                raise AssertionError(f"Negative control {name} was NOT rejected!")

    if not quiet:
        print(
            f"OK: 0x{TARGET_VA:x}..0x{TARGET_END:x} ({TARGET_SIZE} B) verified against {TARGET_SHA256[:12]}... "
            f"(raw_equal={res['raw_equal_bytes']}/{res['bytes']}, "
            f"non_reloc={res['equal_non_relocation_bytes']}/{res['non_relocation_bytes']}, "
            f"relocation_qualified={res['relocation_qualified']}, "
            f"5/5 external witnesses [3 direct E8 calls + 2 GOT memcpy@GLIBC_2.14 calls], "
            f"{len(direct_e8)} direct callers across {len(CALLER_FDE_SPECS)} FDEs)"
        )
        if controls:
            print(f"OK: {len(rejected)}/7 single-byte tamper controls rejected:")
            for name, msg in rejected:
                print(f"  - {name}: {msg}")
    return res, len(direct_e8), len(rejected)


EXPECTED_OFFLINE_LOG_EXACT = ['$ rustc +1.95.0 --version', 'rustc 1.95.0 (59807616e 2026-04-14)', '$ cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-001-i3923-abci-blp-mode-dispatch-5609df0/harness/Cargo.toml', '   Compiling abci_blp_mode_dispatch_5609df0 v0.1.0 (/tmp/neon_774/repo/research/work-items/RE-001-i3923-abci-blp-mode-dispatch-5609df0/harness)', '    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.13s', '     Running unittests src/main.rs (/tmp/neon_774/cargo_test_774/debug/deps/abci_blp_mode_dispatch_5609df0-11d9ba9cdac73e78)', '', 'running 5 tests', 'test tests::copy_account_addr_preserves_bytes ... ok', 'test tests::dispatch_returns_ok_zero_when_book_match_is_none ... ok', 'test tests::exchange_state_offsets_match_binary ... ok', 'test tests::match_outcome_and_result_sizes_match_binary ... ok', 'test tests::taker_request_layout_matches_binary ... ok', '', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '$ python3 -B research/work-items/RE-001-i3923-abci-blp-mode-dispatch-5609df0/verify.py --check --controls --rebuild', 'OK: 0x5609df0..0x5609fa1 (433 B) verified against a6e2897cd051... (raw_equal=416/433, non_reloc=413/413, relocation_qualified=True, 5/5 external witnesses [3 direct E8 calls + 2 GOT memcpy@GLIBC_2.14 calls], 7 direct callers across 3 FDEs)', 'OK: 7/7 single-byte tamper controls rejected:', '  - prologue_sub_rsp_0x3b8: Byte mismatch in prologue, token spill, PxCtx init, mode-price E8 call opcode at +0x0..+0x46', '  - mode_price_call_disp: Witness disp at +0x46 (insn +0x45, direct call 0x57cbe30 (node115-i3908-spot-available-by-mode-57cbe30)) resolved to 0x57cbe31, expected 0x57cbe30', '  - book_match_call_disp: Witness disp at +0xd5 (insn +0xd4, direct call 0x5492440 (FDE 106638, book-match step)) resolved to 0x549243f, expected 0x5492440', '  - memcpy_got_disp_1: Witness disp at +0x10c (insn +0x10a, GOT slot 0x64df508 (memcpy@GLIBC_2.14, first 0x10f-byte outcome copy)) resolved to 0x64df509, expected 0x64df508', '  - memcpy_got_disp_2: Witness disp at +0x147 (insn +0x145, GOT slot 0x64df508 (memcpy@GLIBC_2.14, second 0x10f-byte outcome copy)) resolved to 0x64df507, expected 0x64df508', '  - settle_call_disp: Witness disp at +0x183 (insn +0x182, direct call 0x55a05d0 (node115-node115-exchange-health-check-55a05d0)) resolved to 0x55a05cf, expected 0x55a05d0', '  - compiled_ok_tag_0x1a2: relocation_qualified dropped to False (equal_non_reloc=412/413)']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main() -> None:
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--controls", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    args = ap.parse_args()
    if args.generate:
        generate()
    if args.check or args.controls or args.rebuild or not args.generate:
        verify(rebuild=args.rebuild, controls=args.controls)


if __name__ == "__main__":
    main()
