#!/usr/bin/env python3
"""RE-001 (#3922): node #115 FDE 0x3671530..0x3671719 (489 B) static binary
witness and clean-room rustc 1.95.0 reconstruction of the margin-band function
(first-tier margin fraction, caller floor, optional scale and allowance).

Static ELF analysis only: the captured node #115 binary is never executed.
Compiled bytes are stored as plain UTF-8 hex (`body.hex`) so patches remain
100% text-only. Comparison result: exact 489/489 B extent, 457/457 non-relocation
bytes equal (`relocation_qualified = True`) across all eight 4-byte RIP-relative
relocation slots, with equal floating-point constants. Does not edit
research/byte-windows.json or any pinned repository file.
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
WORK_ITEM = "RE-001-i3922-margin-band-3671530"
CRATE = "margin_band_3671530"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_VA = 0x3671530
TARGET_END = 0x3671719
TARGET_SIZE = TARGET_END - TARGET_VA  # 489 B
TARGET_FDE_IDX = 52830
TARGET_FDE_VA = 0xDFDDDC
TARGET_CIE_VA = 0xCA6ED8
NON_RELOC_BYTES = 457

# The only reference to the target is one GOT slot, used by one indirect call.
TARGET_GOT_VA = 0x64E8CD0
GOT_CALL_SITES = [0x38B9D06]
CALLER_FDE = (61538, 0x38B97A0, 0x38B9F34, None)

RESOLVER_GOT_VA = 0x64E6DC0
F64_CONSTANTS = {0x459608: 3.0, 0x459038: 0.05, 0x4592B0: 1.0, 0x459CC0: 0.03, 0x459538: 0.25}

# label, start, end, FDE index, registered window id
CALLEE_SPECS = [
    ("margin_table_resolver", 0x3C43150, 0x3C432F4, 66852, "node115-risk-margin-resolver-3c43150"),
    ("error_drop_glue", 0x36DAE30, 0x36DB17A, 53542, "node115-aw-error-drop-36dae30"),
]

GOT_ENTRIES = {RESOLVER_GOT_VA: 0x3C43150, TARGET_GOT_VA: TARGET_VA}

# insn offset, field offset, kind, kind name, resolved VA, role
EXPECTED_WITNESS_SLOTS = [
    (0x061, 0x063, 9, "R_X86_64_GOTPCREL", RESOLVER_GOT_VA, "GOT 0x64e6dc0 -> 0x3c43150 (margin table resolver)"),
    (0x07F, 0x083, 2, "R_X86_64_PC32", 0x459608, ".rodata 0x459608 (f64 3.0), default leverage, tree"),
    (0x128, 0x129, 4, "R_X86_64_PLT32", 0x36DAE30, "direct call 0x36dae30 (error destructor)"),
    (0x12D, 0x131, 2, "R_X86_64_PC32", 0x459038, ".rodata 0x459038 (f64 0.05), unknown asset"),
    (0x16B, 0x16F, 2, "R_X86_64_PC32", 0x459608, ".rodata 0x459608 (f64 3.0), default leverage, ring"),
    (0x173, 0x177, 2, "R_X86_64_PC32", 0x4592B0, ".rodata 0x4592b0 (f64 1.0), numerator"),
    (0x1B2, 0x1B6, 2, "R_X86_64_PC32", 0x459CC0, ".rodata 0x459cc0 (f64 0.03), third-kind allowance"),
    (0x1BA, 0x1BE, 2, "R_X86_64_PC32", 0x459538, ".rodata 0x459538 (f64 0.25), scale"),
]

TARGET_SEGMENTS = [
    (0, 99, '554156534883ec704489c54989ce89fb660f57c9803e010f85620100004889d1488b760848ba4b598638d6c56d344889f048f7e248c1ea0b4869d2102700004889f04829d0483b41100f83cb000000488b510848c1e0058b5402184889e74889ceff15', 'segment_0'),
    (103, 131, '488b4c2410488b014889c248f7da0f81bc000000488b4108f20f1005', 'segment_1'),
    (135, 297, '4885c00f84e3000000488b49104885c974754889ca4883e2070f843101000031f60f1f840000000000488b80c801000048ffc64839f275f14889ca4829f24883f90872430f1f440000488b80c8010000488b80c8010000488b80c8010000488b80c8010000488b80c8010000488b80c8010000488b80c8010000488b80c80100004883c2f875c26683b8c2010000007546eb5966c70424640048897424084889e7e8', 'segment_2'),
    (301, 305, 'f20f100d', 'segment_3'),
    (309, 367, 'eb484883791800742d488b511031f64839c2480f43f0488b41084829f2488d0c92488d04c84883c0080fb640180f57c0f20f2ac0eb08f20f1005', 'segment_4'),
    (371, 375, 'f20f100d', 'segment_5'),
    (379, 438, 'f20f5ec8f2410f105608660f28c2f20fc2c203660f28d8660f54d9f20f5fca660f55c1660f56c34084ed742780fb027406660f57c9eb08f20f100d', 'segment_6'),
    (442, 446, 'f20f1015', 'segment_7'),
    (450, 489, 'f20f59d0f20f58d1660f28c24883c4705b415e5dc34889ca4883f9080f83ecfeffffe925ffffff', 'segment_8'),
]

TOOLCHAIN = "rustc 1.95.0 (59807616e 2026-04-14)"
BUILD_COMMAND = [
    "cargo", "+1.95.0", "rustc", "--bin", CRATE,
    "--release", "--offline", "--locked", "--", "-Csave-temps",
]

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
    sym = re.sub(r"\.Lanon\.[0-9a-f]+\.", ".Lanon.HASH_REDACTED.", sym)
    sym = re.sub(r"\banon\.[0-9a-f]+\.", "anon.HASH_REDACTED.", sym)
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


def check_data_and_got_witnesses(data: bytes, secs: dict) -> dict:
    rela = {}
    sec = secs[".rela.dyn"]
    for o in range(sec["offset"], sec["offset"] + sec["size"], 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, o)
        rela[r_offset] = (r_info & 0xFFFFFFFF, r_addend)

    def expect_relative(va: int, want: int, what: str) -> None:
        if rela.get(va) != (8, want):
            raise ValueError(f"Unexpected {what} at 0x{va:x}: {rela.get(va)}, expected 0x{want:x}")

    def read(section: str, va: int, n: int) -> bytes:
        s = secs[section]
        if not s["address"] <= va <= va + n <= s["address"] + s["size"]:
            raise ValueError(f"0x{va:x} is outside {section}")
        o = s["offset"] + (va - s["address"])
        return data[o:o + n]

    for got, want in GOT_ENTRIES.items():
        expect_relative(got, want, "GOT entry")
    for va, want in F64_CONSTANTS.items():
        got = struct.unpack("<d", read(".rodata", va, 8))[0]
        if got != want:
            raise ValueError(f"Unexpected f64 at 0x{va:x}: {got} != {want}")

    return {
        "f64_constants": {f"0x{k:x}": v for k, v in F64_CONSTANTS.items()},
        "got_entries": {f"0x{k:x}": f"0x{v:x}" for k, v in GOT_ENTRIES.items()},
    }


def check_provenance(data: bytes, secs: dict) -> dict:
    direct = find_rel32_sites(data, secs, TARGET_VA, b"\xe8")
    tail = find_rel32_sites(data, secs, TARGET_VA, b"\xe9")
    rela_refs = find_rela_dyn_refs(data, secs, TARGET_VA)
    got_calls = find_rel32_sites(data, secs, TARGET_GOT_VA, b"\xff\x15")
    if direct or tail or rela_refs != [TARGET_GOT_VA] or got_calls != GOT_CALL_SITES:
        raise ValueError(
            f"Unexpected provenance: e8={direct}, e9={tail}, rela={rela_refs}, got calls={got_calls}"
        )

    _, fdes, _ = fde_extents(data)
    by_start = {f["start"]: (i, f) for i, f in enumerate(fdes)}
    idx, fde = by_start.get(TARGET_VA, (None, {}))
    got = (idx, fde.get("end"), fde.get("fde"), fde.get("cie"), fde.get("lsda"))
    if got != (TARGET_FDE_IDX, TARGET_END, TARGET_FDE_VA, TARGET_CIE_VA, None):
        raise ValueError(f"Unexpected target FDE: {got}")

    def fde_record(label: str, start: int, end: int, want_idx: int, reg_id) -> dict:
        i, f = by_start.get(start, (None, {}))
        if (i, f.get("end")) != (want_idx, end):
            raise ValueError(f"Unexpected FDE for {label} 0x{start:x}: index={i}, end={f.get('end')}")
        return {
            "va_start": f"0x{start:x}",
            "va_end": f"0x{end:x}",
            "bytes": end - start,
            "fde_index": want_idx,
            "registered_window_id": reg_id,
        }

    cidx, cstart, cend, creg = CALLER_FDE
    if not all(cstart <= site < cend for site in got_calls):
        raise ValueError("Call site is outside the recorded caller")
    return {
        "direct_call_count": len(direct),
        "tail_call_count": len(tail),
        "rela_dyn_refs": [f"0x{x:x}" for x in rela_refs],
        "got_call_sites": [f"0x{x:x}" for x in got_calls],
        "caller": fde_record("caller", cstart, cend, cidx, creg),
        "callees": {
            label: fde_record(label, start, end, i, reg) for label, start, end, i, reg in CALLEE_SPECS
        },
    }


def parse_obj_func(obj_path: Path, name_needle: str):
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

    def constant(idx: int) -> dict:
        """Value of a compiler-emitted f64 literal, which relocation masking would hide."""
        if not sym_name(idx).startswith(".LCPI"):
            return {}
        st_shndx, st_value = struct.unpack_from("<HQ", buf, symtab["offset"] + idx * symtab["entsize"] + 6)
        return {"f64": struct.unpack_from("<d", buf, shdrs[st_shndx]["offset"] + st_value)[0]}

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
                            **constant(r_info >> 32),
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
    with tempfile.TemporaryDirectory() as td:
        env = {**os.environ, "CARGO_TARGET_DIR": td}
        env.pop("RUSTFLAGS", None)
        env.pop("RUSTC_BOOTSTRAP", None)
        proc = subprocess.run(
            BUILD_COMMAND, cwd=HERE / "harness", env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
        )
        if proc.returncode:
            raise ValueError(f"Offline rebuild failed:\n{proc.stderr[-2000:]}")
        hits = []
        for obj in sorted((Path(td) / "release/deps").glob(f"{CRATE}-*.rcgu.o")):
            if ".no-opt." not in obj.name:
                hits.extend(parse_obj_func(obj, "11margin_band"))
        if len(hits) != 1:
            raise ValueError(f"Expected 1 compiled target symbol, found {len(hits)}")
        if hits[0]["has_lsda"]:
            raise ValueError("Expected no LSDA on the reconstructed function")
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


def load_target() -> tuple:
    data = resolve_target_binary().read_bytes()
    if sha(data) != TARGET_SHA256:
        raise ValueError(f"Target SHA-256 mismatch: {sha(data)}")
    secs = {s["name"]: s for s in sections(data)}
    text = secs[".text"]
    offset = text["offset"] + (TARGET_VA - text["address"])
    return data, secs, offset, data[offset:offset + TARGET_SIZE]


def check_relocations(relocs: list) -> None:
    got = [(r["offset"], r["kind"], r["width"], r["addend"]) for r in relocs]
    want = [(rel, kind, 4, -4) for _insn, rel, kind, _name, _va, _role in EXPECTED_WITNESS_SLOTS]
    if got != want:
        raise ValueError(f"Compiled relocations differ from the expected slots: {got}")
    for r, slot in zip(relocs, EXPECTED_WITNESS_SLOTS):
        if r.get("f64") != F64_CONSTANTS.get(slot[4]):
            raise ValueError(f"Compiled constant at +0x{r['offset']:x} is {r.get('f64')}")


def check_comparison(res: dict) -> None:
    if (
        not res["relocation_qualified"]
        or res["non_relocation_bytes"] != NON_RELOC_BYTES
        or res["equal_non_relocation_bytes"] != NON_RELOC_BYTES
    ):
        raise ValueError(
            f"relocation_qualified={res['relocation_qualified']} "
            f"(equal_non_reloc={res['equal_non_relocation_bytes']}/{res['non_relocation_bytes']})"
        )


def generate() -> None:
    data, secs, offset, tb = load_target()
    check_target_witnesses(tb)
    data_wit = check_data_and_got_witnesses(data, secs)
    provenance = check_provenance(data, secs)
    callees = provenance.pop("callees")

    built = rebuild_object()
    sb, relocs = built["body"], built["relocations"]
    check_relocations(relocs)
    res = compare(sb, tb, relocs)
    check_comparison(res)
    (HERE / "body.hex").write_text(format_hex(sb), encoding="utf-8")

    doc = {
        "work_item": WORK_ITEM,
        "issue": "#3922",
        "related_issues": ["#11362", "#3916", "#3908"],
        "component": "risk",
        "target": {
            "path": TARGET_REL,
            "sha256": TARGET_SHA256,
            "va_start": f"0x{TARGET_VA:x}",
            "va_end": f"0x{TARGET_END:x}",
            "file_offset": f"0x{offset:x}",
            "bytes": TARGET_SIZE,
            "body_sha256": sha(tb),
            "fde_index": TARGET_FDE_IDX,
            "fde_va": f"0x{TARGET_FDE_VA:x}",
            "cie_va": f"0x{TARGET_CIE_VA:x}",
            "lsda": None,
            **provenance,
        },
        "data_witnesses": data_wit,
        "callee_witnesses": callees,
        "external_witnesses": [
            {
                "offset": rel_off,
                "insn_offset": insn_off,
                "kind": kind,
                "kind_name": kind_name,
                "width": 4,
                "addend": -4,
                "target_va": f"0x{va:x}",
                "role": role,
            }
            for insn_off, rel_off, kind, kind_name, va, role in EXPECTED_WITNESS_SLOTS
        ],
        "compiled": {
            "toolchain": TOOLCHAIN,
            "sources": ["harness/ext/src/lib.rs", "harness/src/main.rs"],
            "ext_lib_sha256": sha((HERE / "harness/ext/src/lib.rs").read_bytes()),
            "main_sha256": sha((HERE / "harness/src/main.rs").read_bytes()),
            "body_path": "body.hex",
            "body_encoding": "hex",
            "body_sha256": sha(sb),
            "symbol": built["symbol"],
            "bytes": len(sb),
            "has_lsda": built["has_lsda"],
            "build_command": BUILD_COMMAND,
            "relocations": relocs,
        },
        "comparison": res,
        "relocation_qualified": res["relocation_qualified"],
        "registered_in_byte_windows": True,
        "notes": (
            "Compiled f64 literals are compared with the target .rodata values in addition to "
            "the relocation-masked byte comparison. Uses #![forbid(unsafe_code)], zero external "
            "crates and the standard ThinLTO release profile with no special compiler flags. "
            "The source choices needed to reproduce the bytes are described in README.md."
        ),
    }
    (HERE / "evidence.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print(
        f"Generated body.hex ({len(sb)} B) and evidence.json; "
        f"raw={res['raw_equal_bytes']}/{res['bytes']}, "
        f"non_reloc={res['equal_non_relocation_bytes']}/{res['non_relocation_bytes']}, "
        f"relocation_qualified={res['relocation_qualified']}"
    )


# name, offset, xor value, which body is mutated
MUTATIONS = [
    ("index_modulus_10000", 0x3B, 0x01, "target"),
    ("error_tag_0x64", 0x11E, 0x01, "target"),
    ("leverage_offset_0x18", 0x161, 0x08, "target"),
    ("third_kind_tag_2", 0x1A9, 0x01, "target"),
    ("floor_offset_0x8", 0x184, 0x08, "target"),
    ("resolver_got_disp", 0x63, 0x01, "target"),
    ("error_drop_disp", 0x129, 0x01, "target"),
    ("allowance_constant_disp", 0x1B6, 0x08, "target"),
    ("scale_constant_disp", 0x1BE, 0x08, "target"),
    ("compiled_index_modulus", 0x3B, 0x01, "source"),
]


def check_manifest() -> int:
    """Bind every packet file, including offline.log, to MANIFEST.sha256."""
    listed = {}
    for line in (HERE / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
        want, rel = line.split("  ", 1)
        if rel in listed:
            raise ValueError(f"Duplicate manifest entry {rel}")
        listed[rel] = want
    present = {
        p.relative_to(HERE).as_posix()
        for p in HERE.rglob("*")
        if p.is_file() and not {"target", "__pycache__"} & set(p.relative_to(HERE).parts)
    } - {"MANIFEST.sha256"}
    if present != set(listed):
        raise ValueError(f"Manifest file set mismatch: {sorted(present ^ set(listed))}")
    for rel, want in listed.items():
        if sha((HERE / rel).read_bytes()) != want:
            raise ValueError(f"MANIFEST.sha256 mismatch for {rel}")
    return len(listed)


def verify(rebuild: bool = False, controls: bool = True, quiet: bool = False):
    check_manifest()
    doc = json.loads((HERE / "evidence.json").read_text(encoding="utf-8"))
    sb = read_body_hex(HERE / "body.hex")
    compiled, target = doc["compiled"], doc["target"]
    if sha(sb) != compiled["body_sha256"]:
        raise ValueError("body.hex decoded SHA-256 does not match evidence.json")
    for key, rel in (("ext_lib_sha256", "harness/ext/src/lib.rs"), ("main_sha256", "harness/src/main.rs")):
        if sha((HERE / rel).read_bytes()) != compiled[key]:
            raise ValueError(f"{rel} SHA-256 does not match evidence.json")

    data, secs, _offset, tb = load_target()
    if check_data_and_got_witnesses(data, secs) != doc["data_witnesses"]:
        raise ValueError("Data witnesses do not match evidence.json")
    provenance = check_provenance(data, secs)
    if provenance.pop("callees") != doc["callee_witnesses"]:
        raise ValueError("Callee witnesses do not match evidence.json")
    for key, value in provenance.items():
        if target.get(key) != value:
            raise ValueError(f"evidence.json target.{key} mismatch")
    if (target["fde_va"], target["cie_va"]) != (f"0x{TARGET_FDE_VA:x}", f"0x{TARGET_CIE_VA:x}"):
        raise ValueError("evidence.json FDE/CIE coordinates mismatch")
    readme = (HERE / "README.md").read_text(encoding="utf-8")
    if f"FDE VA `0x{TARGET_FDE_VA:x}`" not in readme or f"CIE `0x{TARGET_CIE_VA:x}`" not in readme:
        raise ValueError("README.md FDE/CIE coordinates do not match the ELF .eh_frame")
    if sha(tb) != target["body_sha256"]:
        raise ValueError("Extracted target bytes SHA-256 mismatch")

    check_target_witnesses(tb)
    relocs = compiled["relocations"]
    check_relocations(relocs)
    res = compare(sb, tb, relocs)
    check_comparison(res)
    if res != doc["comparison"]:
        raise ValueError("Comparison does not match evidence.json")

    if rebuild:
        built = rebuild_object()
        if built["body"] != sb:
            raise ValueError("Offline rebuild did not reproduce body.hex bit-for-bit")
        if built["relocations"] != relocs:
            raise ValueError("Rebuilt relocations differ from evidence.json")

    rejected = []
    for name, off, xor_val, which in MUTATIONS if controls else []:
        bad = bytearray(tb if which == "target" else sb)
        bad[off] ^= xor_val
        try:
            if which == "target":
                check_target_witnesses(bytes(bad))
            else:
                check_comparison(compare(bytes(bad), tb, relocs))
        except ValueError as exc:
            rejected.append((name, str(exc)))
        else:
            raise AssertionError(f"Negative control {name} was NOT rejected")

    if not quiet:
        n = len(EXPECTED_WITNESS_SLOTS)
        print(
            f"OK: 0x{TARGET_VA:x}..0x{TARGET_END:x} ({TARGET_SIZE} B) verified against {TARGET_SHA256[:12]}... "
            f"(raw_equal={res['raw_equal_bytes']}/{res['bytes']}, "
            f"non_reloc={res['equal_non_relocation_bytes']}/{res['non_relocation_bytes']}, "
            f"relocation_qualified={res['relocation_qualified']}, {n}/{n} external witnesses, "
            f"{len(provenance['got_call_sites'])} GOT call site)"
        )
        if rebuild:
            print("OK: offline rebuild reproduced body.hex and all relocations bit-for-bit")
        if controls:
            print(f"OK: {len(rejected)}/{len(MUTATIONS)} single-byte tamper controls rejected:")
            for name, msg in rejected:
                print(f"  - {name}: {msg}")
    return res, len(provenance["got_call_sites"]), len(rejected)


EXPECTED_README_MD_EXACT = ['# RE-001-i3922-margin-band-3671530', '', "Static binary-evidence and clean-room `rustc 1.95.0` reconstruction packet for uncovered **Node #115** (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) FDE **`0x3671530..0x3671719` (`489 B`, FDE index `52830`, FDE VA `0xdfdddc`, CIE `0xca6ed8`, `LSDA = None`)**: a pure `f64` function that turns an asset's first margin tier into a band width.", '', 'Filed under the RE-001 **#3922** allocation. The evidence below points to **risk** (#3916) and **assets** (#3908) code, not to EVM JSON-RPC. Addresses are virtual addresses in the target ELF. Static analysis only: no captured binary is executed.', '', '## Prior work', '', '- #11362 lists `0x3671530/489` as an unregistered function in its "assets (packet, lead)" group.', '- #12750 (closed) replays the caller `0x38b97a0` with this function **hooked**. It reports that the returned `f64` is never read there and leaves open whether this function can panic.', '', "Neither describes the function's own behavior. This packet adds that and the byte-exact reconstruction.", '', '## Question answered', '', 'What does `0x3671530`, which the oracle price computation calls once per entry, compute from the asset metadata?', '', '## Observations', '', 'With `asset` as the word at `rsi+0x08`, and `floor` as the `f64` at `rcx+0x08`:', '', '1. If the asset tag byte is not `1`, the fraction is `0.0`.', '2. Otherwise the row `asset % 10000` is read from a vector of `0x20`-byte rows. If it does not exist, an error with tag `0x64` and the asset index is built and dropped at once, and the fraction is `0.05`.', "3. If it exists, the `u32` at row `+0x18` goes to the registered resolver `0x3c43150`, which returns a reference to a tier map. The fraction is `1.0 / max_leverage`, where `max_leverage` is the byte at `+0x18` of the first tier's value, or `3.0` if the map is empty.", '4. `band = max(floor, fraction)`. A NaN floor yields the fraction.', '5. If `r8b` is zero the result is `band`. Otherwise it is `0.25 * band + a`, where `a` is `0.03` for kind `2` and `0.0` for any other kind.', '', '- **Tier map.** The map is an ordered tree or a ring buffer, chosen by `isize::MIN` in the first word. Tree nodes hold the length at `+0x1c2` and edges at `+0x1c8`; ring entries are `0x28` bytes apart.', '- **Caller.** There are 0 direct `E8` calls and 0 `E9` tail calls. The only reference is GOT slot `0x64e8cd0`, used by one indirect call at `0x38b9d06` inside `0x38b97a0` (FDE `61538`, no registered window). That call always passes a nonzero scale flag.', '- **Panics.** The body has no panic call of its own. The resolver it calls has one, for an unknown table id.', '', 'All eight four-byte RIP-relative fields resolve to the expected address; `evidence.json` lists each with its role. Both callees are already registered: the resolver `0x3c43150` and the error destructor `0x36dae30`.', '', '## Inferences', '', '- `1 / max_leverage` is an initial margin fraction, so the result reads as a margin-based tolerance around a price. The name `margin_band` is descriptive only.', '- Which price kind the value `2` stands for is **not** established here.', "- Because #12750 found the result unused at the only call site, this function has **no observed effect** on that caller's price.", '', '## Reconstruction result', '', '`harness/` is an independently written, zero-dependency `#![forbid(unsafe_code)]` crate pair built with `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 1` and no special compiler flags.', '', '| Measure | Result |', '| --- | --- |', '| Extent | `489 / 489 B`, no LSDA |', '| Non-relocation bytes | **`457 / 457` (`100.00%`)**, `relocation_qualified = True` |', '| Raw-equal bytes | `458 / 489` (the rest lie in the 32 relocation bytes) |', '| Relocations | `8 / 8` offsets, kinds and target addresses |', '| `f64` literals | `6 / 6` equal to the target `.rodata` values |', '| Tamper controls | `10 / 10` single-byte mutations rejected |', '', '```sh', 'cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-001-i3922-margin-band-3671530/harness/Cargo.toml', 'python3 -B research/work-items/RE-001-i3922-margin-band-3671530/verify.py --check --controls --rebuild', 'python3 -B tools/run_tests.py tests --only tests/test_margin_band_3671530_115.py', '(cd research/work-items/RE-001-i3922-margin-band-3671530 && sha256sum -c MANIFEST.sha256)', '```', '', '## Limitations', '', '- **Source shape is not unique.** Several ways of splitting the row lookup and the leverage step into helpers gave the same bytes.', '- **Error type is a stand-in.** The target shows the two-byte tag, the payload offset and a `0x70`-byte stack slot. The harness adds variants that give the type this size and a destructor large enough to stay out of line. They are not recovered variants.', "- **Call through a pointer.** The harness calls the function through an opaque function pointer. Otherwise the compiler passes some fields by value, which the target's cross-crate call does not do.", '- **Callee bodies are stand-ins.** The resolver in `harness/ext` only reproduces the call boundary. Its own bytes are not compared.', '- Crate, type and function names are descriptive placeholders, not recovered identifiers.', '- This packet registered no window itself and changed no acceptance gate. The registry has the function as `sw1226-unknown-small-3671530`.', '', '## Next step', '', 'Replace the hook in the `0x38b97a0` replay with this function and confirm the result is unused on every path.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def main() -> None:
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
        raise AssertionError('README.md exact mismatch')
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
