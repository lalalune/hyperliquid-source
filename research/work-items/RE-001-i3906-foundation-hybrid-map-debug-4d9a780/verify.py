#!/usr/bin/env python3
"""RE-001 (#3906 / #3926 / #11390 / #3929): node #115 FDE 0x4d9a780..0x4d9a8c5
(325 B) static binary witness and clean-room rustc 1.95.0 reconstruction of
`<&HybridMap<K, V> as core::fmt::Debug>::fmt` (104-byte `0x68` entry stride).

Static ELF analysis only: the captured node #115 binary is never executed.
Compiled bytes are stored as plain UTF-8 hex (`body.hex`) so patches remain
100% text-only. Comparison result: exact 325/325 B extent, 301/301 non-relocation
bytes equal (`relocation_qualified = True`, `non_relocation_difference_offsets = []`)
across all six 4-byte RIP-relative relocation slots. Does not edit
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
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_VA = 0x4D9A780
TARGET_END = 0x4D9A8C5
TARGET_SIZE = TARGET_END - TARGET_VA  # 325 B
TARGET_FDE_IDX = 94097
TARGET_FDE_VA = 0xF20808
TARGET_CIE_VA = 0xCA6ED8

RELA_DYN_SLOTS = [0x64B6AD8]
VTABLE_BASE_VA = 0x64B6AC0
VTABLE_REF_SITE = 0x596631D
VTABLE_CALLER_FDE_SPECS = [
    (115166, 0x5966290, 0x5966390, "node115-fp-w4-5966290"),
]

CALLEE_SPECS = [
    ("debug_map_entries", 0x50ED260, 0x50ED43A, 99807, "node115-i11390-p03-50ed260"),
    ("panic_fmt", 0x1680E80, 0x1680EAC, 5397, "node115-std-1680e80"),
]

RODATA_LITERALS = [
    (0x46EADB, b"{"),
    (0x46E84C, b"}"),
    (0x46E84F, b"attempted to finish a map with a partial entry"),
]

LOCATION_SPEC = (
    0x6407830,
    "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/fmt/builders.rs",
    1201,
    13,
)

GOT_SPECS = [
    (0x64DF6B8, 0x1680E80, "node115-std-1680e80"),
]

EXPECTED_WITNESS_SLOTS = [
    (0x014, 0x017, 2, "R_X86_64_PC32", 0x46EADB, ".rodata 0x46eadb (\"{\", len 1)"),
    (0x0F5, 0x0F6, 4, "R_X86_64_PLT32", 0x50ED260, "direct call 0x50ed260 (node115-i11390-p03-50ed260, DebugMap::entries)"),
    (0x115, 0x118, 2, "R_X86_64_PC32", 0x46E84C, ".rodata 0x46e84c (\"}\", len 1)"),
    (0x12C, 0x12F, 2, "R_X86_64_PC32", 0x46E84F, ".rodata 0x46e84f (\"attempted to finish a map with a partial entry\")"),
    (0x133, 0x136, 2, "R_X86_64_PC32", 0x6407830, ".data.rel.ro 0x6407830 (Location: library/core/src/fmt/builders.rs:1201:13)"),
    (0x13F, 0x141, 9, "R_X86_64_GOTPCREL", 0x64DF6B8, ".got 0x64df6b8 -> 0x1680e80 (node115-std-1680e80, panic_fmt)"),
]

TARGET_SEGMENTS = [
    (0, 23, "4156534883ec584889f34c8b37488b3e488b4608488d35", "prologue, deref &&HybridMap, Formatter::write_str(\"{\") lea opcode"),
    (27, 246, "ba01000000ff501848891c248844240866c74424090000c644240b01498b064889c148f7d97124498b460831c94889c64885c0400f95c77404498b7618498b56104088f931ff4989c8eb56498b56184885d27428498b4e1031f64839c1480f43f04829f14889c74829cf4889d64829fe77104801ca31f64889d0eb0631c931c031f6498b5608486bf9684801d7486bc0684801d0486bce684801d141b8020000004c8944241048897c24184889442420488954242848894c243048c7442438000000004889442440488954244848897424504889e7488d742410e8", "DebugMap init, HybridMap niche branch (BTreeMap vs VecDeque 0x68 stride), 72B HybridMapIter spill, DebugMap::entries E8 opcode"),
    (250, 280, "b001807c2408007521807c240a017422488b0424488b38488b4008488d35", "DebugMap::finish result/has_key checks, lea \"}\" opcode"),
    (284, 303, "ba01000000ff50184883c4585b415ec3488d3d", "write_str(\"}\"), epilogue, cold panic_fmt message lea opcode"),
    (307, 310, "488d15", "cold panic_fmt Location lea opcode"),
    (314, 321, "be5d000000ff15", "packed template len 0x5d and indirect GOT call opcode"),
]

TOOLCHAIN = "rustc 1.95.0 (59807616e 2026-04-14)"

RELOC_WIDTH_BY_KIND = {
    1: 8,
    2: 4,
    4: 4,
    9: 4,
    10: 4,
    11: 4,
    41: 4,
    42: 4,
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
    sym = re.sub(r"anon\.[0-9a-f]+\.\d+", "anon.HASH_REDACTED", sym)
    sym = re.sub(r"\.Lanon\.[0-9a-f]+\.", ".Lanon.HASH_REDACTED.", sym)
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


def rela_dyn_map(data: bytes, secs: dict) -> dict:
    rela = secs[".rela.dyn"]
    out = {}
    for o in range(rela["offset"], rela["offset"] + rela["size"], 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, o)
        if (r_info & 0xFFFFFFFF) == 8:
            out[r_offset] = r_addend
    return out


def check_rodata_location_got_vtable(data: bytes, secs: dict) -> None:
    ro = secs[".rodata"]
    for va, want in RODATA_LITERALS:
        off = ro["offset"] + (va - ro["address"])
        got = data[off:off + len(want)]
        if got != want:
            raise ValueError(f".rodata 0x{va:x} expected {want!r}, got {got!r}")

    rmap = rela_dyn_map(data, secs)
    dr = secs[".data.rel.ro"]
    loc_va, want_file, want_line, want_col = LOCATION_SPEC
    lo = dr["offset"] + (loc_va - dr["address"])
    _ptr, ln, line, col = struct.unpack_from("<QQII", data, lo)
    ptr = rmap.get(loc_va)
    if ptr is None:
        raise ValueError(f"Missing .rela.dyn pointer for Location 0x{loc_va:x}")
    fbytes = data[ro["offset"] + (ptr - ro["address"]):ro["offset"] + (ptr - ro["address"]) + ln]
    if fbytes.decode("utf-8", "replace") != want_file or line != want_line or col != want_col:
        raise ValueError(f"Location 0x{loc_va:x} mismatch: {fbytes!r}:{line}:{col}")

    for got_va, want_target, _reg in GOT_SPECS:
        got_tgt = rmap.get(got_va)
        if got_tgt != want_target:
            raise ValueError(f"GOT 0x{got_va:x} resolved to {got_tgt}, expected 0x{want_target:x}")

    # Verify vtable layout at VTABLE_BASE_VA: [drop=0, size=8, align=8, fmt=TARGET_VA]
    vo = dr["offset"] + (VTABLE_BASE_VA - dr["address"])
    v_drop, v_size, v_align = struct.unpack_from("<QQQ", data, vo)
    if v_drop != 0 or v_size != 8 or v_align != 8 or rmap.get(VTABLE_BASE_VA + 0x18) != TARGET_VA:
        raise ValueError(f"Unexpected vtable at 0x{VTABLE_BASE_VA:x}: {(v_drop, v_size, v_align)}")

    # Verify LEA at VTABLE_REF_SITE points to VTABLE_BASE_VA
    text = secs[".text"]
    to = text["offset"] + (VTABLE_REF_SITE - text["address"])
    disp = struct.unpack_from("<i", data, to + 3)[0]
    if VTABLE_REF_SITE + 7 + disp != VTABLE_BASE_VA:
        raise ValueError(f"Vtable ref at 0x{VTABLE_REF_SITE:x} does not target 0x{VTABLE_BASE_VA:x}")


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
            "--bin", "foundation_hybrid_map_debug_4d9a780",
            "--release", "--offline", "--locked",
            "--", "-Csave-temps",
        ]
        subprocess.run(cmd, cwd=harness_dir, env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        hits = []
        for obj in sorted((Path(td) / "release/deps").glob("*foundation_hybrid_map_debug_4d9a780*.rcgu.o")):
            hits.extend(parse_obj_func(obj, "fmt_hybrid_map_ref"))
        if len(hits) != 1:
            raise ValueError(f"Expected 1 compiled fmt_hybrid_map_ref symbol, found {len(hits)}")
        if hits[0]["has_lsda"]:
            raise ValueError("Expected LSDA = None on reconstructed fmt_hybrid_map_ref")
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
    check_rodata_location_got_vtable(data, secs)

    direct_e8 = find_rel32_sites(data, secs, TARGET_VA, b"\xe8")
    tail_e9 = find_rel32_sites(data, secs, TARGET_VA, b"\xe9")
    rela_refs = find_rela_dyn_refs(data, secs, TARGET_VA)
    if direct_e8 or tail_e9 or rela_refs != RELA_DYN_SLOTS:
        raise ValueError(f"Unexpected caller provenance: e8={direct_e8}, e9={tail_e9}, rela={[hex(x) for x in rela_refs]}")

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

    vtable_callers = []
    for cidx, cstart, cend, creg in VTABLE_CALLER_FDE_SPECS:
        ch = [(i, f) for i, f in enumerate(fdes) if f["start"] == cstart]
        if len(ch) != 1 or ch[0][0] != cidx or ch[0][1]["end"] != cend:
            raise ValueError(f"Unexpected vtable caller FDE 0x{cstart:x}: {ch}")
        vtable_callers.append({
            "fde_index": cidx,
            "va_start": f"0x{cstart:x}",
            "va_end": f"0x{cend:x}",
            "bytes": cend - cstart,
            "vtable_ref_site": f"0x{VTABLE_REF_SITE:x}",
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
        "work_item": "RE-001-i3906-foundation-hybrid-map-debug-4d9a780",
        "issue": "#3906",
        "related_issues": ["#3926", "#11390", "#3929"],
        "component": "foundation",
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
            "tail_call_count": len(tail_e9),
            "rela_dyn_ref_count": len(rela_refs),
            "rela_dyn_slots": [f"0x{x:x}" for x in rela_refs],
            "vtable_base_va": f"0x{VTABLE_BASE_VA:x}",
            "vtable_caller_fdes": vtable_callers,
        },
        "rodata_witnesses": [
            {"va": f"0x{va:x}", "ascii": lit.decode("ascii"), "len": len(lit)}
            for va, lit in RODATA_LITERALS
        ],
        "location_witness": {
            "va": f"0x{LOCATION_SPEC[0]:x}",
            "file": LOCATION_SPEC[1],
            "line": LOCATION_SPEC[2],
            "col": LOCATION_SPEC[3],
        },
        "got_witnesses": [
            {"got_va": f"0x{g:x}", "target_va": f"0x{t:x}", "registered_window_id": r}
            for g, t, r in GOT_SPECS
        ],
        "callee_witnesses": callees_meta,
        "external_witnesses": witnesses,
        "compiled": {
            "toolchain": TOOLCHAIN,
            "sources": ["harness/src/lib.rs", "harness/src/main.rs"],
            "lib_sha256": sha((HERE / "harness/src/lib.rs").read_bytes()),
            "main_sha256": sha((HERE / "harness/src/main.rs").read_bytes()),
            "body_path": "body.hex",
            "body_encoding": "hex",
            "body_sha256": sha(sb),
            "symbol": built["symbol"],
            "bytes": len(sb),
            "has_lsda": built["has_lsda"],
            "build_command": [
                "cargo", "+1.95.0", "rustc", "--bin", "foundation_hybrid_map_debug_4d9a780",
                "--release", "--offline", "--locked", "--", "-Csave-temps",
            ],
            "relocations": built["relocations"],
        },
        "comparison": res,
        "relocation_qualified": bool(res["relocation_qualified"]),
        "registered_in_byte_windows": False,
        "notes": (
            f"Exact 325/325 B extent and 301/301 non-relocation byte match "
            f"({res['raw_equal_bytes']}/{res['bytes']} raw-equal, relocation_qualified=True) "
            "across all six 4-byte RIP-relative relocation slots. Uses "
            "#![forbid(unsafe_code)] and zero external crates; compiled bytes are stored as "
            "plain UTF-8 hex (body.hex). No window is registered in research/byte-windows.json "
            "and no existing or pinned file is modified."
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
    if sha((HERE / "harness/src/lib.rs").read_bytes()) != doc["compiled"]["lib_sha256"]:
        raise ValueError("harness/src/lib.rs SHA-256 does not match evidence.json")
    if sha((HERE / "harness/src/main.rs").read_bytes()) != doc["compiled"]["main_sha256"]:
        raise ValueError("harness/src/main.rs SHA-256 does not match evidence.json")

    bin_path = resolve_target_binary()
    data = bin_path.read_bytes()
    if sha(data) != TARGET_SHA256:
        raise ValueError(f"Target binary SHA-256 mismatch: {sha(data)}")

    secs = {s["name"]: s for s in sections(data)}
    check_rodata_location_got_vtable(data, secs)

    direct_e8 = find_rel32_sites(data, secs, TARGET_VA, b"\xe8")
    tail_e9 = find_rel32_sites(data, secs, TARGET_VA, b"\xe9")
    rela_refs = find_rela_dyn_refs(data, secs, TARGET_VA)
    if direct_e8 or tail_e9 or rela_refs != RELA_DYN_SLOTS:
        raise ValueError(f"Caller mismatch: e8={direct_e8}, e9={tail_e9}, rela={[hex(x) for x in rela_refs]}")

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
        raise ValueError("evidence.json fde_va mismatch")
    if doc["target"].get("cie_va") != f"0x{TARGET_CIE_VA:x}":
        raise ValueError("evidence.json cie_va mismatch")
    readme_text = (HERE / "README.md").read_text(encoding="utf-8")
    if f"FDE VA `0x{TARGET_FDE_VA:x}`" not in readme_text or f"CIE 0x{TARGET_CIE_VA:x}" not in readme_text:
        raise ValueError("README.md FDE/CIE VA coordinates do not match evidence.json and ELF .eh_frame")

    for cidx, cstart, cend, _creg in VTABLE_CALLER_FDE_SPECS:
        ch = [(i, f) for i, f in enumerate(fdes) if f["start"] == cstart]
        if len(ch) != 1 or ch[0][0] != cidx or ch[0][1]["end"] != cend:
            raise ValueError(f"Vtable caller FDE 0x{cstart:x} mismatch: {ch}")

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
    if not res["relocation_qualified"] or res["non_relocation_bytes"] != 301 or res["equal_non_relocation_bytes"] != 301:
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
            ("open_brace_disp", 0x017, 0x01, "target"),
            ("entry_stride_0x68", 0x0A4, 0x01, "target"),
            ("debug_map_entries_disp", 0x0F6, 0x01, "target"),
            ("close_brace_disp", 0x118, 0x01, "target"),
            ("panic_msg_disp", 0x12F, 0x01, "target"),
            ("panic_loc_disp", 0x136, 0x01, "target"),
            ("panic_fmt_got_disp", 0x141, 0x01, "target"),
            ("compiled_stride_byte", 0x0A4, 0x01, "source"),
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
            f"6/6 external witnesses, 1 vtable ref in FDE 115166)"
        )
        if controls:
            print(f"OK: {len(rejected)}/8 single-byte tamper controls rejected:")
            for name, msg in rejected:
                print(f"  - {name}: {msg}")
    return res, len(rela_refs), len(rejected)


EXPECTED_OFFLINE_LOG_EXACT = ['$ rustc +1.95.0 --version', 'rustc 1.95.0 (59807616e 2026-04-14)', '$ cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-001-i3906-foundation-hybrid-map-debug-4d9a780/harness/Cargo.toml', '   Compiling foundation_hybrid_map_debug_4d9a780 v0.1.0 (/tmp/neon_799_repo/research/work-items/RE-001-i3906-foundation-hybrid-map-debug-4d9a780/harness)', '    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.85s', '     Running unittests src/lib.rs (/tmp/neon_799_work/test_target/debug/deps/foundation_hybrid_map_debug_4d9a780-df8b276fbb6503e1)', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running unittests src/main.rs (/tmp/neon_799_work/test_target/debug/deps/foundation_hybrid_map_debug_4d9a780-68f9726a61b52833)', '', 'running 4 tests', 'test tests::empty_small_and_large_maps_format_empty_braces ... ok', 'test tests::entry_stride_and_map_sizes_match_binary ... ok', 'test tests::large_btree_map_formats_sorted_entries ... ok', 'test tests::wrapped_small_ring_formats_all_entries_in_order ... ok', '', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '   Doc-tests foundation_hybrid_map_debug_4d9a780', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '', '$ python3 -B research/work-items/RE-001-i3906-foundation-hybrid-map-debug-4d9a780/verify.py --check --controls --rebuild', 'OK: 0x4d9a780..0x4d9a8c5 (325 B) verified against a6e2897cd051... (raw_equal=302/325, non_reloc=301/301, relocation_qualified=True, 6/6 external witnesses, 1 vtable ref in FDE 115166)', 'OK: 8/8 single-byte tamper controls rejected:', '  - open_brace_disp: Witness disp at +0x17 (insn +0x14, .rodata 0x46eadb ("{", len 1)) resolved to 0x46eadc, expected 0x46eadb', '  - entry_stride_0x68: Byte mismatch in DebugMap init, HybridMap niche branch (BTreeMap vs VecDeque 0x68 stride), 72B HybridMapIter spill, DebugMap::entries E8 opcode at +0x1b..+0xf6', '  - debug_map_entries_disp: Witness disp at +0xf6 (insn +0xf5, direct call 0x50ed260 (node115-i11390-p03-50ed260, DebugMap::entries)) resolved to 0x50ed261, expected 0x50ed260', '  - close_brace_disp: Witness disp at +0x118 (insn +0x115, .rodata 0x46e84c ("}", len 1)) resolved to 0x46e84d, expected 0x46e84c', '  - panic_msg_disp: Witness disp at +0x12f (insn +0x12c, .rodata 0x46e84f ("attempted to finish a map with a partial entry")) resolved to 0x46e850, expected 0x46e84f', '  - panic_loc_disp: Witness disp at +0x136 (insn +0x133, .data.rel.ro 0x6407830 (Location: library/core/src/fmt/builders.rs:1201:13)) resolved to 0x6407831, expected 0x6407830', '  - panic_fmt_got_disp: Witness disp at +0x141 (insn +0x13f, .got 0x64df6b8 -> 0x1680e80 (node115-std-1680e80, panic_fmt)) resolved to 0x64df6b7, expected 0x64df6b8', '  - compiled_stride_byte: relocation_qualified dropped to False (equal_non_reloc=300/301)']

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
