#!/usr/bin/env python3
"""RE-001 (#3923 / #3914): node #115 FDE 0x3b84b90..0x3b84ce5 (341 B) static
binary witness and clean-room rustc 1.95.0 reconstruction of the 7-field ABCI
state-root tuple vtable dispatch method.

Static ELF analysis only: the captured node #115 binary is never executed.
Compiled bytes are stored as plain UTF-8 hex (`body.hex`) so patches remain
100% text-only. Comparison result: exact 341/341 B extent, 318/341 raw-equal
bytes, 317/317 non-relocation bytes equal (`relocation_qualified = True`)
across all six 4-byte RIP-relative relocation slots (5 .data.rel.ro vtables
0x6488430, 0x648cbb0, 0x6488548, 0x648cbd8, 0x648cc00 + 1 direct E8 call to
registered ABCI root-group helper 0x41ae3e0).
Does not edit research/byte-windows.json or any pinned repository file.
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
TARGET_VA = 0x3B84B90
TARGET_END = 0x3B84CE5
TARGET_SIZE = TARGET_END - TARGET_VA  # 341 B
TARGET_FDE_IDX = 64297
TARGET_FDE_VA = 0xE3EC78
TARGET_CIE_VA = 0xCA6ED8

OWNER_VTABLE_VA = 0x648CCC8
OWNER_VTABLE_SLOT_VA = 0x648CCE0
OWNER_VTABLE_REF_SITE = 0x44E781E
OWNER_VTABLE_REF_FDE_IDX = 82159
OWNER_VTABLE_REF_FDE_VA = 0x44E7700
OWNER_VTABLE_REF_FDE_END = 0x44E78DB

CALLEE_VA = 0x41AE3E0
CALLEE_END = 0x41AE84F
CALLEE_FDE_IDX = 73998

VTABLE_SPECS = [
    ("vt1_field_a", 0x6488430, 24, 8),
    ("vt2_field_d", 0x648CBB0, 20, 1),
    ("vt3_field_e", 0x6488548, 21, 1),
    ("vt4_field_b", 0x648CBD8, 32, 8),
    ("vt5_field_c", 0x648CC00, 32, 8),
]

EXPECTED_WITNESS_SLOTS = [
    (0x012, 0x015, 2, "R_X86_64_PC32", 0x6488430,
     ".data.rel.ro vtable 0x6488430 (size=24, align=8; fields +0x00, +0x18)"),
    (0x035, 0x038, 2, "R_X86_64_PC32", 0x648CBB0,
     ".data.rel.ro vtable 0x648cbb0 (size=20, align=1; field +0x70)"),
    (0x04D, 0x050, 2, "R_X86_64_PC32", 0x6488548,
     ".data.rel.ro vtable 0x6488548 (size=21, align=1; fields +0x84, +0x99)"),
    (0x073, 0x076, 2, "R_X86_64_PC32", 0x648CBD8,
     ".data.rel.ro vtable 0x648cbd8 (size=32, align=8; field +0x30)"),
    (0x088, 0x08B, 2, "R_X86_64_PC32", 0x648CC00,
     ".data.rel.ro vtable 0x648cc00 (size=32, align=8; field +0x50)"),
    (0x148, 0x149, 4, "R_X86_64_PLT32", CALLEE_VA,
     "direct call 0x41ae3e0 (node115-fp-elf-root-group-41ae3e0, 7-tuple root group)"),
]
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


def read_va_bytes(data: bytes, secs: dict, va: int, length: int) -> bytes:
    for s in secs.values():
        if s["address"] <= va and va + length <= s["address"] + s["size"]:
            off = s["offset"] + (va - s["address"])
            return data[off:off + length]
    raise ValueError(f"VA 0x{va:x}..0x{va + length:x} not mapped in ELF sections")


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


def find_rip_lea_refs(data: bytes, secs: dict, target_va: int) -> list:
    text = secs[".text"]
    tva = text["address"]
    tbytes = data[text["offset"]:text["offset"] + text["size"]]
    sites = []
    for op in (b"\x48\x8d", b"\x4c\x8d"):
        pos = 0
        while True:
            idx = tbytes.find(op, pos)
            if idx < 0 or idx > len(tbytes) - 7:
                break
            if (tbytes[idx + 2] & 0xC7) == 0x05:
                disp = struct.unpack_from("<i", tbytes, idx + 3)[0]
                if tva + idx + 7 + disp == target_va:
                    sites.append(tva + idx)
            pos = idx + 1
    return sorted(sites)


def find_rela_dyn_refs(data: bytes, secs: dict, target_va: int) -> list:
    rela = secs[".rela.dyn"]
    slots = []
    for o in range(rela["offset"], rela["offset"] + rela["size"], 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, o)
        if (r_info & 0xFFFFFFFF) == 8 and r_addend == target_va:
            slots.append(r_offset)
    return slots


def check_vtable_metadata(data: bytes, secs: dict, va: int, want_size: int, want_align: int) -> None:
    raw = read_va_bytes(data, secs, va, 24)
    _drop, sz, al = struct.unpack_from("<QQQ", raw, 0)
    if sz != want_size or al != want_align:
        raise ValueError(f"Vtable 0x{va:x} metadata mismatch: size={sz}, align={al}, want ({want_size}, {want_align})")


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
            hits.extend(parse_obj_func(obj, "abci_tuple7_hash15dispatch_record"))
        if len(hits) != 1:
            raise ValueError(f"Expected 1 compiled abci_tuple7_hash::dispatch_record symbol, found {len(hits)}")
        if hits[0]["has_lsda"]:
            raise ValueError("Expected LSDA = None on reconstructed abci_tuple7_hash::dispatch_record")
        return hits[0]


def check_target_witnesses(tb: bytes) -> None:
    if len(tb) != TARGET_SIZE:
        raise ValueError(f"Target body length {len(tb)} != {TARGET_SIZE}")
    segments = [
        (0x000, 0x015, "4881ece80000004889f0488b0f48894c2408488d15",
         "prologue (sub rsp,0xe8; deref &&Record; vt1 lea)"),
        (0x019, 0x038, "4889542410488d711848897424184889542420488d51704889542428488d15",
         "fat ptrs +0x00/+0x18/+0x70 and vt2 lea"),
        (0x03C, 0x050, "4889542430488d91840000004889542438488d15",
         "fat ptr +0x84 and vt3 lea"),
        (0x054, 0x076, "4889542440488db19900000048897424484889542450488d51304889542458488d15",
         "fat ptrs +0x99/+0x30 and vt4 lea"),
        (0x07A, 0x08B, "48895424604883c15048894c2468488d0d",
         "fat ptr +0x50 and vt5 lea"),
        (0x08F, 0x149,
         "48894c2470"
         "488d4c240848894c247848c784248000000001000000"
         "488d4c241848898c248800000048c784249000000001000000"
         "488d4c242848898c249800000048c78424a000000001000000"
         "488d4c243848898c24a800000048c78424b000000001000000"
         "488d4c244848898c24b800000048c78424c000000001000000"
         "488d4c245848898c24c800000048c78424d000000001000000"
         "488d4c246848898c24d800000048c78424e000000001000000"
         "488d7424784889c7e8",
         "7 singleton slice headers [rsp+0x78..+0xe8] and direct call opcode"),
        (0x14D, 0x155, "4881c4e8000000c3",
         "epilogue (add rsp,0xe8; ret)"),
    ]
    for lo, hi, want_hex, label in segments:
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

    check_vtable_metadata(data, secs, OWNER_VTABLE_VA, 8, 8)
    for _lbl, vt_va, sz, al in VTABLE_SPECS:
        check_vtable_metadata(data, secs, vt_va, sz, al)

    direct_e8 = find_rel32_sites(data, secs, TARGET_VA, b"\xe8")
    tail_e9 = find_rel32_sites(data, secs, TARGET_VA, b"\xe9")
    rela_refs = find_rela_dyn_refs(data, secs, TARGET_VA)
    vtable_leas = find_rip_lea_refs(data, secs, OWNER_VTABLE_VA)
    if direct_e8 or tail_e9 or rela_refs != [OWNER_VTABLE_SLOT_VA] or vtable_leas != [OWNER_VTABLE_REF_SITE]:
        raise ValueError(
            f"Unexpected provenance: e8={direct_e8}, e9={tail_e9}, "
            f"rela={[hex(x) for x in rela_refs]}, vtable_leas={[hex(x) for x in vtable_leas]}"
        )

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

    callee_hits = [(i, f) for i, f in enumerate(fdes) if f["start"] == CALLEE_VA]
    if len(callee_hits) != 1 or callee_hits[0][0] != CALLEE_FDE_IDX or callee_hits[0][1]["end"] != CALLEE_END:
        raise ValueError(f"Unexpected callee FDE: {callee_hits}")
    vref_hits = [(i, f) for i, f in enumerate(fdes) if f["start"] == OWNER_VTABLE_REF_FDE_VA]
    if len(vref_hits) != 1 or vref_hits[0][0] != OWNER_VTABLE_REF_FDE_IDX or vref_hits[0][1]["end"] != OWNER_VTABLE_REF_FDE_END:
        raise ValueError(f"Unexpected vtable-ref FDE: {vref_hits}")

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
        "work_item": "RE-001-i3923-abci-root-tuple7-dispatch-3b84b90",
        "issue": "#3923",
        "related_issues": ["#3914"],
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
            "owner_vtable_va": f"0x{OWNER_VTABLE_VA:x}",
            "owner_vtable_slot_va": f"0x{OWNER_VTABLE_SLOT_VA:x}",
            "owner_vtable_text_refs": [f"0x{x:x}" for x in vtable_leas],
            "owner_vtable_ref_fde": {
                "fde_index": OWNER_VTABLE_REF_FDE_IDX,
                "va_start": f"0x{OWNER_VTABLE_REF_FDE_VA:x}",
                "va_end": f"0x{OWNER_VTABLE_REF_FDE_END:x}",
                "bytes": OWNER_VTABLE_REF_FDE_END - OWNER_VTABLE_REF_FDE_VA,
            },
            "direct_call_count": len(direct_e8),
            "tail_call_count": len(tail_e9),
        },
        "vtable_witnesses": {
            lbl: {"va": f"0x{va:x}", "size": sz, "align": al}
            for lbl, va, sz, al in VTABLE_SPECS
        },
        "callee_witness": {
            "va_start": f"0x{CALLEE_VA:x}",
            "va_end": f"0x{CALLEE_END:x}",
            "bytes": CALLEE_END - CALLEE_VA,
            "fde_index": CALLEE_FDE_IDX,
            "registered_window_id": "node115-fp-elf-root-group-41ae3e0",
        },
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
        "registered_in_byte_windows": True,
        "notes": (
            "Exact 341/341 B extent and 317/317 non-relocation byte match (318/341 = 93.26% raw-equal, "
            "relocation_qualified=True) across all six 4-byte RIP-relative relocation slots "
            "(5 .data.rel.ro vtables 0x6488430, 0x648cbb0, 0x6488548, 0x648cbd8, 0x648cc00 + "
            "1 direct E8 call to registered 0x41ae3e0 node115-fp-elf-root-group-41ae3e0). "
            "Uses #![forbid(unsafe_code)] and zero external crates; compiled bytes are stored as "
            "plain UTF-8 hex (body.hex). The window "
            "is registered as node115-abci-boxed-seven-3b84b90 by another packet."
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
    check_vtable_metadata(data, secs, OWNER_VTABLE_VA, 8, 8)
    for _lbl, vt_va, sz, al in VTABLE_SPECS:
        check_vtable_metadata(data, secs, vt_va, sz, al)

    direct_e8 = find_rel32_sites(data, secs, TARGET_VA, b"\xe8")
    tail_e9 = find_rel32_sites(data, secs, TARGET_VA, b"\xe9")
    rela_refs = find_rela_dyn_refs(data, secs, TARGET_VA)
    vtable_leas = find_rip_lea_refs(data, secs, OWNER_VTABLE_VA)
    if direct_e8 or tail_e9 or rela_refs != [OWNER_VTABLE_SLOT_VA] or vtable_leas != [OWNER_VTABLE_REF_SITE]:
        raise ValueError(
            f"Provenance mismatch: e8={direct_e8}, e9={tail_e9}, "
            f"rela={[hex(x) for x in rela_refs]}, vtable_leas={[hex(x) for x in vtable_leas]}"
        )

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

    callee_hits = [(i, f) for i, f in enumerate(fdes) if f["start"] == CALLEE_VA]
    if len(callee_hits) != 1 or callee_hits[0][0] != CALLEE_FDE_IDX or callee_hits[0][1]["end"] != CALLEE_END:
        raise ValueError(f"Callee FDE mismatch: {callee_hits}")
    vref_hits = [(i, f) for i, f in enumerate(fdes) if f["start"] == OWNER_VTABLE_REF_FDE_VA]
    if len(vref_hits) != 1 or vref_hits[0][0] != OWNER_VTABLE_REF_FDE_IDX or vref_hits[0][1]["end"] != OWNER_VTABLE_REF_FDE_END:
        raise ValueError(f"Vtable-ref FDE mismatch: {vref_hits}")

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
    if not res["relocation_qualified"] or res["non_relocation_bytes"] != 317 or res["equal_non_relocation_bytes"] != 317:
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
            ("prologue_sub_rsp_0xe8", 0x03, 0x01, "target"),
            ("vtable1_0x6488430_disp", 0x15, 0x01, "target"),
            ("vtable2_0x648cbb0_disp", 0x38, 0x01, "target"),
            ("vtable3_0x6488548_disp", 0x50, 0x01, "target"),
            ("field_offset_0x99", 0x5C, 0x01, "target"),
            ("callee_0x41ae3e0_disp", 0x149, 0x01, "target"),
            ("compiled_slice_len_1", 0xA6, 0x01, "source"),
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
            f"6/6 external witnesses [5 .data.rel.ro vtables + call 0x{CALLEE_VA:x}], "
            f"owner vtable 0x{OWNER_VTABLE_VA:x} ref 0x{OWNER_VTABLE_REF_SITE:x} in FDE {OWNER_VTABLE_REF_FDE_IDX})"
        )
        if controls:
            print(f"OK: {len(rejected)}/7 single-byte tamper controls rejected:")
            for name, msg in rejected:
                print(f"  - {name}: {msg}")
    return res, len(vtable_leas), len(rejected)


EXPECTED_OFFLINE_LOG_EXACT = ['$ cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-001-i3923-abci-root-tuple7-dispatch-3b84b90/harness/Cargo.toml', '', 'running 5 tests', 'test tests::dispatch_record_visits_all_seven_singleton_slices ... ok', 'test tests::record_field_offsets_match_observed_displacements ... ok', 'test tests::slice_array_footprint_matches_stack_frame_slice_slots ... ok', 'test tests::trait_object_kinds_are_distinct_across_five_vtable_types ... ok', 'test tests::vtable_sizes_and_alignments_match_rodata_metadata ... ok', '', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '$ python3 -B research/work-items/RE-001-i3923-abci-root-tuple7-dispatch-3b84b90/verify.py --check --controls --rebuild', 'OK: 0x3b84b90..0x3b84ce5 (341 B) verified against a6e2897cd051... (raw_equal=318/341, non_reloc=317/317, relocation_qualified=True, 6/6 external witnesses [5 .data.rel.ro vtables + call 0x41ae3e0], owner vtable 0x648ccc8 ref 0x44e781e in FDE 82159)', 'OK: 7/7 single-byte tamper controls rejected:', '  - prologue_sub_rsp_0xe8: Byte mismatch in prologue (sub rsp,0xe8; deref &&Record; vt1 lea) at +0x0..+0x15', '  - vtable1_0x6488430_disp: Witness disp at +0x15 (insn +0x12, .data.rel.ro vtable 0x6488430 (size=24, align=8; fields +0x00, +0x18)) resolved to 0x648842f, expected 0x6488430', '  - vtable2_0x648cbb0_disp: Witness disp at +0x38 (insn +0x35, .data.rel.ro vtable 0x648cbb0 (size=20, align=1; field +0x70)) resolved to 0x648cbb1, expected 0x648cbb0', '  - vtable3_0x6488548_disp: Witness disp at +0x50 (insn +0x4d, .data.rel.ro vtable 0x6488548 (size=21, align=1; fields +0x84, +0x99)) resolved to 0x6488549, expected 0x6488548', '  - field_offset_0x99: Byte mismatch in fat ptrs +0x99/+0x30 and vt4 lea at +0x54..+0x76', '  - callee_0x41ae3e0_disp: Witness disp at +0x149 (insn +0x148, direct call 0x41ae3e0 (node115-fp-elf-root-group-41ae3e0, 7-tuple root group)) resolved to 0x41ae3df, expected 0x41ae3e0', '  - compiled_slice_len_1: relocation_qualified dropped to False (equal_non_reloc=316/317)']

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
