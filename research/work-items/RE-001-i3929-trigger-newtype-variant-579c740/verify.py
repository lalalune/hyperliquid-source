#!/usr/bin/env python3
"""RE-001 (#3929 / #3923 / #3924 / #3912 / #3906): node #115 FDE 0x579c740..0x579c8f3
(435 B) static binary witness and clean-room rustc 1.95.0 reconstruction of the
trigger-order `#[serde(try_from = "TriggerRaw")]` newtype-variant deserializer.

Static ELF analysis only: the captured node #115 binary is never executed.
Compiled bytes are stored as plain UTF-8 hex (`body.hex`) so patches remain
100% text-only. Comparison result: exact 435/435 B extent, 399/399 non-relocation
bytes equal (`relocation_qualified = True`, `non_relocation_difference_offsets = []`)
across all nine 4-byte RIP-relative relocation slots. Does not edit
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
TARGET_VA = 91866944
TARGET_END = 91867379
TARGET_SIZE = TARGET_END - TARGET_VA  # 435 B
TARGET_FDE_IDX = 109090
TARGET_FDE_VA = 16312924
TARGET_CIE_VA = 0xCA6ED8

PARSE_PX_GOT_VA = 0x64E4D00
PARSE_PX_TARGET_VA = 0x3BE4BA0
UNEXP_FMT_GOT_VA = 0x64DFED0
UNEXP_FMT_TARGET_VA = 0x5C4F380
NEWTYPE_STR_SLOT_VA = 105574960
NEWTYPE_STR_VA = 9640909
EXPECTED_VTABLE_VA = 105562688
FMT_TEMPLATE_VA = 0x44F07A
FMT_TEMPLATE_BYTES = b"\x0einvalid type: \xc0\x0b, expected \xc0\x00"

CALLER_SITES = [90810204]
CALLER_FDE_SPECS = [(108703, 90809680, 90810855, 'node115-deps-wave-operations-569a550')]

CALLEE_SPECS = [('deserialize_trigger_raw', 91164304, 91168543, 108825, 'node115-deps-wave-operations-56f0e90'), ('parse_px', 62802848, 62804011, 66402, 'node115-orderbook-sz-text-3be4ba0'), ('rmp_custom_l1err', 76094704, 76094922, 91442, 'node115-dcopy-4891cf0'), ('unexpected_display_fmt', 96793472, 96794177, 121355, 'node115-w3-thinlto-vendored-crates-5c4f380'), ('expected_display_fmt', 91910000, 91910016, 109156, 'node115-upper-twin-57a6f70'), ('rmp_custom_args', 76096144, 76096298, 91447, 'node115-ser-w14-4892290')]

EXPECTED_WITNESS_SLOTS = [(33, 34, 4, 'R_X86_64_PLT32', 91164304, 'direct call 0x56f0e90 (node115-deps-wave-operations-56f0e90, TriggerRaw::deserialize)'), (113, 115, 9, 'R_X86_64_GOTPCREL', 105794816, 'GOT 0x64e4d00 -> 0x3be4ba0 (node115-orderbook-sz-text-3be4ba0, parse_px)'), (321, 322, 4, 'R_X86_64_PLT32', 76094704, 'direct call 0x4891cf0 (node115-dcopy-4891cf0, RmpError::custom::<L1Error>)'), (339, 342, 2, 'R_X86_64_PC32', 105574960, '.data.rel.ro 0x64af230 -> .rodata 0x931bcd (&"newtype variant", len 15)'), (351, 354, 2, 'R_X86_64_PC32', 105562688, '.data.rel.ro 0x64ac240 (&str as Expected vtable, size 16, align 8)'), (376, 379, 9, 'R_X86_64_GOTPCREL', 105774800, 'GOT 0x64dfed0 -> 0x5c4f380 (node115-w3-thinlto-vendored-crates-5c4f380, Unexpected::fmt)'), (398, 401, 2, 'R_X86_64_PC32', 91910000, 'dso_local 0x57a6f70 (node115-upper-twin-57a6f70, <&dyn Expected as Display>::fmt)'), (410, 413, 2, 'R_X86_64_PC32', 4518010, '.rodata 0x44f07a (compact fmt::Arguments template "invalid type: {}, expected {}")'), (425, 426, 4, 'R_X86_64_PLT32', 76096144, 'direct call 0x4892290 (node115-ser-w14-4892290, RmpError::custom::<fmt::Arguments>)')]

TARGET_SEGMENTS = [(0, 34, '5541574156534881ec280100004889fb803e160f84320100004c8d7424084c89f7e8', 'segment_0'), (38, 115, '837c2408017513410f104608410f104e180f114b100f1103eb570fb66c2428440fb67c2429410f1046080f29842410010000498b46184889842420010000488d7c2430488db42410010000ff15', 'segment_1'), (119, 322, '0fb74424303da20100007525488b4424384889430840886b1044887b11c603094889d84881c4280100005b415e415f5dc30fb74c243666898c24a60000008b4c2432898c24a2000000488b4c24380fb75424400f104424420f118424b20000000f104424520f118424c20000000f104424620f118424d20000000f104424720f118424e20000000f108424820000000f118424f20000000f108424900000000f1184240001000066898424a000000048898c24a800000066899424b0000000488db424a00000004889dfe8', 'segment_2'), (326, 342, 'e94cffffffc68424a00000000d488d05', 'segment_3'), (346, 354, '4889442408488d05', 'segment_4'), (358, 379, '4889442410488d8424a00000004889442430488b05', 'segment_5'), (383, 401, '4889442438488d4424084889442440488d05', 'segment_6'), (405, 413, '4889442448488d35', 'segment_7'), (417, 426, '488d5424304889dfe8', 'segment_8'), (430, 435, 'e9e4feffff', 'segment_9')]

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


def check_data_and_got_witnesses(data: bytes, secs: dict) -> dict:
    rela = secs[".rela.dyn"]
    seen = {}
    for o in range(rela["offset"], rela["offset"] + rela["size"], 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, o)
        if r_offset in (PARSE_PX_GOT_VA, UNEXP_FMT_GOT_VA, NEWTYPE_STR_SLOT_VA):
            seen[r_offset] = (r_info & 0xFFFFFFFF, r_addend)
    if seen.get(PARSE_PX_GOT_VA) != (8, PARSE_PX_TARGET_VA):
        raise ValueError(f"Unexpected parse_px GOT entry: {seen.get(PARSE_PX_GOT_VA)}")
    if seen.get(UNEXP_FMT_GOT_VA) != (8, UNEXP_FMT_TARGET_VA):
        raise ValueError(f"Unexpected Unexpected::fmt GOT entry: {seen.get(UNEXP_FMT_GOT_VA)}")
    if seen.get(NEWTYPE_STR_SLOT_VA) != (8, NEWTYPE_STR_VA):
        raise ValueError(f"Unexpected newtype_variant &str slot: {seen.get(NEWTYPE_STR_SLOT_VA)}")

    drr = secs[".data.rel.ro"]
    ns_off = drr["offset"] + (NEWTYPE_STR_SLOT_VA - drr["address"])
    _ptr, nslen = struct.unpack_from("<QQ", data, ns_off)
    if nslen != 15:
        raise ValueError(f"Unexpected expected string length: {nslen}")
    vt_off = drr["offset"] + (EXPECTED_VTABLE_VA - drr["address"])
    _drop, vsize, valign = struct.unpack_from("<QQQ", data, vt_off)
    if (vsize, valign) != (16, 8):
        raise ValueError(f"Unexpected &str as Expected vtable layout: size={vsize}, align={valign}")

    ro = secs[".rodata"]
    s_off = ro["offset"] + (NEWTYPE_STR_VA - ro["address"])
    exp_str = data[s_off:s_off + nslen].decode("ascii")
    if exp_str != "newtype variant":
        raise ValueError(f"Unexpected expected string: {exp_str!r}")
    t_off = ro["offset"] + (FMT_TEMPLATE_VA - ro["address"])
    tmpl = data[t_off:t_off + len(FMT_TEMPLATE_BYTES)]
    if tmpl != FMT_TEMPLATE_BYTES:
        raise ValueError(f"Unexpected format template bytes: {tmpl!r}")

    return {
        "expected_str_slot_va": f"0x{NEWTYPE_STR_SLOT_VA:x}",
        "expected_str_va": f"0x{NEWTYPE_STR_VA:x}",
        "expected_str": exp_str,
        "expected_vtable_va": f"0x{EXPECTED_VTABLE_VA:x}",
        "expected_vtable_size": vsize,
        "expected_vtable_align": valign,
        "fmt_template_va": f"0x{FMT_TEMPLATE_VA:x}",
        "fmt_template_hex": tmpl.hex(),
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
            "--lib", "--release", "--offline", "--locked",
            "--", "-Csave-temps",
        ]
        subprocess.run(cmd, cwd=harness_dir, env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        hits = []
        for obj in sorted((Path(td) / "release/deps").glob("trigger_newtype_variant_579c740-*.rcgu.o")):
            if ".no-opt." in obj.name:
                continue
            hits.extend(parse_obj_func(obj, "target_newtype_variant"))
        if len(hits) != 1:
            raise ValueError(f"Expected 1 compiled target_newtype_variant symbol, found {len(hits)}")
        if hits[0]["has_lsda"]:
            raise ValueError("Expected LSDA = None on reconstructed target_newtype_variant")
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
    data_wit = check_data_and_got_witnesses(data, secs)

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
        "work_item": "RE-001-i3929-trigger-newtype-variant-579c740",
        "issue": "#3929",
        "related_issues": ["#3923", "#3924", "#3912", "#3906"],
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
            "direct_call_sites": [f"0x{x:x}" for x in direct_e8],
            "tail_call_count": len(tail_e9),
            "rela_dyn_ref_count": len(rela_refs),
            "caller_fdes": caller_fdes_meta,
        },
        "data_witnesses": data_wit,
        "callee_witnesses": callees_meta,
        "external_witnesses": witnesses,
        "compiled": {
            "toolchain": TOOLCHAIN,
            "sources": ["harness/ext/src/lib.rs", "harness/src/lib.rs"],
            "ext_lib_sha256": sha((HERE / "harness/ext/src/lib.rs").read_bytes()),
            "lib_sha256": sha((HERE / "harness/src/lib.rs").read_bytes()),
            "body_path": "body.hex",
            "body_encoding": "hex",
            "body_sha256": sha(sb),
            "symbol": built["symbol"],
            "bytes": len(sb),
            "has_lsda": built["has_lsda"],
            "build_command": [
                "cargo", "+1.95.0", "rustc", "--lib",
                "--release", "--offline", "--locked", "--", "-Csave-temps",
            ],
            "relocations": built["relocations"],
        },
        "comparison": res,
        "relocation_qualified": bool(res["relocation_qualified"]),
        "registered_in_byte_windows": True,
        "notes": (
            f"Exact 435/435 B extent and 399/399 non-relocation byte match "
            f"({res['raw_equal_bytes']}/{res['bytes']} raw-equal, relocation_qualified=True) "
            "across all nine 4-byte RIP-relative relocation slots. Uses #![forbid(unsafe_code)] "
            "and zero external crates; compiled bytes are stored as plain UTF-8 hex (body.hex). "
            "This packet registered no window itself. The registry has the function as node115-orderbook-trigger-newtype-579c740."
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
    if sha((HERE / "harness/ext/src/lib.rs").read_bytes()) != doc["compiled"]["ext_lib_sha256"]:
        raise ValueError("harness/ext/src/lib.rs SHA-256 does not match evidence.json")
    if sha((HERE / "harness/src/lib.rs").read_bytes()) != doc["compiled"]["lib_sha256"]:
        raise ValueError("harness/src/lib.rs SHA-256 does not match evidence.json")

    bin_path = resolve_target_binary()
    data = bin_path.read_bytes()
    if sha(data) != TARGET_SHA256:
        raise ValueError(f"Target binary SHA-256 mismatch: {sha(data)}")

    secs = {s["name"]: s for s in sections(data)}
    check_data_and_got_witnesses(data, secs)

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
        raise ValueError(f"evidence.json fde_va mismatch")
    if doc["target"].get("cie_va") != f"0x{TARGET_CIE_VA:x}":
        raise ValueError(f"evidence.json cie_va mismatch")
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
    if not res["relocation_qualified"] or res["non_relocation_bytes"] != 399 or res["equal_non_relocation_bytes"] != 399:
        raise ValueError(f"Comparison mismatch: {res}")

    if rebuild:
        built = rebuild_object()
        if built["body"] != sb:
            raise ValueError("Offline cargo +1.95.0 rebuild did not reproduce body.hex bit-for-bit")
        if built["relocations"] != relocs:
            raise ValueError(f"Rebuilt relocations mismatch: {built['relocations']} != {relocs}")

    rejected = []
    if controls:
        mutations = [
            ("option_none_discriminant_0x16", 0x12, 0x01, "target"),
            ("ok_niche_tag_0x09", 0x96, 0x01, "target"),
            ("l1_ok_tag_0x1a2", 0x7D, 0x01, "target"),
            ("parse_px_got_disp", 0x74, 0x01, "target"),
            ("custom_l1err_call_disp", 0x143, 0x01, "target"),
            ("unexpected_unit_variant_0x0d", 0x152, 0x01, "target"),
            ("compiled_string_slot_disp", 0x54, 0x01, "source"),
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
            f"9/9 external witnesses, {len(direct_e8)} direct caller)"
        )
        if controls:
            print(f"OK: {len(rejected)}/7 single-byte tamper controls rejected:")
            for name, msg in rejected:
                print(f"  - {name}: {msg}")
    return res, len(direct_e8), len(rejected)


EXPECTED_OFFLINE_LOG_EXACT = ['$ cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-001-i3929-trigger-newtype-variant-579c740/harness/Cargo.toml', '', 'running 5 tests', 'test tests::layout_invariants_match_node115 ... ok', 'test tests::some_bad_px_maps_l1_error ... ok', 'test tests::some_ok_parses_trigger_order ... ok', 'test tests::some_raw_err_propagates ... ok', 'test tests::none_reports_invalid_type_newtype_variant ... ok', '', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '   Compiling ext v0.1.0 (/tmp/neon_779/hl_repo/research/work-items/RE-001-i3929-trigger-newtype-variant-579c740/harness/ext)', '   Compiling trigger_newtype_variant_579c740 v0.1.0 (/tmp/neon_779/hl_repo/research/work-items/RE-001-i3929-trigger-newtype-variant-579c740/harness)', '    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.59s', '     Running unittests src/lib.rs (/tmp/neon_779/stage_td_779b/debug/deps/trigger_newtype_variant_579c740-b05faf8a688cd77a)', '   Doc-tests trigger_newtype_variant_579c740', '', '$ python3 -B research/work-items/RE-001-i3929-trigger-newtype-variant-579c740/verify.py --check --controls --rebuild', 'OK: 0x579c740..0x579c8f3 (435 B) verified against a6e2897cd051... (raw_equal=405/435, non_reloc=399/399, relocation_qualified=True, 9/9 external witnesses, 1 direct caller)', 'OK: 7/7 single-byte tamper controls rejected:', '  - option_none_discriminant_0x16: Byte mismatch in segment_0 at +0x0..+0x22', '  - ok_niche_tag_0x09: Byte mismatch in segment_2 at +0x77..+0x142', '  - l1_ok_tag_0x1a2: Byte mismatch in segment_2 at +0x77..+0x142', '  - parse_px_got_disp: Witness disp at +0x73 (insn +0x71, GOT 0x64e4d00 -> 0x3be4ba0 (node115-orderbook-sz-text-3be4ba0, parse_px)) resolved to 0x64e4c00, expected 0x64e4d00', '  - custom_l1err_call_disp: Witness disp at +0x142 (insn +0x141, direct call 0x4891cf0 (node115-dcopy-4891cf0, RmpError::custom::<L1Error>)) resolved to 0x4891df0, expected 0x4891cf0', '  - unexpected_unit_variant_0x0d: Byte mismatch in segment_3 at +0x146..+0x156', '  - compiled_string_slot_disp: relocation_qualified dropped to False (equal_non_reloc=398/399)']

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
