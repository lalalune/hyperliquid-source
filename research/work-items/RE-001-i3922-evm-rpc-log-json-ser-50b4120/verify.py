#!/usr/bin/env python3
"""RE-001 (#3922 / #3917 / #3918 / #3929): node #115 FDE 0x50b4120..0x50b423b
(283 B) static binary witness and clean-room rustc 1.95.0 reconstruction of the
evm-rpc JSON (`serde_json`) flattened EVM log map serializer (`"topics"` + `"data"`).

Static ELF analysis only: the captured node #115 binary is never executed.
Compiled bytes are stored as plain UTF-8 hex (`body.hex`) so patches remain
100% text-only. Comparison result: exact 283/283 B extent, 243/243 non-relocation
bytes equal (`relocation_qualified = True`, `non_relocation_difference_offsets = []`)
across all ten 4-byte RIP-relative relocation slots. Does not edit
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
WORK_ITEM = "RE-001-i3922-evm-rpc-log-json-ser-50b4120"
CRATE = "evm_rpc_log_json_ser_50b4120"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_VA = 0x50B4120
TARGET_END = 0x50B423B
TARGET_SIZE = TARGET_END - TARGET_VA  # 283 B
TARGET_FDE_IDX = 99347
TARGET_FDE_VA = 0xF4EA3C
TARGET_CIE_VA = 0xCA6ED8
NON_RELOC_BYTES = 243

CALLER_SITES = [0x5084770, 0x50847D5]
CALLER_FDE = (98931, 0x5084680, 0x5084937, "node115-deps-wave-alloy-serde-5084680")

PANIC_GOT_VA = 0x64DF730
PANIC_LOC_VA = 0x64A1ED0
PANIC_LOC_EXPECTED = (
    b"/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs",
    678,
    42,
)

RODATA_LITERALS = {
    0x93E634: b"topics",
    0x45A158: b"data",
    0x91C251: b"internal error: entered unreachable code",
}

GOT_ENTRIES = {
    PANIC_GOT_VA: 0x1680E60,
}

CALLEE_SPECS = [
    ("serialize_header_flat", 0x5083220, 0x5083384, 98921, "node115-dcopy-5083220"),
    ("serialize_topics_entry", 0x5074410, 0x5074698, 98793, "node115-w20-serde-json-b-5074410"),
    ("serialize_data_entry", 0x507A4C0, 0x507A648, 98846, "node115-evm-compact-block-507a4c0"),
    ("raw_vec_do_reserve_and_handle", 0x5963A10, 0x5963A9E, 115145, "node115-coll-w12-5963a10"),
    ("core_panicking_panic", 0x1680E60, 0x1680E72, 5396, "node115-std-1680e60"),
]

# insn offset, field offset, kind, kind name, resolved VA, role
EXPECTED_WITNESS_SLOTS = [
    (0x03C, 0x03D, 4, "R_X86_64_PLT32", 0x5083220, "direct call 0x5083220 (node115-dcopy-5083220, flattened header serializer)"),
    (0x04A, 0x04D, 2, "R_X86_64_PC32", 0x93E634, '.rodata 0x93e634 ("topics", len 6)'),
    (0x05C, 0x05D, 4, "R_X86_64_PLT32", 0x5074410, 'direct call 0x5074410 (node115-w20-serde-json-b-5074410, serialize "topics" entry)'),
    (0x06A, 0x06D, 2, "R_X86_64_PC32", 0x45A158, '.rodata 0x45a158 ("data", len 4)'),
    (0x07C, 0x07D, 4, "R_X86_64_PLT32", 0x507A4C0, 'direct call 0x507a4c0 (node115-evm-compact-block-507a4c0, serialize "data" entry)'),
    (0x0D3, 0x0D4, 4, "R_X86_64_PLT32", 0x5963A10, 'direct call 0x5963a10 (node115-coll-w12-5963a10, RawVecInner::do_reserve_and_handle for "{")'),
    (0x0E4, 0x0E7, 2, "R_X86_64_PC32", 0x91C251, '.rodata 0x91c251 ("internal error: entered unreachable code", len 40)'),
    (0x0EB, 0x0EE, 2, "R_X86_64_PC32", PANIC_LOC_VA, ".data.rel.ro 0x64a1ed0 (Location z_vendor/serde_json/src/ser.rs:678:42)"),
    (0x0F7, 0x0F9, 9, "R_X86_64_GOTPCREL", PANIC_GOT_VA, "GOT 0x64df730 -> 0x1680e60 (node115-std-1680e60, core::panicking::panic)"),
    (0x110, 0x111, 4, "R_X86_64_PLT32", 0x5963A10, 'direct call 0x5963a10 (node115-coll-w12-5963a10, RawVecInner::do_reserve_and_handle for "}")'),
]

TARGET_SEGMENTS = [
    (0, 61, "41574156534883ec104889fb4c8b36498b46104939060f849e000000498b4e08c604017b48ffc04989461066c7042400014889742408488b334889e7e8", "segment_0"),
    (65, 77, "4885c0756a488b5b08488d35", "segment_1"),
    (81, 93, "4889e7ba060000004889d9e8", "segment_2"),
    (97, 109, "4885c0754a4883c318488d35", "segment_3"),
    (113, 125, "4889e7ba040000004889d9e8", "segment_4"),
    (129, 212, "803c2401745d807c2401007420488b442408488b18488b7310483933745e488b4308c604307d48ffc64889731031c04883c4105b415e415fc3ba01000000b90100000041b8010000004c89f74989f74889c6e8", "segment_5"),
    (216, 231, "4c89fe498b4610e938ffffff488d3d", "segment_6"),
    (235, 238, "488d15", "segment_7"),
    (242, 249, "be28000000ff15", "segment_8"),
    (253, 273, "ba01000000b90100000041b8010000004889dfe8", "segment_9"),
    (277, 283, "488b7310eb84", "segment_10"),
]

TOOLCHAIN = "rustc 1.95.0 (59807616e 2026-04-14)"
BUILD_COMMAND = [
    "cargo", "+1.95.0", "rustc", "--bin", CRATE,
    "--release", "--offline", "--locked", "--", "-Csave-temps",
]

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

    def read(section: str, va: int, n: int) -> bytes:
        s = secs[section]
        if not s["address"] <= va <= va + n <= s["address"] + s["size"]:
            raise ValueError(f"0x{va:x} is outside {section}")
        o = s["offset"] + (va - s["address"])
        return data[o:o + n]

    for got, want in GOT_ENTRIES.items():
        if rela.get(got) != (8, want):
            raise ValueError(f"Unexpected GOT entry at 0x{got:x}: {rela.get(got)}, expected 0x{want:x}")

    for va, want in RODATA_LITERALS.items():
        got = read(".rodata", va, len(want))
        if got != want:
            raise ValueError(f"Unexpected .rodata at 0x{va:x}: {got!r} != {want!r}")

    loc_raw = read(".data.rel.ro", PANIC_LOC_VA, 24)
    _ptr, flen, line, col = struct.unpack("<QQII", loc_raw)
    if rela.get(PANIC_LOC_VA, (None, None))[0] != 8:
        raise ValueError(f"Missing R_X86_64_RELATIVE relocation for Location at 0x{PANIC_LOC_VA:x}")
    fptr = rela[PANIC_LOC_VA][1]
    fname = read(".rodata", fptr, flen)
    if (fname, line, col) != PANIC_LOC_EXPECTED:
        raise ValueError(f"Unexpected Location at 0x{PANIC_LOC_VA:x}: {(fname, line, col)}")

    return {
        "rodata_literals": {f"0x{k:x}": v.decode("utf-8") for k, v in RODATA_LITERALS.items()},
        "got_entries": {f"0x{k:x}": f"0x{v:x}" for k, v in GOT_ENTRIES.items()},
        "panic_location": {
            "va": f"0x{PANIC_LOC_VA:x}",
            "file": fname.decode("utf-8"),
            "line": line,
            "column": col,
        },
    }


def check_provenance(data: bytes, secs: dict) -> dict:
    direct = find_rel32_sites(data, secs, TARGET_VA, b"\xe8")
    tail = find_rel32_sites(data, secs, TARGET_VA, b"\xe9")
    rela_refs = find_rela_dyn_refs(data, secs, TARGET_VA)
    if direct != CALLER_SITES or tail or rela_refs:
        raise ValueError(f"Unexpected provenance: e8={direct}, e9={tail}, rela={rela_refs}")

    _, fdes, _ = fde_extents(data)
    by_start = {f["start"]: (i, f) for i, f in enumerate(fdes)}
    idx, fde = by_start.get(TARGET_VA, (None, {}))
    got = (idx, fde.get("end"), fde.get("fde"), fde.get("cie"), fde.get("lsda"))
    if got != (TARGET_FDE_IDX, TARGET_END, TARGET_FDE_VA, TARGET_CIE_VA, None):
        raise ValueError(f"Unexpected target FDE: {got}")

    def fde_record(label: str, start: int, end: int, want_idx: int, reg_id: str) -> dict:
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
    if not all(cstart <= site < cend for site in direct):
        raise ValueError("Call site is outside the recorded caller")
    return {
        "direct_call_count": len(direct),
        "direct_call_sites": [f"0x{x:x}" for x in direct],
        "tail_call_count": len(tail),
        "rela_dyn_refs": [f"0x{x:x}" for x in rela_refs],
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
                hits.extend(parse_obj_func(obj, "18serialize_log_json"))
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
        "related_issues": ["#3917", "#3918", "#3929"],
        "component": "evm-rpc",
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
            "sources": ["harness/src/main.rs"],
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
            "Zero-dependency #![forbid(unsafe_code)] rustc 1.95.0 ThinLTO reconstruction "
            "using standard opt-level = 3, lto = 'thin', codegen-units = 16 with no special "
            "compiler flags. All 10/10 relocation slots and all 5 registered callees are verified."
        ),
    }
    (HERE / "evidence.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print(
        f"Generated body.hex ({len(sb)} B) and evidence.json; "
        f"raw={res['raw_equal_bytes']}/{res['bytes']}, "
        f"non_reloc={res['equal_non_relocation_bytes']}/{res['non_relocation_bytes']}, "
        f"relocation_qualified={res['relocation_qualified']}"
    )


MUTATIONS = [
    ("open_brace_0x7b", 0x23, 0x01, "target"),
    ("compound_init_0x100", 0x30, 0x01, "target"),
    ("topics_len_6", 0x55, 0x01, "target"),
    ("data_offset_0x18", 0x69, 0x08, "target"),
    ("close_brace_0x7d", 0xA6, 0x01, "target"),
    ("header_call_disp", 0x3D, 0x01, "target"),
    ("topics_key_disp", 0x4D, 0x01, "target"),
    ("panic_got_disp", 0xF9, 0x01, "target"),
    ("compiled_open_brace", 0x23, 0x01, "source"),
]


def check_manifest() -> int:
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
    if sha((HERE / "harness/src/main.rs").read_bytes()) != compiled["main_sha256"]:
        raise ValueError("harness/src/main.rs SHA-256 does not match evidence.json")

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
            f"{len(provenance['direct_call_sites'])} direct callers)"
        )
        if rebuild:
            print("OK: offline rebuild reproduced body.hex and all relocations bit-for-bit")
        if controls:
            print(f"OK: {len(rejected)}/{len(MUTATIONS)} single-byte tamper controls rejected:")
            for name, msg in rejected:
                print(f"  - {name}: {msg}")
    return res, len(provenance["direct_call_sites"]), len(rejected)


EXPECTED_OFFLINE_LOG_EXACT = ['# Offline verification log for RE-001-i3922-evm-rpc-log-json-ser-50b4120', '# Base: origin/main 8b933abf | Toolchain: rustc 1.95.0 (59807616e 2026-04-14)', '   Compiling evm_rpc_log_json_ser_50b4120 v0.1.0 (/tmp/neon_798b_repo/research/work-items/RE-001-i3922-evm-rpc-log-json-ser-50b4120/harness)', '    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.41s', '     Running unittests src/main.rs (/tmp/neon_798b_ct/debug/deps/evm_rpc_log_json_ser_50b4120-a4273a7c700c61aa)', '', 'running 5 tests', 'test tests::end_map_empty_state_skips_closing_brace ... ok', 'test tests::end_map_raw_value_panics_unreachable - should panic ... ok', 'test tests::end_map_rest_state_appends_closing_brace ... ok', 'test tests::layout_and_field_offsets_match_binary ... ok', 'test tests::serialize_log_json_emits_braces_in_non_empty_state ... ok', '', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '', '$ python3 -B research/work-items/RE-001-i3922-evm-rpc-log-json-ser-50b4120/verify.py --check --controls --rebuild', 'OK: 0x50b4120..0x50b423b (283 B) verified against a6e2897cd051... (raw_equal=245/283, non_reloc=243/243, relocation_qualified=True, 10/10 external witnesses, 2 direct callers)', 'OK: offline rebuild reproduced body.hex and all relocations bit-for-bit', 'OK: 9/9 single-byte tamper controls rejected:', '  - open_brace_0x7b: Byte mismatch in segment_0 at +0x0..+0x3d', '  - compound_init_0x100: Byte mismatch in segment_0 at +0x0..+0x3d', '  - topics_len_6: Byte mismatch in segment_2 at +0x51..+0x5d', '  - data_offset_0x18: Byte mismatch in segment_3 at +0x61..+0x6d', '  - close_brace_0x7d: Byte mismatch in segment_5 at +0x81..+0xd4', '  - header_call_disp: Witness disp at +0x3d (insn +0x3c, direct call 0x5083220 (node115-dcopy-5083220, flattened header serializer)) resolved to 0x508321f, expected 0x5083220', '  - topics_key_disp: Witness disp at +0x4d (insn +0x4a, .rodata 0x93e634 ("topics", len 6)) resolved to 0x93e633, expected 0x93e634', '  - panic_got_disp: Witness disp at +0xf9 (insn +0xf7, GOT 0x64df730 -> 0x1680e60 (node115-std-1680e60, core::panicking::panic)) resolved to 0x64df72f, expected 0x64df730', '  - compiled_open_brace: relocation_qualified=False (equal_non_reloc=242/243)']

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
