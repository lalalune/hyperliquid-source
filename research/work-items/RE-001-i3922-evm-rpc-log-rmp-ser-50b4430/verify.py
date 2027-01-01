#!/usr/bin/env python3
"""RE-001 (#3922 / #3917 / #3918 / #3929): node #115 FDE 0x50b4430..0x50b45eb
(443 B) static binary witness and clean-room rustc 1.95.0 reconstruction of the
evm-rpc MessagePack (`rmp_serde`) EVM log struct serializer (`"address"` + `"data"`).

Static ELF analysis only: the captured node #115 binary is never executed.
Compiled bytes are stored as plain UTF-8 hex (`body.hex`) so patches remain
100% text-only. Comparison result: exact 443/443 B extent, 407/407 non-relocation
bytes equal (`relocation_qualified = True`, `non_relocation_difference_offsets = []`)
across all nine 4-byte RIP-relative relocation slots (7 direct E8 calls across 6
registered callees + 2 `.rodata` key literals `"address"` and `"data"`). Does not
edit research/byte-windows.json or any pinned repository file.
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
TARGET_VA = 0x50B4430
TARGET_END = 0x50B45EB
TARGET_SIZE = TARGET_END - TARGET_VA  # 443 B
TARGET_FDE_IDX = 99349
TARGET_FDE_VA = 0xF4EABC
TARGET_CIE_VA = 0xCA6ED8

CALLER_SITES = [0x52DA9D3, 0x52DAAE0, 0x52DABA0]
CALLER_FDE_SPECS = [
    (103294, 0x52DA7F0, 0x52DAC5A, "node115-deps-wave-alloy-serde-52da7f0"),
]

CALLEE_SPECS = [
    ("write_array_len", 0x57CEBA0, 0x57CEE7F, 109686, "node115-rmp-encode-57ceba0"),
    ("write_str", 0x57CF860, 0x57CFD11, 109692, "node115-rmp-encode-57cf860"),
    ("serialize_address", 0x4E2E850, 0x4E2EB5C, 95732, "node115-evm-blockw-4e2e850"),
    ("serialize_log_data", 0x5AE4880, 0x5AE499B, 118443, "node115-i3917-logdata-5ae4880"),
    ("raw_vec_finish_grow", 0x5963650, 0x5963739, 115140, "node115-coll-w12-5963650"),
    ("raw_vec_do_reserve_and_handle", 0x5963A10, 0x5963A9E, 115145, "node115-coll-w12-5963a10"),
]

RODATA_LITERALS = [
    (0x91B3D8, b"address"),
    (0x45A158, b"data"),
]

EXPECTED_WITNESS_SLOTS = [
    (0x060, 0x061, 4, "R_X86_64_PLT32", 0x57CEBA0, "direct call 0x57ceba0 (node115-rmp-encode-57ceba0, write_array_len)"),
    (0x07D, 0x080, 2, "R_X86_64_PC32", 0x91B3D8, ".rodata 0x91b3d8 (\"address\", len 7)"),
    (0x08C, 0x08D, 4, "R_X86_64_PLT32", 0x57CF860, "direct call 0x57cf860 (node115-rmp-encode-57cf860, write_str \"address\")"),
    (0x0A0, 0x0A1, 4, "R_X86_64_PLT32", 0x4E2E850, "direct call 0x4e2e850 (node115-evm-blockw-4e2e850, serialize_address)"),
    (0x0BA, 0x0BD, 2, "R_X86_64_PC32", 0x45A158, ".rodata 0x45a158 (\"data\", len 4)"),
    (0x0C9, 0x0CA, 4, "R_X86_64_PLT32", 0x57CF860, "direct call 0x57cf860 (node115-rmp-encode-57cf860, write_str \"data\")"),
    (0x0DD, 0x0DE, 4, "R_X86_64_PLT32", 0x5AE4880, "direct call 0x5ae4880 (node115-i3917-logdata-5ae4880, serialize_log_data)"),
    (0x161, 0x162, 4, "R_X86_64_PLT32", 0x5963650, "direct call 0x5963650 (node115-coll-w12-5963650, RawVecInner::finish_grow)"),
    (0x1AC, 0x1AD, 4, "R_X86_64_PLT32", 0x5963A10, "direct call 0x5963a10 (node115-coll-w12-5963a10, RawVecInner::do_reserve_and_handle)"),
]

TARGET_SEGMENTS = [
    (0, 97, "554157415641554154534883ec184989d64989f74889fb48bd0000000000000080807a0b00742e4d8b264d8b2c24498b7424104939f50f84fc0000004939f50f8451010000498b442408c604308249ff442410eb1e4889e74c89f6ba02000000e8", "prologue, StructMode dispatch, fixmap 0x82 fast path, write_array_len E8 opcode"),
    (101, 128, "488b04244883f8020f85a30000004d8b2741807e0b01751a488d35", "write_array_len check, load &Address, StructMode::Map check, lea \"address\" opcode"),
    (132, 141, "ba070000004c89f7e8", "len 7 + write_str E8 opcode"),
    (145, 161, "4883f80275564889e74c89e64c89f2e8", "write_str check + serialize_address E8 opcode"),
    (165, 189, "4c8d65044c392424754c4d8b7f0841807e0b01751a488d35", "Ok(rbp+4) check, load &LogData, StructMode::Map check, lea \"data\" opcode"),
    (193, 202, "ba040000004c89f7e8", "len 4 + write_str E8 opcode"),
    (206, 222, "4883f80275194889e74c89fe4c89f2e8", "write_str check + serialize_log_data E8 opcode"),
    (226, 354, "4c39242475134c8923eb3948892c2448894424084889542410488b44241048894310488b0424488903488b44240848894308eb10488b4c240848892b4889430848894b104889d84883c4185b415c415d415e415f5dc3488d04364883f80941bd080000004c0f43e8498b5424084889e741b80100000041b9010000004c89e9e8", "Ok/Err propagation, epilogue, and try_reserve(1) -> finish_grow E8 opcode"),
    (358, 429, "803c2400740e48b9030000002600000031c0eba1488b44240849894424084d892c24498b7424104939f50f85affeffffba01000000b90100000041b8010000004c89e74c89eee8", "finish_grow BYTE [rsp]==0 check, OOM 0x2600000003 path, do_reserve_and_handle E8 opcode"),
    (433, 443, "498b742410e98afeffff", "reload len after reserve and jump back to 0x82 store"),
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


def check_rodata_literals(data: bytes, secs: dict) -> None:
    ro = secs[".rodata"]
    for va, want in RODATA_LITERALS:
        if not (ro["address"] <= va and va + len(want) <= ro["address"] + ro["size"]):
            raise ValueError(f".rodata 0x{va:x} outside section")
        off = ro["offset"] + (va - ro["address"])
        got = data[off:off + len(want)]
        if got != want:
            raise ValueError(f".rodata 0x{va:x} expected {want!r}, got {got!r}")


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
            "--bin", "evm_rpc_log_rmp_ser_50b4430",
            "--release", "--offline", "--locked",
            "--", "-Csave-temps",
        ]
        subprocess.run(cmd, cwd=harness_dir, env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        hits = []
        for obj in sorted((Path(td) / "release/deps").glob("evm_rpc_log_rmp_ser_50b4430-*.rcgu.o")):
            hits.extend(parse_obj_func(obj, "serialize_log_rmp"))
        if len(hits) != 1:
            raise ValueError(f"Expected 1 compiled serialize_log_rmp symbol, found {len(hits)}")
        if hits[0]["has_lsda"]:
            raise ValueError("Expected LSDA = None on reconstructed serialize_log_rmp")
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
    check_rodata_literals(data, secs)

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
        "work_item": "RE-001-i3922-evm-rpc-log-rmp-ser-50b4430",
        "issue": "#3922",
        "related_issues": ["#3917", "#3918", "#3929"],
        "component": "evm-rpc",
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
        "rodata_witnesses": [
            {"va": f"0x{va:x}", "ascii": lit.decode("ascii"), "len": len(lit)}
            for va, lit in RODATA_LITERALS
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
                "cargo", "+1.95.0", "rustc", "--bin", "evm_rpc_log_rmp_ser_50b4430",
                "--release", "--offline", "--locked", "--", "-Csave-temps",
            ],
            "relocations": built["relocations"],
        },
        "comparison": res,
        "relocation_qualified": bool(res["relocation_qualified"]),
        "registered_in_byte_windows": False,
        "notes": (
            f"Exact 443/443 B extent and 407/407 non-relocation byte match "
            f"({res['raw_equal_bytes']}/{res['bytes']} raw-equal, relocation_qualified=True) "
            "across all nine 4-byte RIP-relative relocation slots (7 direct E8 calls across "
            "6 registered callees + 2 .rodata literals \"address\" and \"data\"). Uses "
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
    check_rodata_literals(data, secs)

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
    if not res["relocation_qualified"] or res["non_relocation_bytes"] != 407 or res["equal_non_relocation_bytes"] != 407:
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
            ("fixmap_marker_0x82", 0x4D, 0x01, "target"),
            ("write_array_len_disp", 0x61, 0x01, "target"),
            ("rodata_address_disp", 0x80, 0x01, "target"),
            ("serialize_address_disp", 0xA1, 0x01, "target"),
            ("serialize_log_data_disp", 0xDE, 0x01, "target"),
            ("finish_grow_disp", 0x162, 0x01, "target"),
            ("compiled_finish_grow_cmp_byte", 0x166, 0x01, "source"),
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
            f"9/9 external witnesses [7 direct E8 calls across 6 registered callees + 2 .rodata keys], "
            f"{len(direct_e8)} direct callers in FDE 103294)"
        )
        if controls:
            print(f"OK: {len(rejected)}/7 single-byte tamper controls rejected:")
            for name, msg in rejected:
                print(f"  - {name}: {msg}")
    return res, len(direct_e8), len(rejected)


def main() -> None:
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
