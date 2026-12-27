#!/usr/bin/env python3
"""RE-001 (#3914 / #3919 / #3924): node #115 FDE 0x421a680..0x421a732 (178 B)
static binary witness and clean-room rustc 1.95.0 reconstruction of the
l1-shared system-address predicate (`[0x22; 20]` or `[0x2000..0000, 0x2000..01869f)`).

Static ELF analysis only: the captured node #115 binary is never executed.
Compiled bytes are stored as plain UTF-8 hex (`body.hex`) so patches remain
100% text-only. Comparison result: exact 178/178 B extent, 162/178 raw-equal
bytes, 162/162 non-relocation bytes equal (`relocation_qualified = True`)
across all four 4-byte RIP-relative relocation slots (+0x0d -> .rodata 0x451390,
+0x15 -> .rodata 0x450f20, +0x83 -> .got 0x64dfb50 memcmp, +0x9a -> .got
0x64dfb50 memcmp). Does not edit research/byte-windows.json or any pinned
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
    for p in (start, *start.parents):
        if (p / "tools/byte_progress.py").is_file() and (p / "tools/elf_index.py").is_file():
            return p
    raise SystemExit("Could not locate repository root")


ROOT = find_repo_root(HERE)
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_VA = 0x421A680
TARGET_END = 0x421A732
TARGET_SIZE = TARGET_END - TARGET_VA  # 178 B
TARGET_FDE_IDX = 75781
TARGET_FDE_VA = 0xE8ADCC
TARGET_CIE_VA = 0xCA6ED8
TARGET_GOT_VA = 0x64E7B70

RODATA_TAIL_VA = 0x451390
RODATA_TAIL_BYTES = bytes.fromhex("22222222000000000000000000000000")
RODATA_HEAD_VA = 0x450F20
RODATA_HEAD_BYTES = bytes.fromhex("22222222222222222222222222222222")
MEMCMP_GOT_VA = 0x64DFB50

EXPECTED_GOT_CALLERS = [0x2C352F4, 0x557975B, 0x557BABB]
EXPECTED_CALLER_FDES = [
    (0x2C352F4, 0x2C343B0, 0x2C36328, 37980, "exchange action validator (+0xf44)"),
    (0x557975B, 0x55788E0, 0x557AC36, 107100, "action-dispatch validator A (+0xe7b)"),
    (0x557BABB, 0x557AC40, 0x557CF96, 107101, "action-dispatch validator B (+0xe7b)"),
]

EXPECTED_WITNESS_SLOTS = [
    (0x09, 0x0D, 0x11, 2, "R_X86_64_PC32", RODATA_TAIL_VA,
     "HYPE system address trailing 4 bytes [0x22; 4] zero-padded to 16 B (.rodata)"),
    (0x11, 0x15, 0x19, 2, "R_X86_64_PC32", RODATA_HEAD_VA,
     "HYPE system address leading 16 bytes [0x22; 16] (.rodata)"),
    (0x81, 0x83, 0x87, 9, "R_X86_64_GOTPCREL", MEMCMP_GOT_VA,
     "memcmp@GLIBC_2.2.5 (.got R_X86_64_GLOB_DAT) for spot_system_address(0) <= addr"),
    (0x98, 0x9A, 0x9E, 9, "R_X86_64_GOTPCREL", MEMCMP_GOT_VA,
     "memcmp@GLIBC_2.2.5 (.got R_X86_64_GLOB_DAT) for addr < spot_system_address(99_999)"),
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


def read_va_bytes(data: bytes, secs: dict, va: int, length: int) -> bytes:
    for s in secs.values():
        if s["address"] <= va and va + length <= s["address"] + s["size"]:
            off = s["offset"] + (va - s["address"])
            return data[off:off + length]
    raise ValueError(f"VA 0x{va:x}..0x{va + length:x} not mapped in ELF sections")


def parse_rela_dyn_entries(data: bytes, secs: dict):
    rela = secs[".rela.dyn"]
    target_slots = []
    memcmp_entry = None
    for o in range(rela["offset"], rela["offset"] + rela["size"], 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, o)
        r_type = r_info & 0xFFFFFFFF
        if r_addend == TARGET_VA and r_type == 8:  # R_X86_64_RELATIVE
            target_slots.append(r_offset)
        if r_offset == MEMCMP_GOT_VA:
            memcmp_entry = (r_offset, r_type, r_info >> 32, r_addend)
    return target_slots, memcmp_entry


def resolve_dynsym_name(data: bytes, secs: dict, sym_idx: int) -> str:
    dynsym = secs[".dynsym"]
    dynstr = secs[".dynstr"]
    so = dynsym["offset"] + sym_idx * 24
    st_name = struct.unpack_from("<I", data, so)[0]
    sbytes = data[dynstr["offset"]:dynstr["offset"] + dynstr["size"]]
    end = sbytes.index(b"\x00", st_name)
    return sbytes[st_name:end].decode("utf-8", "replace")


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
            hits.extend(parse_obj_func(obj, "system_addr17is_system_address"))
        if len(hits) != 1:
            raise ValueError(f"Expected 1 compiled system_addr::is_system_address symbol, found {len(hits)}")
        if hits[0]["has_lsda"]:
            raise ValueError("Expected LSDA = None on reconstructed system_addr::is_system_address")
        return hits[0]


def check_target_witnesses(tb: bytes) -> None:
    if len(tb) != TARGET_SIZE:
        raise ValueError(f"Target body length {len(tb)} != {TARGET_SIZE}")
    # 1. SIMD fast-path load of 20-byte address: movdqu xmm0, [rdi]; movd xmm1, [rdi+0x10]
    if tb[0x00:0x09] != bytes.fromhex("f30f6f07660f6e4f10"):
        raise ValueError("Missing SIMD 20-byte load (movdqu/movd) at +0x00")
    # 2. pcmpeqb xmm1, [rip+disp] -> .rodata 0x451390 (trailing 4 bytes [0x22; 4] zero-padded)
    if tb[0x09:0x0D] != bytes.fromhex("660f740d"):
        raise ValueError("Missing pcmpeqb xmm1 opcode at +0x09")
    disp_tail = struct.unpack_from("<i", tb, 0x0D)[0]
    if TARGET_VA + 0x11 + disp_tail != RODATA_TAIL_VA:
        raise ValueError(f"Tail .rodata RIP-rel at +0x0d resolved to 0x{TARGET_VA + 0x11 + disp_tail:x}, expected 0x{RODATA_TAIL_VA:x}")
    # 3. pcmpeqb xmm0, [rip+disp] -> .rodata 0x450f20 (leading 16 bytes [0x22; 16])
    if tb[0x11:0x15] != bytes.fromhex("660f7405"):
        raise ValueError("Missing pcmpeqb xmm0 opcode at +0x11")
    disp_head = struct.unpack_from("<i", tb, 0x15)[0]
    if TARGET_VA + 0x19 + disp_head != RODATA_HEAD_VA:
        raise ValueError(f"Head .rodata RIP-rel at +0x15 resolved to 0x{TARGET_VA + 0x19 + disp_head:x}, expected 0x{RODATA_HEAD_VA:x}")
    # 4. pand xmm0, xmm1; pmovmskb eax, xmm0; cmp eax, 0xffff; je +0x7f
    if tb[0x19:0x28] != bytes.fromhex("660fdbc1660fd7c03dffff0000747f"):
        raise ValueError("Missing SIMD mask comparison (pand/pmovmskb/cmp 0xffff/je) at +0x19")
    # 5. Upper-bound spot system address prefix 0x20 and big-endian 99_999 (0x9f86010000000000)
    if tb[0x52:0x61] != bytes.fromhex("c644241c2048b8000000000001869f"):
        raise ValueError("Missing upper-bound prefix 0x20 or big-endian 99_999 constant at +0x52")
    # 6. Lower-bound memcmp@GOT call at +0x81..+0x87 and upper-bound memcmp@GOT call at +0x98..+0x9e
    if tb[0x81:0x83] != bytes.fromhex("ff15"):
        raise ValueError("Missing FF 15 indirect GOT call for lower-bound memcmp at +0x81")
    disp_lo = struct.unpack_from("<i", tb, 0x83)[0]
    if TARGET_VA + 0x87 + disp_lo != MEMCMP_GOT_VA:
        raise ValueError(f"Lower-bound GOT call at +0x81 resolved to 0x{TARGET_VA + 0x87 + disp_lo:x}, expected 0x{MEMCMP_GOT_VA:x}")
    if tb[0x98:0x9A] != bytes.fromhex("ff15"):
        raise ValueError("Missing FF 15 indirect GOT call for upper-bound memcmp at +0x98")
    disp_hi = struct.unpack_from("<i", tb, 0x9A)[0]
    if TARGET_VA + 0x9E + disp_hi != MEMCMP_GOT_VA:
        raise ValueError(f"Upper-bound GOT call at +0x98 resolved to 0x{TARGET_VA + 0x9E + disp_hi:x}, expected 0x{MEMCMP_GOT_VA:x}")
    # 7. Sign-bit extraction (`shr eax, 31`) and both return epilogues
    if tb[0x9E:0xB2] != bytes.fromhex("c1e81f4883c4305bc3b001c331c04883c4305bc3"):
        raise ValueError("Missing sign-bit extract (`shr eax, 0x1f`) and return epilogues at +0x9e")


def generate() -> None:
    bin_path = resolve_target_binary()
    data = bin_path.read_bytes()
    if sha(data) != TARGET_SHA256:
        raise ValueError(f"Target SHA-256 mismatch: {sha(data)}")
    secs = {s["name"]: s for s in sections(data)}
    text = secs[".text"]
    tb = data[text["offset"] + (TARGET_VA - text["address"]):text["offset"] + (TARGET_END - text["address"])]
    check_target_witnesses(tb)

    if read_va_bytes(data, secs, RODATA_TAIL_VA, 16) != RODATA_TAIL_BYTES:
        raise ValueError("Unexpected .rodata bytes at 0x451390")
    if read_va_bytes(data, secs, RODATA_HEAD_VA, 16) != RODATA_HEAD_BYTES:
        raise ValueError("Unexpected .rodata bytes at 0x450f20")

    target_slots, memcmp_entry = parse_rela_dyn_entries(data, secs)
    if target_slots != [TARGET_GOT_VA]:
        raise ValueError(f"Unexpected .rela.dyn R_X86_64_RELATIVE slots for 0x{TARGET_VA:x}: {[hex(x) for x in target_slots]}")
    if memcmp_entry is None or memcmp_entry[1] != 6:
        raise ValueError(f"Unexpected .rela.dyn entry for 0x{MEMCMP_GOT_VA:x}: {memcmp_entry}")
    memcmp_sym = resolve_dynsym_name(data, secs, memcmp_entry[2])
    if memcmp_sym != "memcmp":
        raise ValueError(f"Expected dynamic symbol memcmp at 0x{MEMCMP_GOT_VA:x}, got {memcmp_sym}")

    _, fdes, _ = fde_extents(data)
    fde_hits = [(i, f) for i, f in enumerate(fdes) if f["start"] == TARGET_VA]
    if len(fde_hits) != 1 or fde_hits[0][0] != TARGET_FDE_IDX:
        raise ValueError(f"Unexpected target FDE: {fde_hits}")
    fde_idx, fde = fde_hits[0]
    if (
        fde["end"] != TARGET_END
        or fde.get("fde") != TARGET_FDE_VA
        or fde.get("cie") != TARGET_CIE_VA
        or fde.get("lsda") is not None
    ):
        raise ValueError(f"Unexpected target FDE metadata: {fde}")

    direct_e8 = find_rel32_sites(data, secs, TARGET_VA, b"\xe8")
    tail_e9 = find_rel32_sites(data, secs, TARGET_VA, b"\xe9")
    got_ff15 = find_rel32_sites(data, secs, TARGET_GOT_VA, b"\xff\x15")
    got_ff25 = find_rel32_sites(data, secs, TARGET_GOT_VA, b"\xff\x25")
    if direct_e8 or tail_e9 or got_ff25 or got_ff15 != EXPECTED_GOT_CALLERS:
        raise ValueError(
            f"Unexpected callers: e8={direct_e8}, e9={tail_e9}, "
            f"ff15={[hex(x) for x in got_ff15]}, ff25={got_ff25}"
        )

    caller_fdes = []
    for site, c_start, c_end, c_idx, role in EXPECTED_CALLER_FDES:
        hits = [(i, f) for i, f in enumerate(fdes) if f["start"] <= site < f["end"]]
        if len(hits) != 1 or hits[0][0] != c_idx or hits[0][1]["start"] != c_start or hits[0][1]["end"] != c_end:
            raise ValueError(f"Unexpected caller FDE for 0x{site:x}: {hits}")
        caller_fdes.append({
            "call_site": f"0x{site:x}",
            "offset_in_fde": f"+0x{site - c_start:x}",
            "fde_index": c_idx,
            "va_start": f"0x{c_start:x}",
            "va_end": f"0x{c_end:x}",
            "bytes": c_end - c_start,
            "role": role,
        })

    built = rebuild_object()
    sb = built["body"]
    (HERE / "body.hex").write_text(format_hex(sb), encoding="utf-8")

    res = compare(sb, tb, built["relocations"])
    if not res["relocation_qualified"]:
        raise ValueError(f"Expected relocation_qualified=True, got {res}")

    witnesses = []
    for (insn_off, rel_off, _next_off, want_kind, kind_name, tgt_va, role), rel in zip(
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
        "work_item": "RE-001-i3914-l1-shared-system-address-421a680",
        "issue": "#3914",
        "related_issues": ["#3919", "#3924"],
        "component": "l1-shared",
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
            "got_slot": f"0x{TARGET_GOT_VA:x}",
            "got_reloc_type": "R_X86_64_RELATIVE",
            "direct_call_count": len(direct_e8),
            "tail_call_count": len(tail_e9),
            "got_tail_call_count": len(got_ff25),
            "got_callers": [f"0x{c:x}" for c in got_ff15],
            "got_call_count": len(got_ff15),
            "caller_fdes": caller_fdes,
        },
        "rodata_witnesses": {
            "hype_tail_va": f"0x{RODATA_TAIL_VA:x}",
            "hype_tail_hex": RODATA_TAIL_BYTES.hex(),
            "hype_head_va": f"0x{RODATA_HEAD_VA:x}",
            "hype_head_hex": RODATA_HEAD_BYTES.hex(),
            "memcmp_got_va": f"0x{MEMCMP_GOT_VA:x}",
            "memcmp_dynsym": memcmp_sym,
        },
        "external_witnesses": witnesses,
        "compiled": {
            "toolchain": TOOLCHAIN,
            "sources": [
                "harness/src/main.rs",
                "harness/base/src/lib.rs",
            ],
            "main_sha256": sha((HERE / "harness/src/main.rs").read_bytes()),
            "base_sha256": sha((HERE / "harness/base/src/lib.rs").read_bytes()),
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
            "Exact 178/178 B extent and 162/162 non-relocation byte match (162/178 = 91.01% raw-equal, "
            "relocation_qualified=True) across all four 4-byte RIP-relative relocation slots "
            "(+0x0d -> .rodata 0x451390 [0x22;4]+zeros; +0x15 -> .rodata 0x450f20 [0x22;16]; "
            "+0x83 and +0x9a -> .got 0x64dfb50 memcmp@GLIBC_2.2.5). Uses #![forbid(unsafe_code)] and "
            "zero external crates; compiled bytes are stored as plain UTF-8 hex (body.hex). The window "
            "is registered as node115-l1-shared-system-address-421a680 by another packet."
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
    if sha((HERE / "harness/base/src/lib.rs").read_bytes()) != doc["compiled"]["base_sha256"]:
        raise ValueError("harness/base/src/lib.rs SHA-256 does not match evidence.json")

    bin_path = resolve_target_binary()
    data = bin_path.read_bytes()
    if sha(data) != TARGET_SHA256:
        raise ValueError(f"Target binary SHA-256 mismatch: {sha(data)}")

    secs = {s["name"]: s for s in sections(data)}
    if read_va_bytes(data, secs, RODATA_TAIL_VA, 16) != RODATA_TAIL_BYTES:
        raise ValueError(".rodata tail constant at 0x451390 mismatch")
    if read_va_bytes(data, secs, RODATA_HEAD_VA, 16) != RODATA_HEAD_BYTES:
        raise ValueError(".rodata head constant at 0x450f20 mismatch")

    target_slots, memcmp_entry = parse_rela_dyn_entries(data, secs)
    if target_slots != [TARGET_GOT_VA]:
        raise ValueError(f".rela.dyn GOT slot mismatch: {[hex(x) for x in target_slots]}")
    if memcmp_entry is None or memcmp_entry[1] != 6 or resolve_dynsym_name(data, secs, memcmp_entry[2]) != "memcmp":
        raise ValueError(f"memcmp GOT entry mismatch at 0x{MEMCMP_GOT_VA:x}")

    direct_e8 = find_rel32_sites(data, secs, TARGET_VA, b"\xe8")
    tail_e9 = find_rel32_sites(data, secs, TARGET_VA, b"\xe9")
    got_ff15 = find_rel32_sites(data, secs, TARGET_GOT_VA, b"\xff\x15")
    got_ff25 = find_rel32_sites(data, secs, TARGET_GOT_VA, b"\xff\x25")
    if direct_e8 or tail_e9 or got_ff25 or got_ff15 != EXPECTED_GOT_CALLERS:
        raise ValueError(f"Caller mismatch: e8={direct_e8}, e9={tail_e9}, ff15={[hex(x) for x in got_ff15]}, ff25={got_ff25}")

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

    for site, c_start, c_end, c_idx, _role in EXPECTED_CALLER_FDES:
        hits = [(i, f) for i, f in enumerate(fdes) if f["start"] <= site < f["end"]]
        if len(hits) != 1 or hits[0][0] != c_idx or hits[0][1]["start"] != c_start or hits[0][1]["end"] != c_end:
            raise ValueError(f"Caller FDE mismatch for 0x{site:x}: {hits}")

    text = secs[".text"]
    tb = data[text["offset"] + (TARGET_VA - text["address"]):text["offset"] + (TARGET_END - text["address"])]
    if sha(tb) != doc["target"]["body_sha256"]:
        raise ValueError("Extracted target bytes SHA-256 mismatch")

    check_target_witnesses(tb)

    relocs = doc["compiled"]["relocations"]
    for r in relocs:
        expected_w = RELOC_WIDTH_BY_KIND.get(r["kind"])
        if expected_w is None or r["width"] != expected_w:
            raise ValueError(f"Relocation width mismatch for kind {r['kind']}: {r}")

    res = compare(sb, tb, relocs)
    if not res["relocation_qualified"] or res["non_relocation_bytes"] != 162 or res["equal_non_relocation_bytes"] != 162:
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
            ("simd_movdqu_load", 0x00, 0x01, "target"),
            ("rodata_hype_tail_disp", 0x0D, 0x01, "target"),
            ("rodata_hype_head_disp", 0x15, 0x01, "target"),
            ("spot_upper_prefix_0x20", 0x56, 0x01, "target"),
            ("spot_upper_token_99999", 0x5F, 0x01, "target"),
            ("memcmp_lower_got_disp", 0x83, 0x01, "target"),
            ("compiled_shr_sign_bit", 0xA0, 0x01, "source"),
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
            f"4/4 external witnesses [.rodata 0x{RODATA_TAIL_VA:x}, 0x{RODATA_HEAD_VA:x}, .got 0x{MEMCMP_GOT_VA:x} x2], "
            f"{len(got_ff15)} GOT callers via 0x{TARGET_GOT_VA:x})"
        )
        if controls:
            print(f"OK: {len(rejected)}/7 single-byte tamper controls rejected:")
            for name, msg in rejected:
                print(f"  - {name}: {msg}")
    return res, len(got_ff15), len(rejected)


EXPECTED_OFFLINE_LOG_EXACT = ['$ cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-001-i3914-l1-shared-system-address-421a680/harness/Cargo.toml', '', 'running 5 tests', 'test tests::accepts_inclusive_spot_system_range_0_through_99998 ... ok', 'test tests::matches_exact_hype_system_address_and_rejects_single_bit_flips ... ok', 'test tests::address_layout_is_20_bytes_align_1 ... ok', 'test tests::rejects_exclusive_upper_bound_99999_and_above ... ok', 'test tests::rejects_ordinary_and_nonzero_middle_byte_addresses ... ok', '', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '', '$ python3 -B research/work-items/RE-001-i3914-l1-shared-system-address-421a680/verify.py --check --controls --rebuild', 'OK: 0x421a680..0x421a732 (178 B) verified against a6e2897cd051... (raw_equal=162/178, non_reloc=162/162, relocation_qualified=True, 4/4 external witnesses [.rodata 0x451390, 0x450f20, .got 0x64dfb50 x2], 3 GOT callers via 0x64e7b70)', 'OK: 7/7 single-byte tamper controls rejected:', '  - simd_movdqu_load: Missing SIMD 20-byte load (movdqu/movd) at +0x00', '  - rodata_hype_tail_disp: Tail .rodata RIP-rel at +0x0d resolved to 0x45138f, expected 0x451390', '  - rodata_hype_head_disp: Head .rodata RIP-rel at +0x15 resolved to 0x450f1f, expected 0x450f20', '  - spot_upper_prefix_0x20: Missing upper-bound prefix 0x20 or big-endian 99_999 constant at +0x52', '  - spot_upper_token_99999: Missing upper-bound prefix 0x20 or big-endian 99_999 constant at +0x52', '  - memcmp_lower_got_disp: Lower-bound GOT call at +0x81 resolved to 0x64dfb4f, expected 0x64dfb50', '  - compiled_shr_sign_bit: relocation_qualified dropped to False (equal_non_reloc=161/162)']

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
