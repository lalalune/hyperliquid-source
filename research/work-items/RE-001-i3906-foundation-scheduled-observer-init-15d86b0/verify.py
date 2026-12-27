#!/usr/bin/env python3
"""RE-001 (#3906): node #115 FDE 0x15d86b0..0x15d8722 (114 B) static binary
witness and clean-room rustc 1.95.0 reconstruction of the foundation
`tokio_spawn_forever_scheduled` LazyLock latency-observer initializer.

Static ELF analysis only: the captured node #115 binary is never executed.
Compiled bytes are stored as plain UTF-8 hex (`body.hex`) so patches remain
100% text-only. Comparison result: exact 114/114 B extent, 98/114 raw-equal
bytes, 98/98 non-relocation bytes equal (`relocation_qualified = True`)
across all four 4-byte RIP-relative relocation slots (+0x10 -> .rodata
0x469bb4 "tokio_spawn_forever_scheduled", +0x1d -> .rodata 0x4593e0 0.1f64,
+0x30 -> .got 0x64e1020 [0x1548bb0], +0x60 -> .got 0x64df508 [memcpy]).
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
TARGET_VA = 0x15D86B0
TARGET_END = 0x15D8722
TARGET_SIZE = TARGET_END - TARGET_VA  # 114 B
TARGET_FDE_IDX = 3668
TARGET_FDE_VA = 0xCBB170
TARGET_CIE_VA = 0xCA6ED8

STATIC_LAZY_VA = 0x64F0428
STATIC_GOT_VA = 0x64E1850
CALLER_FDE_IDX = 4167
CALLER_FDE_VA = 0x15ED290
CALLER_FDE_END = 0x15ED954
EXPECTED_STATIC_GOT_REFS = [0x15ED5FE, 0x15ED77C, 0x15ED793, 0x15ED8E2]

RODATA_NAME_VA = 0x469BB4
RODATA_NAME_BYTES = b"tokio_spawn_forever_scheduled"
RODATA_PRIMARY_VA = 0x4593E0
RODATA_PRIMARY_BYTES = struct.pack("<d", 0.1)
OBSERVER_CTOR_GOT_VA = 0x64E1020
OBSERVER_CTOR_VA = 0x1548BB0
OBSERVER_CTOR_END = 0x1548F3D
MEMCMP_UNUSED = None
MEMCPY_GOT_VA = 0x64DF508

EXPECTED_WITNESS_SLOTS = [
    (0x0D, 0x10, 2, "R_X86_64_PC32", RODATA_NAME_VA,
     ".rodata string 'tokio_spawn_forever_scheduled' (len 29 = 0x1d)"),
    (0x19, 0x1D, 2, "R_X86_64_PC32", RODATA_PRIMARY_VA,
     ".rodata f64 primary threshold 0.1 (0x3fb999999999999a)"),
    (0x2E, 0x30, 9, "R_X86_64_GOTPCREL", OBSERVER_CTOR_GOT_VA,
     ".got R_X86_64_RELATIVE -> 0x1548bb0 (Latency observer constructor)"),
    (0x5E, 0x60, 9, "R_X86_64_GOTPCREL", MEMCPY_GOT_VA,
     ".got R_X86_64_GLOB_DAT -> memcpy@GLIBC_2.14 (copy 0x260 B observer)"),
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


def find_rip_mov_refs(data: bytes, secs: dict, target_va: int) -> list:
    text = secs[".text"]
    tva = text["address"]
    tbytes = data[text["offset"]:text["offset"] + text["size"]]
    sites = []
    for op in (b"\x48\x8b", b"\x4c\x8b", b"\x48\x8d", b"\x4c\x8d"):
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


def resolve_dynsym_name(data: bytes, secs: dict, sym_idx: int) -> str:
    dynsym = secs[".dynsym"]
    dynstr = secs[".dynstr"]
    so = dynsym["offset"] + sym_idx * 24
    st_name = struct.unpack_from("<I", data, so)[0]
    sbytes = data[dynstr["offset"]:dynstr["offset"] + dynstr["size"]]
    end = sbytes.index(b"\x00", st_name)
    return sbytes[st_name:end].decode("utf-8", "replace")


def parse_rela_dyn_chain(data: bytes, secs: dict):
    rela = secs[".rela.dyn"]
    target_slots = []
    got_to_lazy = []
    ctor_entry = None
    memcpy_entry = None
    for o in range(rela["offset"], rela["offset"] + rela["size"], 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, o)
        r_type = r_info & 0xFFFFFFFF
        if r_addend == TARGET_VA and r_type == 8:
            target_slots.append(r_offset)
        if r_addend == STATIC_LAZY_VA and r_type == 8:
            got_to_lazy.append(r_offset)
        if r_offset == OBSERVER_CTOR_GOT_VA:
            ctor_entry = (r_offset, r_type, r_addend)
        if r_offset == MEMCPY_GOT_VA:
            memcpy_entry = (r_offset, r_type, r_info >> 32, r_addend)
    return target_slots, got_to_lazy, ctor_entry, memcpy_entry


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
            hits.extend(parse_obj_func(obj, "sched_init14init_scheduled"))
        if len(hits) != 1:
            raise ValueError(f"Expected 1 compiled sched_init::init_scheduled symbol, found {len(hits)}")
        if hits[0]["has_lsda"]:
            raise ValueError("Expected LSDA = None on reconstructed sched_init::init_scheduled")
        return hits[0]


def check_target_witnesses(tb: bytes) -> None:
    if len(tb) != TARGET_SIZE:
        raise ValueError(f"Target body length {len(tb)} != {TARGET_SIZE}")
    # 1. Prologue: push r14; push rbx; sub rsp, 0x268; mov rbx, rdi
    if tb[0x00:0x0D] != bytes.fromhex("4156534881ec680200004889fb"):
        raise ValueError("Missing prologue (push r14/rbx; sub rsp, 0x268; mov rbx, rdi) at +0x00")
    # 2. lea rdx, [rip+disp] -> .rodata 0x469bb4 ("tokio_spawn_forever_scheduled")
    if tb[0x0D:0x10] != bytes.fromhex("488d15"):
        raise ValueError("Missing lea rdx opcode at +0x0d")
    disp_name = struct.unpack_from("<i", tb, 0x10)[0]
    if TARGET_VA + 0x14 + disp_name != RODATA_NAME_VA:
        raise ValueError(f"Name .rodata RIP-rel at +0x10 resolved to 0x{TARGET_VA + 0x14 + disp_name:x}, expected 0x{RODATA_NAME_VA:x}")
    # 3. lea r14, [rsp+8]; movsd xmm0, [rip+disp] -> .rodata 0x4593e0 (0.1f64)
    if tb[0x14:0x1D] != bytes.fromhex("4c8d742408f20f1005"):
        raise ValueError("Missing lea r14 / movsd xmm0 opcode at +0x14")
    disp_prim = struct.unpack_from("<i", tb, 0x1D)[0]
    if TARGET_VA + 0x21 + disp_prim != RODATA_PRIMARY_VA:
        raise ValueError(f"Primary 0.1f64 .rodata RIP-rel at +0x1d resolved to 0x{TARGET_VA + 0x21 + disp_prim:x}, expected 0x{RODATA_PRIMARY_VA:x}")
    # 4. mov ecx, 0x1d; mov rdi, r14; mov esi, 1; call [rip+disp] -> .got 0x64e1020 (0x1548bb0)
    if tb[0x21:0x30] != bytes.fromhex("b91d0000004c89f7be01000000ff15"):
        raise ValueError("Missing observer constructor args (len=0x1d, enabled=1) and FF 15 call at +0x21")
    disp_ctor = struct.unpack_from("<i", tb, 0x30)[0]
    if TARGET_VA + 0x34 + disp_ctor != OBSERVER_CTOR_GOT_VA:
        raise ValueError(f"Observer ctor GOT call at +0x30 resolved to 0x{TARGET_VA + 0x34 + disp_ctor:x}, expected 0x{OBSERVER_CTOR_GOT_VA:x}")
    # 5. Store Some(3.0f64) at [rsp+8..+0x18] and unlocked lock byte 0 at [rbx]
    if tb[0x34:0x4F] != bytes.fromhex("48c74424080100000048b800000000000008404889442410c60300"):
        raise ValueError("Missing Some(3.0f64) store or unlocked lock byte [rbx]=0 at +0x34")
    # 6. Copy 0x260 bytes via memcpy@GOT (0x64df508)
    if tb[0x4F:0x60] != bytes.fromhex("4889df4883c708ba600200004c89f6ff15"):
        raise ValueError("Missing memcpy(rbx+8, rsp+8, 0x260) setup and FF 15 call at +0x4f")
    disp_memcpy = struct.unpack_from("<i", tb, 0x60)[0]
    if TARGET_VA + 0x64 + disp_memcpy != MEMCPY_GOT_VA:
        raise ValueError(f"memcpy GOT call at +0x60 resolved to 0x{TARGET_VA + 0x64 + disp_memcpy:x}, expected 0x{MEMCPY_GOT_VA:x}")
    # 7. Epilogue: mov rax, rbx; add rsp, 0x268; pop rbx; pop r14; ret
    if tb[0x64:0x72] != bytes.fromhex("4889d84881c4680200005b415ec3"):
        raise ValueError("Missing epilogue (mov rax, rbx; add rsp, 0x268; pop rbx/r14; ret) at +0x64")


def generate() -> None:
    bin_path = resolve_target_binary()
    data = bin_path.read_bytes()
    if sha(data) != TARGET_SHA256:
        raise ValueError(f"Target SHA-256 mismatch: {sha(data)}")
    secs = {s["name"]: s for s in sections(data)}
    text = secs[".text"]
    tb = data[text["offset"] + (TARGET_VA - text["address"]):text["offset"] + (TARGET_END - text["address"])]
    check_target_witnesses(tb)

    if read_va_bytes(data, secs, RODATA_NAME_VA, len(RODATA_NAME_BYTES)) != RODATA_NAME_BYTES:
        raise ValueError("Unexpected .rodata name string at 0x469bb4")
    if read_va_bytes(data, secs, RODATA_PRIMARY_VA, 8) != RODATA_PRIMARY_BYTES:
        raise ValueError("Unexpected .rodata 0.1f64 constant at 0x4593e0")

    target_slots, got_to_lazy, ctor_entry, memcpy_entry = parse_rela_dyn_chain(data, secs)
    if target_slots != [STATIC_LAZY_VA]:
        raise ValueError(f"Unexpected .rela.dyn slots for 0x{TARGET_VA:x}: {[hex(x) for x in target_slots]}")
    if got_to_lazy != [STATIC_GOT_VA]:
        raise ValueError(f"Unexpected .rela.dyn GOT slots for 0x{STATIC_LAZY_VA:x}: {[hex(x) for x in got_to_lazy]}")
    if ctor_entry != (OBSERVER_CTOR_GOT_VA, 8, OBSERVER_CTOR_VA):
        raise ValueError(f"Unexpected observer ctor GOT entry: {ctor_entry}")
    if memcpy_entry is None or memcpy_entry[1] != 6 or resolve_dynsym_name(data, secs, memcpy_entry[2]) != "memcpy":
        raise ValueError(f"Unexpected memcpy GOT entry: {memcpy_entry}")

    direct_e8 = find_rel32_sites(data, secs, TARGET_VA, b"\xe8")
    tail_e9 = find_rel32_sites(data, secs, TARGET_VA, b"\xe9")
    got_refs = find_rip_mov_refs(data, secs, STATIC_GOT_VA)
    if direct_e8 or tail_e9 or got_refs != EXPECTED_STATIC_GOT_REFS:
        raise ValueError(f"Unexpected callers/refs: e8={direct_e8}, e9={tail_e9}, got_refs={[hex(x) for x in got_refs]}")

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

    caller_hits = [(i, f) for i, f in enumerate(fdes) if f["start"] == CALLER_FDE_VA]
    if len(caller_hits) != 1 or caller_hits[0][0] != CALLER_FDE_IDX or caller_hits[0][1]["end"] != CALLER_FDE_END:
        raise ValueError(f"Unexpected caller FDE: {caller_hits}")
    ctor_hits = [(i, f) for i, f in enumerate(fdes) if f["start"] == OBSERVER_CTOR_VA]
    if len(ctor_hits) != 1 or ctor_hits[0][1]["end"] != OBSERVER_CTOR_END:
        raise ValueError(f"Unexpected observer constructor FDE: {ctor_hits}")

    built = rebuild_object()
    sb = built["body"]
    (HERE / "body.hex").write_text(format_hex(sb), encoding="utf-8")

    res = compare(sb, tb, built["relocations"])
    if not res["relocation_qualified"]:
        raise ValueError(f"Expected relocation_qualified=True, got {res}")

    witnesses = []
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
        "work_item": "RE-001-i3906-foundation-scheduled-observer-init-15d86b0",
        "issue": "#3906",
        "related_issues": ["#3911"],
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
            "lazylock_data_va": f"0x{STATIC_LAZY_VA:x}",
            "lazylock_got_va": f"0x{STATIC_GOT_VA:x}",
            "direct_call_count": len(direct_e8),
            "tail_call_count": len(tail_e9),
            "static_got_ref_count": len(got_refs),
            "static_got_refs": [f"0x{x:x}" for x in got_refs],
            "consumer_fde": {
                "fde_index": CALLER_FDE_IDX,
                "va_start": f"0x{CALLER_FDE_VA:x}",
                "va_end": f"0x{CALLER_FDE_END:x}",
                "bytes": CALLER_FDE_END - CALLER_FDE_VA,
            },
        },
        "rodata_witnesses": {
            "name_va": f"0x{RODATA_NAME_VA:x}",
            "name_ascii": RODATA_NAME_BYTES.decode("ascii"),
            "primary_threshold_va": f"0x{RODATA_PRIMARY_VA:x}",
            "primary_threshold_f64": 0.1,
            "observer_ctor_got_va": f"0x{OBSERVER_CTOR_GOT_VA:x}",
            "observer_ctor_va": f"0x{OBSERVER_CTOR_VA:x}",
            "memcpy_got_va": f"0x{MEMCPY_GOT_VA:x}",
            "memcpy_dynsym": "memcpy",
        },
        "external_witnesses": witnesses,
        "compiled": {
            "toolchain": TOOLCHAIN,
            "sources": [
                "harness/src/main.rs",
                "harness/obs/src/lib.rs",
            ],
            "main_sha256": sha((HERE / "harness/src/main.rs").read_bytes()),
            "obs_sha256": sha((HERE / "harness/obs/src/lib.rs").read_bytes()),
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
            "Exact 114/114 B extent and 98/98 non-relocation byte match (98/114 = 85.96% raw-equal, "
            "relocation_qualified=True) across all four 4-byte RIP-relative relocation slots "
            "(+0x10 -> .rodata 0x469bb4 'tokio_spawn_forever_scheduled'; +0x1d -> .rodata 0x4593e0 0.1f64; "
            "+0x30 -> .got 0x64e1020 [0x1548bb0]; +0x60 -> .got 0x64df508 [memcpy@GLIBC_2.14]). "
            "Uses #![forbid(unsafe_code)] and zero external crates; compiled bytes are stored as plain "
            "UTF-8 hex (body.hex). No window is registered in research/byte-windows.json and no existing "
            "or pinned file is modified."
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
    if sha((HERE / "harness/obs/src/lib.rs").read_bytes()) != doc["compiled"]["obs_sha256"]:
        raise ValueError("harness/obs/src/lib.rs SHA-256 does not match evidence.json")

    bin_path = resolve_target_binary()
    data = bin_path.read_bytes()
    if sha(data) != TARGET_SHA256:
        raise ValueError(f"Target binary SHA-256 mismatch: {sha(data)}")

    secs = {s["name"]: s for s in sections(data)}
    if read_va_bytes(data, secs, RODATA_NAME_VA, len(RODATA_NAME_BYTES)) != RODATA_NAME_BYTES:
        raise ValueError(".rodata name string at 0x469bb4 mismatch")
    if read_va_bytes(data, secs, RODATA_PRIMARY_VA, 8) != RODATA_PRIMARY_BYTES:
        raise ValueError(".rodata 0.1f64 constant at 0x4593e0 mismatch")

    target_slots, got_to_lazy, ctor_entry, memcpy_entry = parse_rela_dyn_chain(data, secs)
    if target_slots != [STATIC_LAZY_VA] or got_to_lazy != [STATIC_GOT_VA]:
        raise ValueError(f".rela.dyn LazyLock chain mismatch: target={target_slots}, got={got_to_lazy}")
    if ctor_entry != (OBSERVER_CTOR_GOT_VA, 8, OBSERVER_CTOR_VA):
        raise ValueError(f"Observer ctor GOT entry mismatch: {ctor_entry}")
    if memcpy_entry is None or memcpy_entry[1] != 6 or resolve_dynsym_name(data, secs, memcpy_entry[2]) != "memcpy":
        raise ValueError(f"memcpy GOT entry mismatch: {memcpy_entry}")

    direct_e8 = find_rel32_sites(data, secs, TARGET_VA, b"\xe8")
    tail_e9 = find_rel32_sites(data, secs, TARGET_VA, b"\xe9")
    got_refs = find_rip_mov_refs(data, secs, STATIC_GOT_VA)
    if direct_e8 or tail_e9 or got_refs != EXPECTED_STATIC_GOT_REFS:
        raise ValueError(f"Caller/ref mismatch: e8={direct_e8}, e9={tail_e9}, got_refs={[hex(x) for x in got_refs]}")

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

    caller_hits = [(i, f) for i, f in enumerate(fdes) if f["start"] == CALLER_FDE_VA]
    if len(caller_hits) != 1 or caller_hits[0][0] != CALLER_FDE_IDX or caller_hits[0][1]["end"] != CALLER_FDE_END:
        raise ValueError(f"Consumer FDE mismatch: {caller_hits}")
    ctor_hits = [(i, f) for i, f in enumerate(fdes) if f["start"] == OBSERVER_CTOR_VA]
    if len(ctor_hits) != 1 or ctor_hits[0][1]["end"] != OBSERVER_CTOR_END:
        raise ValueError(f"Observer ctor FDE mismatch: {ctor_hits}")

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
    if not res["relocation_qualified"] or res["non_relocation_bytes"] != 98 or res["equal_non_relocation_bytes"] != 98:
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
            ("prologue_sub_rsp_0x268", 0x06, 0x01, "target"),
            ("rodata_name_disp", 0x10, 0x01, "target"),
            ("rodata_primary_0_1_disp", 0x1D, 0x01, "target"),
            ("observer_ctor_got_disp", 0x30, 0x01, "target"),
            ("secondary_threshold_3_0", 0x46, 0x01, "target"),
            ("memcpy_got_disp", 0x60, 0x01, "target"),
            ("compiled_memcpy_len_0x260", 0x57, 0x01, "source"),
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
            f"4/4 external witnesses [.rodata 0x{RODATA_NAME_VA:x}, 0x{RODATA_PRIMARY_VA:x}, "
            f".got 0x{OBSERVER_CTOR_GOT_VA:x}, 0x{MEMCPY_GOT_VA:x}], "
            f"{len(got_refs)} LazyLock refs in FDE {CALLER_FDE_IDX})"
        )
        if controls:
            print(f"OK: {len(rejected)}/7 single-byte tamper controls rejected:")
            for name, msg in rejected:
                print(f"  - {name}: {msg}")
    return res, len(got_refs), len(rejected)


EXPECTED_OFFLINE_LOG_EXACT = ['$ cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-001-i3906-foundation-scheduled-observer-init-15d86b0/harness/Cargo.toml', '', 'running 5 tests', 'test tests::constructor_default_secondary_threshold_is_none_before_override ... ok', 'test tests::initializes_unlocked_mutex_and_secondary_threshold_3_0 ... ok', 'test tests::native_layouts_match_observed_sizes_and_offsets ... ok', 'test tests::passes_expected_enabled_name_and_primary_threshold_arguments ... ok', 'test tests::zero_fills_remaining_observer_words_cleanly ... ok', '', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '', '$ python3 -B research/work-items/RE-001-i3906-foundation-scheduled-observer-init-15d86b0/verify.py --check --controls --rebuild', 'OK: 0x15d86b0..0x15d8722 (114 B) verified against a6e2897cd051... (raw_equal=98/114, non_reloc=98/98, relocation_qualified=True, 4/4 external witnesses [.rodata 0x469bb4, 0x4593e0, .got 0x64e1020, 0x64df508], 4 LazyLock refs in FDE 4167)', 'OK: 7/7 single-byte tamper controls rejected:', '  - prologue_sub_rsp_0x268: Missing prologue (push r14/rbx; sub rsp, 0x268; mov rbx, rdi) at +0x00', '  - rodata_name_disp: Name .rodata RIP-rel at +0x10 resolved to 0x469bb5, expected 0x469bb4', '  - rodata_primary_0_1_disp: Primary 0.1f64 .rodata RIP-rel at +0x1d resolved to 0x4593df, expected 0x4593e0', '  - observer_ctor_got_disp: Observer ctor GOT call at +0x30 resolved to 0x64e1021, expected 0x64e1020', '  - secondary_threshold_3_0: Missing Some(3.0f64) store or unlocked lock byte [rbx]=0 at +0x34', '  - memcpy_got_disp: memcpy GOT call at +0x60 resolved to 0x64df509, expected 0x64df508', '  - compiled_memcpy_len_0x260: relocation_qualified dropped to False (equal_non_reloc=97/98)']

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
