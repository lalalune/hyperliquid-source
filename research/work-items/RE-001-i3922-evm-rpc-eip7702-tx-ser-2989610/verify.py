#!/usr/bin/env python3
"""RE-001 (#3922 / #3918 / #3924): node #115 FDE 0x2989610..0x298987f (623 B)
static binary witness and clean-room rustc 1.95.0 reconstruction of the
Ethereum RPC signed EIP-7702 ("type": "0x4") transaction JSON map serializer.

Static ELF analysis only: the captured node #115 binary is never executed.
Compiled bytes are stored as plain UTF-8 hex (`body.hex`) so patches remain
100% text-only. Comparison result: exact 623/623 B extent, 527/623 raw-equal
bytes, 527/527 non-relocation bytes equal (`relocation_qualified = True`)
across all twenty-four 4-byte RIP-relative relocation slots (11 .rodata keys +
13 direct E8 calls to 10 registered Eth RPC JSON serializers).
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
TARGET_VA = 0x2989610
TARGET_END = 0x298987F
TARGET_SIZE = TARGET_END - TARGET_VA  # 623 B
TARGET_FDE_IDX = 33901
TARGET_FDE_VA = 0xD72BE0
TARGET_CIE_VA = 0xCA6ED8

CALLER_SITE = 0x22DA1AA
CALLER_FDE_IDX = 17216
CALLER_FDE_VA = 0x22D9DA0
CALLER_FDE_END = 0x22DA78F

CALLER_TAG_WITNESSES = [
    ("type", 0x45A144, b"type"),
    ("eip7702_type_hex", 0x5EAA4B, b"0x4"),
]

CALLEE_SPECS = [
    ("begin_map", 0x260FBD0, 0x260FCBB, 24090, "node115-harness-units-b-260fbd0"),
    ("qty_u64", 0x250E2A0, 0x250E3F6, 22450, "node115-i3924-eth-rpc-json-250e2a0"),
    ("qty_u128", 0x250E8F0, 0x250EA55, 22455, "node115-i3924-eth-rpc-json-250e8f0"),
    ("to_address", 0x25B65A0, 0x25B6651, 23346, "node115-i3929-hcw1-25b65a0"),
    ("u256_value", 0x25B3530, 0x25B367F, 23311, "node115-i3924-eth-rpc-json-25b3530"),
    ("access_list", 0x262D7E0, 0x262D891, 24295, "node115-i3929-hse3-262d7e0"),
    ("authorization_list", 0x250EA60, 0x250EBD4, 22456, "node115-i3924-eth-rpc-json-250ea60"),
    ("input_bytes", 0x25A2FC0, 0x25A30F5, 23179, "node115-i3924-eth-rpc-json-25a2fc0"),
    ("rpc_signature", 0x22DE4B0, 0x22DE553, 17244, "node115-harness-rematch-06-22de4b0"),
    ("b256_hash", 0x2595D80, 0x2595E3F, 23065, "node115-i3922-server-macro-2595d80"),
]

RODATA_KEYS = [
    ("chainId", 0x6018CD, b"chainId"),
    ("nonce", 0x6018D4, b"nonce"),
    ("gas", 0x6018D9, b"gas"),
    ("maxFeePerGas", 0x6018E8, b"maxFeePerGas"),
    ("maxPriorityFeePerGas", 0x6018F4, b"maxPriorityFeePerGas"),
    ("to", 0x6018DC, b"to"),
    ("value", 0x6018DE, b"value"),
    ("accessList", 0x601908, b"accessList"),
    ("authorizationList", 0x601925, b"authorizationList"),
    ("input", 0x6018E3, b"input"),
    ("hash", 0x459EB4, b"hash"),
]

EXPECTED_WITNESS_SLOTS = [
    (0x00F, 0x010, 4, "R_X86_64_PLT32", 0x260FBD0, "direct call 0x260fbd0 (node115-harness-units-b-260fbd0, begin_map)"),
    (0x048, 0x04B, 2, "R_X86_64_PC32", 0x6018CD, ".rodata JSON key 'chainId' (len 7)"),
    (0x05E, 0x05F, 4, "R_X86_64_PLT32", 0x250E2A0, "direct call 0x250e2a0 (node115-i3924-eth-rpc-json-250e2a0, 'chainId')"),
    (0x079, 0x07C, 2, "R_X86_64_PC32", 0x6018D4, ".rodata JSON key 'nonce' (len 5)"),
    (0x08F, 0x090, 4, "R_X86_64_PLT32", 0x250E2A0, "direct call 0x250e2a0 (node115-i3924-eth-rpc-json-250e2a0, 'nonce')"),
    (0x0A2, 0x0A5, 2, "R_X86_64_PC32", 0x6018D9, ".rodata JSON key 'gas' (len 3)"),
    (0x0B8, 0x0B9, 4, "R_X86_64_PLT32", 0x250E2A0, "direct call 0x250e2a0 (node115-i3924-eth-rpc-json-250e2a0, 'gas')"),
    (0x0CB, 0x0CE, 2, "R_X86_64_PC32", 0x6018E8, ".rodata JSON key 'maxFeePerGas' (len 12)"),
    (0x0E1, 0x0E2, 4, "R_X86_64_PLT32", 0x250E8F0, "direct call 0x250e8f0 (node115-i3924-eth-rpc-json-250e8f0, 'maxFeePerGas')"),
    (0x0F8, 0x0FB, 2, "R_X86_64_PC32", 0x6018F4, ".rodata JSON key 'maxPriorityFeePerGas' (len 20)"),
    (0x10E, 0x10F, 4, "R_X86_64_PLT32", 0x250E8F0, "direct call 0x250e8f0 (node115-i3924-eth-rpc-json-250e8f0, 'maxPriorityFeePerGas')"),
    (0x128, 0x12B, 2, "R_X86_64_PC32", 0x6018DC, ".rodata JSON key 'to' (len 2)"),
    (0x134, 0x135, 4, "R_X86_64_PLT32", 0x25B65A0, "direct call 0x25b65a0 (node115-i3929-hcw1-25b65a0, 'to')"),
    (0x147, 0x14A, 2, "R_X86_64_PC32", 0x6018DE, ".rodata JSON key 'value' (len 5)"),
    (0x156, 0x157, 4, "R_X86_64_PLT32", 0x25B3530, "direct call 0x25b3530 (node115-i3924-eth-rpc-json-25b3530, 'value')"),
    (0x16D, 0x170, 2, "R_X86_64_PC32", 0x601908, ".rodata JSON key 'accessList' (len 10)"),
    (0x179, 0x17A, 4, "R_X86_64_PLT32", 0x262D7E0, "direct call 0x262d7e0 (node115-i3929-hse3-262d7e0, 'accessList')"),
    (0x18E, 0x191, 2, "R_X86_64_PC32", 0x601925, ".rodata JSON key 'authorizationList' (len 17)"),
    (0x19F, 0x1A0, 4, "R_X86_64_PLT32", 0x250EA60, "direct call 0x250ea60 (node115-i3924-eth-rpc-json-250ea60, 'authorizationList')"),
    (0x1B6, 0x1B9, 2, "R_X86_64_PC32", 0x6018E3, ".rodata JSON key 'input' (len 5)"),
    (0x1C5, 0x1C6, 4, "R_X86_64_PLT32", 0x25A2FC0, "direct call 0x25a2fc0 (node115-i3924-eth-rpc-json-25a2fc0, 'input')"),
    (0x239, 0x23A, 4, "R_X86_64_PLT32", 0x22DE4B0, "direct call 0x22de4b0 (node115-harness-rematch-06-22de4b0, rpc_sig)"),
    (0x253, 0x256, 2, "R_X86_64_PC32", 0x459EB4, ".rodata JSON key 'hash' (len 4)"),
    (0x262, 0x263, 4, "R_X86_64_PLT32", 0x2595D80, "direct call 0x2595d80 (node115-i3922-server-macro-2595d80, 'hash')"),
]

TARGET_SEGMENTS = [
    (0x000, 0x010, "4156534883ec784889fb4889f731f6e8", "prologue and begin_map call opcode"),
    (0x014, 0x04B, "4889c14889d0f6c1017549488944240831c0483b83900000004989de71034c8b33488d4424084889442410498d46604889442418488d35", "begin_map check, Cow<TxEip7702> niche at +0x90, chainId lea"),
    (0x04F, 0x05F, "488d7c2410488d4c2418ba07000000e8", "chainId len=7 and qty_u64 call"),
    (0x063, 0x07C, "4885c074084883c4785b415ec3498d46684889442418488d35", "early-return epilogue and nonce lea"),
    (0x080, 0x090, "488d7c2410488d4c2418ba05000000e8", "nonce len=5 and qty_u64 call"),
    (0x094, 0x0A5, "4885c075cf498d46704889442418488d35", "gas (+0x70) lea"),
    (0x0A9, 0x0B9, "488d7c2410488d4c2418ba03000000e8", "gas len=3 and qty_u64 call"),
    (0x0BD, 0x0CE, "4885c075a6498d46404889442418488d35", "maxFeePerGas (+0x40) lea"),
    (0x0D2, 0x0E2, "488d7c2410488d4c2418ba0c000000e8", "maxFeePerGas len=12 and qty_u128 call"),
    (0x0E6, 0x0FB, "4885c00f8579ffffff498d46504889442418488d35", "maxPriorityFeePerGas (+0x50) lea"),
    (0x0FF, 0x10F, "488d7c2410488d4c2418ba14000000e8", "maxPriorityFeePerGas len=20 and qty_u128 call"),
    (0x113, 0x12B, "4885c00f854cffffff498d8ea8000000488b7c2408488d35", "to (+0xa8) lea"),
    (0x12F, 0x135, "ba02000000e8", "to len=2 and ser_to_addr call"),
    (0x139, 0x14A, "4885c00f8526ffffff488b7c2408488d35", "value (+0x00) lea"),
    (0x14E, 0x157, "ba050000004c89f1e8", "value len=5 and ser_u256 call"),
    (0x15B, 0x170, "4885c00f8504ffffff498d4e78488b7c2408488d35", "accessList (+0x78) lea"),
    (0x174, 0x17A, "ba0a000000e8", "accessList len=10 and ser_access_list call"),
    (0x17E, 0x191, "4885c00f85e1feffff498d8e90000000488d35", "authorizationList (+0x90) lea"),
    (0x195, 0x1A0, "488d7c2410ba11000000e8", "authorizationList len=17 and ser_auth_list call"),
    (0x1A4, 0x1B9, "4885c00f85bbfeffff4983c620488b7c2408488d35", "input (+0x20) lea"),
    (0x1BD, 0x1C6, "ba050000004c89f1e8", "input len=5 and ser_input call"),
    (0x1CA, 0x23A,
     "4885c00f8595feffff80bb28010000027509488b83e8000000eb07488d83e8000000"
     "0fb648400f1040200f1048300f114c24680f114424580f10000f1048100f11442438"
     "0f114c244848c74424180100000048894c242048c74424280100000048894c2430"
     "488d7c2418488d742408e8",
     "Cow<Signature> niche at +0x128, RpcSignature materialization, ser_rpc_sig call"),
    (0x23E, 0x256, "4885c00f8521feffff4881c3c0000000488b7c2408488d35", "hash (+0xc0) lea"),
    (0x25A, 0x263, "ba040000004889d9e8", "hash len=4 and ser_b256 call"),
    (0x267, 0x26F, "4883c4785b415ec3", "final epilogue"),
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


def find_rela_dyn_refs(data: bytes, secs: dict, target_va: int) -> list:
    rela = secs[".rela.dyn"]
    slots = []
    for o in range(rela["offset"], rela["offset"] + rela["size"], 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, o)
        if (r_info & 0xFFFFFFFF) == 8 and r_addend == target_va:
            slots.append(r_offset)
    return slots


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
            hits.extend(parse_obj_func(obj, "evm_eip7702_tx_ser20serialize_eip7702_tx"))
        if len(hits) != 1:
            raise ValueError(f"Expected 1 compiled evm_eip7702_tx_ser::serialize_eip7702_tx symbol, found {len(hits)}")
        if hits[0]["has_lsda"]:
            raise ValueError("Expected LSDA = None on reconstructed serialize_eip7702_tx")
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

    for key_name, key_va, key_bytes in RODATA_KEYS + CALLER_TAG_WITNESSES:
        if read_va_bytes(data, secs, key_va, len(key_bytes)) != key_bytes:
            raise ValueError(f".rodata key '{key_name}' at 0x{key_va:x} mismatch")

    direct_e8 = find_rel32_sites(data, secs, TARGET_VA, b"\xe8")
    tail_e9 = find_rel32_sites(data, secs, TARGET_VA, b"\xe9")
    rela_refs = find_rela_dyn_refs(data, secs, TARGET_VA)
    if direct_e8 != [CALLER_SITE] or tail_e9 or rela_refs:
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

    caller_hits = [(i, f) for i, f in enumerate(fdes) if f["start"] == CALLER_FDE_VA]
    if len(caller_hits) != 1 or caller_hits[0][0] != CALLER_FDE_IDX or caller_hits[0][1]["end"] != CALLER_FDE_END:
        raise ValueError(f"Unexpected caller FDE: {caller_hits}")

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
        "work_item": "RE-001-i3922-evm-rpc-eip7702-tx-ser-2989610",
        "issue": "#3922",
        "related_issues": ["#3918", "#3924"],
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
            "caller_fde": {
                "fde_index": CALLER_FDE_IDX,
                "va_start": f"0x{CALLER_FDE_VA:x}",
                "va_end": f"0x{CALLER_FDE_END:x}",
                "bytes": CALLER_FDE_END - CALLER_FDE_VA,
            },
        },
        "rodata_witnesses": {
            key_name: {"va": f"0x{key_va:x}", "ascii": key_bytes.decode("ascii"), "len": len(key_bytes)}
            for key_name, key_va, key_bytes in RODATA_KEYS
        },
        "caller_tag_witnesses": {
            key_name: {"va": f"0x{key_va:x}", "ascii": key_bytes.decode("ascii"), "len": len(key_bytes)}
            for key_name, key_va, key_bytes in CALLER_TAG_WITNESSES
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
            "Exact 623/623 B extent and 527/527 non-relocation byte match (527/623 = 84.59% raw-equal, "
            "relocation_qualified=True) across all twenty-four 4-byte RIP-relative relocation slots "
            "(11 .rodata keys + 13 direct E8 calls across 10 registered Eth RPC JSON serializers). "
            "Uses #![forbid(unsafe_code)] and zero external crates; compiled bytes are stored as plain "
            "UTF-8 hex (body.hex). No window is registered in research/byte-windows.json and no "
            "existing or pinned file is modified."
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
    for key_name, key_va, key_bytes in RODATA_KEYS + CALLER_TAG_WITNESSES:
        if read_va_bytes(data, secs, key_va, len(key_bytes)) != key_bytes:
            raise ValueError(f".rodata key '{key_name}' at 0x{key_va:x} mismatch")

    direct_e8 = find_rel32_sites(data, secs, TARGET_VA, b"\xe8")
    tail_e9 = find_rel32_sites(data, secs, TARGET_VA, b"\xe9")
    rela_refs = find_rela_dyn_refs(data, secs, TARGET_VA)
    if direct_e8 != [CALLER_SITE] or tail_e9 or rela_refs:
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

    caller_hits = [(i, f) for i, f in enumerate(fdes) if f["start"] == CALLER_FDE_VA]
    if len(caller_hits) != 1 or caller_hits[0][0] != CALLER_FDE_IDX or caller_hits[0][1]["end"] != CALLER_FDE_END:
        raise ValueError(f"Caller FDE mismatch: {caller_hits}")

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
    if not res["relocation_qualified"] or res["non_relocation_bytes"] != 527 or res["equal_non_relocation_bytes"] != 527:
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
            ("prologue_sub_rsp_0x78", 0x06, 0x01, "target"),
            ("begin_map_call_disp", 0x10, 0x01, "target"),
            ("cow_tx_cap_niche_offset_0x90", 0x29, 0x01, "target"),
            ("rodata_authlist_disp", 0x191, 0x01, "target"),
            ("authlist_callee_disp", 0x1A0, 0x01, "target"),
            ("hash_callee_disp", 0x263, 0x01, "target"),
            ("compiled_sig_niche_tag_2", 0x1D9, 0x01, "source"),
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
            f"24/24 external witnesses [11 .rodata keys + 13 direct E8 calls], "
            f"{len(direct_e8)} direct caller 0x{CALLER_SITE:x} in FDE {CALLER_FDE_IDX})"
        )
        if controls:
            print(f"OK: {len(rejected)}/7 single-byte tamper controls rejected:")
            for name, msg in rejected:
                print(f"  - {name}: {msg}")
    return res, len(direct_e8), len(rejected)


EXPECTED_OFFLINE_LOG_EXACT = ['$ cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-001-i3922-evm-rpc-eip7702-tx-ser-2989610/harness/Cargo.toml', '', 'running 5 tests', 'test tests::begin_map_result_uses_two_word_tagged_representation ... ok', 'test tests::borrowed_tx_and_borrowed_signature_niche_paths_succeed ... ok', 'test tests::owned_tx_and_owned_signature_paths_succeed ... ok', 'test tests::rpc_signature_duplicates_parity_into_y_parity_and_v ... ok', 'test tests::tx_and_envelope_layouts_match_observed_offsets ... ok', '', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '', '$ python3 -B research/work-items/RE-001-i3922-evm-rpc-eip7702-tx-ser-2989610/verify.py --check --controls --rebuild', 'OK: 0x2989610..0x298987f (623 B) verified against a6e2897cd051... (raw_equal=527/623, non_reloc=527/527, relocation_qualified=True, 24/24 external witnesses [11 .rodata keys + 13 direct E8 calls], 1 direct caller 0x22da1aa in FDE 17216)', 'OK: 7/7 single-byte tamper controls rejected:', '  - prologue_sub_rsp_0x78: Byte mismatch in prologue and begin_map call opcode at +0x0..+0x10', '  - begin_map_call_disp: Witness disp at +0x10 (insn +0xf, direct call 0x260fbd0 (node115-harness-units-b-260fbd0, begin_map)) resolved to 0x260fbd1, expected 0x260fbd0', '  - cow_tx_cap_niche_offset_0x90: Byte mismatch in begin_map check, Cow<TxEip7702> niche at +0x90, chainId lea at +0x14..+0x4b', "  - rodata_authlist_disp: Witness disp at +0x191 (insn +0x18e, .rodata JSON key 'authorizationList' (len 17)) resolved to 0x601926, expected 0x601925", "  - authlist_callee_disp: Witness disp at +0x1a0 (insn +0x19f, direct call 0x250ea60 (node115-i3924-eth-rpc-json-250ea60, 'authorizationList')) resolved to 0x250ea61, expected 0x250ea60", "  - hash_callee_disp: Witness disp at +0x263 (insn +0x262, direct call 0x2595d80 (node115-i3922-server-macro-2595d80, 'hash')) resolved to 0x2595d7f, expected 0x2595d80", '  - compiled_sig_niche_tag_2: relocation_qualified dropped to False (equal_non_reloc=526/527)']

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
