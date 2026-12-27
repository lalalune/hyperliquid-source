#!/usr/bin/env python3
"""RE-001 (#3922 / #3918 / #3924): node #115 FDE 0x298a000..0x298a142 (322 B)
static binary witness and rustc 1.95.0 reconstruction of the
Ethereum RPC signed-transaction JSON map serializer (inner tx + Cow<Signature>
flattened `r`/`s`/`yParity`/`v` + `hash`).

Static ELF analysis only: the captured node #115 binary is never executed.
Compiled bytes are stored as plain UTF-8 hex (`body.hex`) so patches remain
100% text-only. Comparison result: exact 322/322 B extent, 278/322 raw-equal
bytes, 278/278 non-relocation bytes equal (`relocation_qualified = True`)
across all eleven 4-byte RIP-relative relocation slots (5 .rodata keys 'r',
's', 'yParity', 'v', 'hash' + 6 direct E8 calls to registered Eth RPC JSON
serializers 0x2961fa0, 0x25b3530 x2, 0x250efb0 x2, 0x2595d80).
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
TARGET_VA = 0x298A000
TARGET_END = 0x298A142
TARGET_SIZE = TARGET_END - TARGET_VA  # 322 B
TARGET_FDE_IDX = 33904
TARGET_FDE_VA = 0xD72C88
TARGET_CIE_VA = 0xCA6ED8

CALLER_SITE = 0x22D9F92
CALLER_FDE_IDX = 17216
CALLER_FDE_VA = 0x22D9DA0
CALLER_FDE_END = 0x22DA78F

CALLEE_INNER_VA = 0x2961FA0
CALLEE_INNER_END = 0x29620DA
CALLEE_U256_VA = 0x25B3530
CALLEE_U256_END = 0x25B367F
CALLEE_PARITY_VA = 0x250EFB0
CALLEE_PARITY_END = 0x250F11D
CALLEE_HASH_VA = 0x2595D80
CALLEE_HASH_END = 0x2595E3F

RODATA_KEYS = [
    ("r", 0x5EA95F, b"r"),
    ("s", 0x5EA960, b"s"),
    ("yParity", 0x5EA958, b"yParity"),
    ("v", 0x5EABB3, b"v"),
    ("hash", 0x459EB4, b"hash"),
]

EXPECTED_WITNESS_SLOTS = [
    (0x017, 0x018, 4, "R_X86_64_PLT32", CALLEE_INNER_VA,
     "direct call 0x2961fa0 (node115-p12-legacy-tx-json-2961fa0, inner tx map fields)"),
    (0x094, 0x097, 2, "R_X86_64_PC32", 0x5EA95F,
     ".rodata JSON key 'r' (len 1)"),
    (0x0A0, 0x0A1, 4, "R_X86_64_PLT32", CALLEE_U256_VA,
     "direct call 0x25b3530 (node115-i3924-eth-rpc-json-25b3530, serialize 'r')"),
    (0x0B8, 0x0BB, 2, "R_X86_64_PC32", 0x5EA960,
     ".rodata JSON key 's' (len 1)"),
    (0x0C4, 0x0C5, 4, "R_X86_64_PLT32", CALLEE_U256_VA,
     "direct call 0x25b3530 (node115-i3924-eth-rpc-json-25b3530, serialize 's')"),
    (0x0D2, 0x0D5, 2, "R_X86_64_PC32", 0x5EA958,
     ".rodata JSON key 'yParity' (len 7)"),
    (0x0E8, 0x0E9, 4, "R_X86_64_PLT32", CALLEE_PARITY_VA,
     "direct call 0x250efb0 (node115-i3924-eth-rpc-json-250efb0, serialize 'yParity')"),
    (0x0FB, 0x0FE, 2, "R_X86_64_PC32", 0x5EABB3,
     ".rodata JSON key 'v' (len 1)"),
    (0x10C, 0x10D, 4, "R_X86_64_PLT32", CALLEE_PARITY_VA,
     "direct call 0x250efb0 (node115-i3924-eth-rpc-json-250efb0, serialize 'v')"),
    (0x126, 0x129, 2, "R_X86_64_PC32", 0x459EB4,
     ".rodata JSON key 'hash' (len 4)"),
    (0x135, 0x136, 4, "R_X86_64_PLT32", CALLEE_HASH_VA,
     "direct call 0x2595d80 (node115-i3922-server-macro-2595d80, serialize 'hash')"),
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
            hits.extend(parse_obj_func(obj, "evm_tx_sig_ser19serialize_signed_tx"))
        if len(hits) != 1:
            raise ValueError(f"Expected 1 compiled evm_tx_sig_ser::serialize_signed_tx symbol, found {len(hits)}")
        if hits[0]["has_lsda"]:
            raise ValueError("Expected LSDA = None on reconstructed evm_tx_sig_ser::serialize_signed_tx")
        return hits[0]


def check_target_witnesses(tb: bytes) -> None:
    if len(tb) != TARGET_SIZE:
        raise ValueError(f"Target body length {len(tb)} != {TARGET_SIZE}")
    # 1. Prologue + inner tx call setup
    if tb[0x00:0x18] != bytes.fromhex("4156534883ec784889fb48897424084c8d7424084c89f6e8"):
        raise ValueError("Missing prologue (push r14/rbx; sub rsp,0x78) or inner-tx call opcode at +0x00..+0x18")
    # 2. Early-return check + Cow<Signature> bool-niche branch + RpcSignature copy + 'r' lea
    if tb[0x1C:0x97] != bytes.fromhex(
        "4885c074084883c4785b415ec3"
        "80bbf8000000027509488b83b8000000eb07488d83b8000000"
        "0fb650400f1040200f1048300f114c24680f11442458"
        "488d4c24380f10000f1048100f114424380f114c2448"
        "48c744241801000000488954242048c7442428010000004889542430"
        "4c89742410488b7c2408488d35"
    ):
        raise ValueError("Missing Cow<Signature> niche tag check, U256/parity copy, or 'r' setup at +0x1c..+0x97")
    # 3. 'r' len=1 + call, 's' setup + len=1 + call, 'yParity' setup + len=7 + call,
    #    'v' setup + len=1 + call, 'hash' setup + len=4 + call + epilogue
    segments = [
        (0x9B, 0xA1, "ba01000000e8", "'r' len=1 and call"),
        (0xA5, 0xBB, "4885c00f8573ffffff488d4c2458488b7c2408488d35", "'r' error check and 's' setup"),
        (0xBF, 0xC5, "ba01000000e8", "'s' len=1 and call"),
        (0xC9, 0xD5, "4885c00f854fffffff488d35", "'s' error check and 'yParity' lea"),
        (0xD9, 0xE9, "488d7c2410488d4c2418ba07000000e8", "'yParity' args (len=7) and call"),
        (0xED, 0xFE, "4885c00f852bffffff488d4c2428488d35", "'yParity' error check and 'v' setup"),
        (0x102, 0x10D, "488d7c2410ba01000000e8", "'v' args (len=1) and call"),
        (0x111, 0x129, "4885c00f8507ffffff4881c390000000488b7c2408488d35", "'v' error check and 'hash' (+0x90) setup"),
        (0x12D, 0x136, "ba040000004889d9e8", "'hash' len=4 and call"),
        (0x13A, 0x142, "4883c4785b415ec3", "epilogue (add rsp,0x78; pop rbx/r14; ret)"),
    ]
    for lo, hi, want_hex, label in segments:
        if tb[lo:hi] != bytes.fromhex(want_hex):
            raise ValueError(f"Byte mismatch in {label} at +0x{lo:x}..+0x{hi:x}")
    # 4. Verify all 11 RIP-relative 32-bit displacements resolve to exact target VAs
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

    for key_name, key_va, key_bytes in RODATA_KEYS:
        if read_va_bytes(data, secs, key_va, len(key_bytes)) != key_bytes:
            raise ValueError(f"Unexpected .rodata key '{key_name}' at 0x{key_va:x}")

    direct_e8 = find_rel32_sites(data, secs, TARGET_VA, b"\xe8")
    tail_e9 = find_rel32_sites(data, secs, TARGET_VA, b"\xe9")
    rela_refs = find_rela_dyn_refs(data, secs, TARGET_VA)
    if direct_e8 != [CALLER_SITE] or tail_e9 or rela_refs:
        raise ValueError(f"Unexpected callers: e8={[hex(x) for x in direct_e8]}, e9={tail_e9}, rela={rela_refs}")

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

    callee_specs = [
        ("inner_tx", CALLEE_INNER_VA, CALLEE_INNER_END, 33701, "node115-p12-legacy-tx-json-2961fa0"),
        ("u256_field", CALLEE_U256_VA, CALLEE_U256_END, 23311, "node115-i3924-eth-rpc-json-25b3530"),
        ("parity_field", CALLEE_PARITY_VA, CALLEE_PARITY_END, 22460, "node115-i3924-eth-rpc-json-250efb0"),
        ("hash_field", CALLEE_HASH_VA, CALLEE_HASH_END, 23065, "node115-i3922-server-macro-2595d80"),
    ]
    callees_meta = {}
    for label, cva, cend, cidx, cwin in callee_specs:
        ch = [(i, f) for i, f in enumerate(fdes) if f["start"] == cva]
        if len(ch) != 1 or ch[0][0] != cidx or ch[0][1]["end"] != cend:
            raise ValueError(f"Unexpected callee {label} FDE: {ch}")
        callees_meta[label] = {
            "va_start": f"0x{cva:x}",
            "va_end": f"0x{cend:x}",
            "bytes": cend - cva,
            "fde_index": cidx,
            "registered_window_id": cwin,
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
        "work_item": "RE-001-i3922-evm-rpc-tx-sig-flatten-298a000",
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
        "registered_in_byte_windows": True,
        "notes": (
            "Exact 322/322 B extent and 278/278 non-relocation byte match (278/322 = 86.34% raw-equal, "
            "relocation_qualified=True) across all eleven 4-byte RIP-relative relocation slots "
            "(5 .rodata keys 'r'/'s'/'yParity'/'v'/'hash' + 6 direct E8 calls to registered Eth RPC "
            "JSON serializers 0x2961fa0, 0x25b3530 x2, 0x250efb0 x2, 0x2595d80). Uses "
            "#![forbid(unsafe_code)] and zero external crates; compiled bytes are stored as plain "
            "UTF-8 hex (body.hex). The window "
            "is registered as sw1226-unknown-small-298a000 by another packet."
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
    for key_name, key_va, key_bytes in RODATA_KEYS:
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

    for cva, cend, cidx in (
        (CALLEE_INNER_VA, CALLEE_INNER_END, 33701),
        (CALLEE_U256_VA, CALLEE_U256_END, 23311),
        (CALLEE_PARITY_VA, CALLEE_PARITY_END, 22460),
        (CALLEE_HASH_VA, CALLEE_HASH_END, 23065),
    ):
        ch = [(i, f) for i, f in enumerate(fdes) if f["start"] == cva]
        if len(ch) != 1 or ch[0][0] != cidx or ch[0][1]["end"] != cend:
            raise ValueError(f"Callee FDE 0x{cva:x} mismatch: {ch}")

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
    if not res["relocation_qualified"] or res["non_relocation_bytes"] != 278 or res["equal_non_relocation_bytes"] != 278:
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
            ("inner_tx_call_disp", 0x18, 0x01, "target"),
            ("cow_niche_tag_2", 0x2F, 0x01, "target"),
            ("rodata_r_disp", 0x97, 0x01, "target"),
            ("rodata_yparity_disp", 0xD5, 0x01, "target"),
            ("hash_callee_disp", 0x136, 0x01, "target"),
            ("compiled_hash_offset_0x90", 0x11D, 0x01, "source"),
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
            f"11/11 external witnesses [5 .rodata keys + 6 direct E8 calls], "
            f"{len(direct_e8)} direct caller 0x{CALLER_SITE:x} in FDE {CALLER_FDE_IDX})"
        )
        if controls:
            print(f"OK: {len(rejected)}/7 single-byte tamper controls rejected:")
            for name, msg in rejected:
                print(f"  - {name}: {msg}")
    return res, len(direct_e8), len(rejected)


EXPECTED_OFFLINE_LOG_EXACT = ['$ cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-001-i3922-evm-rpc-tx-sig-flatten-298a000/harness/Cargo.toml', '', 'running 5 tests', 'test tests::borrowed_signature_niche_path_matches_owned ... ok', 'test tests::native_layouts_match_observed_sizes_and_offsets ... ok', 'test tests::owned_signature_path_succeeds_for_both_parities ... ok', 'test tests::rpc_signature_duplicates_parity_into_y_parity_and_v ... ok', 'test tests::ser_result_uses_null_pointer_optimization_for_ok ... ok', '', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '$ python3 -B research/work-items/RE-001-i3922-evm-rpc-tx-sig-flatten-298a000/verify.py --check --controls --rebuild', 'OK: 0x298a000..0x298a142 (322 B) verified against a6e2897cd051... (raw_equal=278/322, non_reloc=278/278, relocation_qualified=True, 11/11 external witnesses [5 .rodata keys + 6 direct E8 calls], 1 direct caller 0x22d9f92 in FDE 17216)', 'OK: 7/7 single-byte tamper controls rejected:', '  - prologue_sub_rsp_0x78: Missing prologue (push r14/rbx; sub rsp,0x78) or inner-tx call opcode at +0x00..+0x18', '  - inner_tx_call_disp: Witness disp at +0x18 (insn +0x17, direct call 0x2961fa0 (node115-p12-legacy-tx-json-2961fa0, inner tx map fields)) resolved to 0x2961fa1, expected 0x2961fa0', "  - cow_niche_tag_2: Missing Cow<Signature> niche tag check, U256/parity copy, or 'r' setup at +0x1c..+0x97", "  - rodata_r_disp: Witness disp at +0x97 (insn +0x94, .rodata JSON key 'r' (len 1)) resolved to 0x5ea960, expected 0x5ea95f", "  - rodata_yparity_disp: Witness disp at +0xd5 (insn +0xd2, .rodata JSON key 'yParity' (len 7)) resolved to 0x5ea957, expected 0x5ea958", "  - hash_callee_disp: Witness disp at +0x136 (insn +0x135, direct call 0x2595d80 (node115-i3922-server-macro-2595d80, serialize 'hash')) resolved to 0x2595d81, expected 0x2595d80", '  - compiled_hash_offset_0x90: relocation_qualified dropped to False (equal_non_reloc=277/278)']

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
