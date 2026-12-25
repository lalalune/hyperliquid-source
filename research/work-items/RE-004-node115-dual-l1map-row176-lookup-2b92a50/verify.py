#!/usr/bin/env python3
"""RE-004 (#3908 / #3929 / #3906): node #115 FDE 0x2b92a50..0x2b92be6 (406 B)
static binary witness and clean-room rustc 1.95.0 reconstruction of the dual
L1Map<u64, Row176> fallback lookup helper.

Static ELF analysis only: the captured node #115 binary is never executed.
Compiled bytes are stored as plain UTF-8 hex (`body.hex`) so patches remain
100% text-only. Comparison result: exact 406/406 B extent, 395/406 raw-equal
bytes, 394/394 non-relocation bytes equal (`relocation_qualified = True`)
across all three 4-byte `R_X86_64_PLT32` direct call slots (+0xac -> 0x24cb0a0,
+0x111 -> 0x35bf460, +0x147 -> 0x4556410). Does not edit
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
    for p in (start, *start.parents):
        if (p / "tools/byte_progress.py").is_file() and (p / "tools/elf_index.py").is_file():
            return p
    raise SystemExit("Could not locate repository root")


ROOT = find_repo_root(HERE)
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_VA = 0x2B92A50
TARGET_END = 0x2B92BE6
TARGET_SIZE = TARGET_END - TARGET_VA  # 406 B
TARGET_FDE_IDX = 37515
TARGET_FDE_VA = 0xD81D54
TARGET_CIE_VA = 0xCA6ED8
CALLER_FDE_VA = 0x296A390
CALLER_FDE_END = 0x296CF96
CALLER_FDE_IDX = 33726
EXPECTED_DIRECT_CALLERS = [0x296BA1E]

PRIMARY_VEC_VA = 0x24CB0A0
PRIMARY_VEC_END = 0x24CB1D4
PRIMARY_VEC_FDE_IDX = 21935

FALLBACK_BTREE_VA = 0x35BF460
FALLBACK_BTREE_END = 0x35BF4F2
FALLBACK_BTREE_FDE_IDX = 48564

FALLBACK_VEC_VA = 0x4556410
FALLBACK_VEC_END = 0x4556544
FALLBACK_VEC_FDE_IDX = 83543

EXPECTED_CALL_SITES = [
    (0xAB, 0xAC, PRIMARY_VEC_VA, PRIMARY_VEC_END, PRIMARY_VEC_FDE_IDX,
     "primary L1Map Small VecDeque::binary_search_by (node115-alt-l1map-rows-24cb0a0)"),
    (0x110, 0x111, FALLBACK_BTREE_VA, FALLBACK_BTREE_END, FALLBACK_BTREE_FDE_IDX,
     "fallback L1Map Large NodeRef::search_tree (node115-w20-sysroot-mono-35bf460)"),
    (0x146, 0x147, FALLBACK_VEC_VA, FALLBACK_VEC_END, FALLBACK_VEC_FDE_IDX,
     "fallback L1Map Small VecDeque::binary_search_by (node115-alt-l1map-rows-4556410)"),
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


def find_direct_branches(data: bytes, secs: dict, target_va: int, opcode: bytes) -> list:
    text = secs[".text"]
    tva = text["address"]
    tbytes = data[text["offset"]:text["offset"] + text["size"]]
    sites = []
    pos = 0
    end = len(tbytes) - 5
    while True:
        idx = tbytes.find(opcode, pos)
        if idx < 0 or idx > end:
            break
        disp = struct.unpack_from("<i", tbytes, idx + 1)[0]
        if tva + idx + 5 + disp == target_va:
            sites.append(tva + idx)
        pos = idx + 1
    return sites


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
            hits.extend(parse_obj_func(obj, "dual_lookup10lookup_row"))
        if len(hits) != 1:
            raise ValueError(f"Expected 1 compiled dual_lookup::lookup_row symbol, found {len(hits)}")
        if hits[0]["has_lsda"]:
            raise ValueError("Expected LSDA = None on reconstructed dual_lookup::lookup_row")
        return hits[0]


def check_target_witnesses(tb: bytes) -> None:
    if len(tb) != TARGET_SIZE:
        raise ValueError(f"Target body length {len(tb)} != {TARGET_SIZE}")
    # 1. Prologue: push r15/r14/r12/rbx; sub rsp, 0x38; save rdx/rsi/rdi + spill key at [rsp+0x10]
    if tb[0x00:0x19] != bytes.fromhex("415741564154534883ec384989d74989f64889fb4889542410"):
        raise ValueError("Missing prologue (push r15/r14/r12/rbx; sub rsp,0x38; spill [rsp+0x10]) at +0x00")
    # 2. Primary L1Map discriminant check: mov r12,[rsi]; mov rax,r12; neg rax; jno +0x7f
    if tb[0x19:0x24] != bytes.fromhex("4c8b264c89e048f7d8717f"):
        raise ValueError("Missing primary L1Map niche discriminant check (neg rax; jno) at +0x19")
    # 3. Fallback header: movabs rax, 1<<63; mov r14, [r14+0x20]; mov [rsp+0x8], r15; mov r15,[r14]; cmp r15,rax
    if tb[0xDE:0xF7] != bytes.fromhex("48b800000000000000804d8b76204c897c24084d8b3e4939c7"):
        raise ValueError("Missing fallback &L1Map dereference ([r14+0x20]) and discriminant check at +0xde")
    # 4. Err(V9) write ([rbx+1]=9, [rbx]=1) and epilogue (mov rax,rbx; add rsp,0x38; pops; ret)
    if tb[0x17F:0x196] != bytes.fromhex("c6430109b00188034889d84883c4385b415c415e415fc3"):
        raise ValueError("Missing Err(0x09) store and epilogue at +0x17f")
    # 5. All three direct E8 call targets
    for insn_off, rel_off, want_va, _, _, label in EXPECTED_CALL_SITES:
        if tb[insn_off] != 0xE8:
            raise ValueError(f"Missing E8 direct call at +0x{insn_off:x} ({label})")
        disp = struct.unpack_from("<i", tb, rel_off)[0]
        got_va = TARGET_VA + rel_off + 4 + disp
        if got_va != want_va:
            raise ValueError(f"Direct call at +0x{insn_off:x} resolved to 0x{got_va:x}, expected 0x{want_va:x}")


def generate() -> None:
    bin_path = resolve_target_binary()
    data = bin_path.read_bytes()
    if sha(data) != TARGET_SHA256:
        raise ValueError(f"Target SHA-256 mismatch: {sha(data)}")
    secs = {s["name"]: s for s in sections(data)}
    text = secs[".text"]
    tb = data[text["offset"] + (TARGET_VA - text["address"]):text["offset"] + (TARGET_END - text["address"])]
    check_target_witnesses(tb)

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

    for va, end, want_idx, label in [
        (CALLER_FDE_VA, CALLER_FDE_END, CALLER_FDE_IDX, "caller"),
        (PRIMARY_VEC_VA, PRIMARY_VEC_END, PRIMARY_VEC_FDE_IDX, "primary_vec_binary_search_by"),
        (FALLBACK_BTREE_VA, FALLBACK_BTREE_END, FALLBACK_BTREE_FDE_IDX, "fallback_btree_search_tree"),
        (FALLBACK_VEC_VA, FALLBACK_VEC_END, FALLBACK_VEC_FDE_IDX, "fallback_vec_binary_search_by"),
    ]:
        hits = [(i, f) for i, f in enumerate(fdes) if f["start"] == va]
        if len(hits) != 1 or hits[0][0] != want_idx or hits[0][1]["end"] != end:
            raise ValueError(f"Unexpected {label} FDE for 0x{va:x}: {hits}")

    direct_e8 = find_direct_branches(data, secs, TARGET_VA, b"\xe8")
    tail_e9 = find_direct_branches(data, secs, TARGET_VA, b"\xe9")
    if direct_e8 != EXPECTED_DIRECT_CALLERS or tail_e9:
        raise ValueError(f"Unexpected callers: e8={[hex(c) for c in direct_e8]}, e9={[hex(c) for c in tail_e9]}")

    built = rebuild_object()
    sb = built["body"]
    (HERE / "body.hex").write_text(format_hex(sb), encoding="utf-8")

    res = compare(sb, tb, built["relocations"])
    if not res["relocation_qualified"]:
        raise ValueError(f"Expected relocation_qualified=True, got {res}")

    witnesses = []
    for (insn_off, rel_off, tgt_va, tgt_end, tgt_idx, role), rel in zip(EXPECTED_CALL_SITES, built["relocations"]):
        if rel["offset"] != rel_off:
            raise ValueError(f"Relocation offset mismatch: {rel} vs 0x{rel_off:x}")
        witnesses.append({
            "offset": rel_off,
            "insn_offset": insn_off,
            "kind": rel["kind"],
            "kind_name": "R_X86_64_PLT32",
            "width": rel["width"],
            "addend": rel["addend"],
            "target_va": f"0x{tgt_va:x}",
            "target_end": f"0x{tgt_end:x}",
            "target_fde_index": tgt_idx,
            "role": role,
        })

    doc = {
        "work_item": "RE-004-node115-dual-l1map-row176-lookup-2b92a50",
        "issue": "#3908",
        "related_issues": ["#3929", "#3906"],
        "component": "assets",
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
            "direct_caller_fde": {
                "va_start": f"0x{CALLER_FDE_VA:x}",
                "va_end": f"0x{CALLER_FDE_END:x}",
                "fde_index": CALLER_FDE_IDX,
            },
            "direct_callers": [f"0x{c:x}" for c in direct_e8],
            "direct_call_count": len(direct_e8),
            "tail_call_count": len(tail_e9),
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
            "Exact 406/406 B extent and 394/394 non-relocation byte match (395/406 = 97.29% raw-equal, "
            "relocation_qualified=True) across all three 4-byte R_X86_64_PLT32 direct call slots "
            "(+0xac -> 0x24cb0a0 primary VecDeque::binary_search_by; +0x111 -> 0x35bf460 fallback "
            "NodeRef::search_tree; +0x147 -> 0x4556410 fallback VecDeque::binary_search_by). "
            "Byte +276 inside relocation +273..+277 is 0x00 in both the zero-initialized object slot "
            "and linked displacement 0x00a2c8fb. Uses #![forbid(unsafe_code)] and zero external crates; "
            "compiled bytes are stored as plain UTF-8 hex (body.hex). The window is registered in "
            "research/byte-windows/pr-triage-a-dual-l1map-row176-lookup-2b92a50.json."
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
    direct_e8 = find_direct_branches(data, secs, TARGET_VA, b"\xe8")
    tail_e9 = find_direct_branches(data, secs, TARGET_VA, b"\xe9")
    if direct_e8 != EXPECTED_DIRECT_CALLERS or tail_e9:
        raise ValueError(f"Caller mismatch: e8={[hex(c) for c in direct_e8]}, e9={[hex(c) for c in tail_e9]}")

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

    for va, end, want_idx, label in [
        (CALLER_FDE_VA, CALLER_FDE_END, CALLER_FDE_IDX, "caller"),
        (PRIMARY_VEC_VA, PRIMARY_VEC_END, PRIMARY_VEC_FDE_IDX, "primary_vec_binary_search_by"),
        (FALLBACK_BTREE_VA, FALLBACK_BTREE_END, FALLBACK_BTREE_FDE_IDX, "fallback_btree_search_tree"),
        (FALLBACK_VEC_VA, FALLBACK_VEC_END, FALLBACK_VEC_FDE_IDX, "fallback_vec_binary_search_by"),
    ]:
        hits = [(i, f) for i, f in enumerate(fdes) if f["start"] == va]
        if len(hits) != 1 or hits[0][0] != want_idx or hits[0][1]["end"] != end:
            raise ValueError(f"{label} FDE mismatch for 0x{va:x}: {hits}")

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
    if not res["relocation_qualified"] or res["non_relocation_bytes"] != 394 or res["equal_non_relocation_bytes"] != 394:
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
            ("prologue_sub_rsp_0x38", 0x0A, 0x01, "target"),
            ("primary_neg_discriminant", 0x1F, 0x01, "target"),
            ("primary_vec_call_disp", 0xAC, 0x01, "target"),
            ("fallback_ptr_offset_0x20", 0xEB, 0x01, "target"),
            ("fallback_btree_search_call_disp", 0x111, 0x01, "target"),
            ("fallback_vec_call_disp", 0x147, 0x01, "target"),
            ("compiled_err_variant_0x09", 0x182, 0x01, "source"),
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
            f"3/3 external witnesses [0x{PRIMARY_VEC_VA:x}, 0x{FALLBACK_BTREE_VA:x}, 0x{FALLBACK_VEC_VA:x}], "
            f"{len(direct_e8)} direct caller)"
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
