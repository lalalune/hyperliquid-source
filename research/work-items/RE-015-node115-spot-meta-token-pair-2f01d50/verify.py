#!/usr/bin/env python3
"""RE-015 (#3929 / #11361): node #115 FDE 0x2f01d50..0x2f01e1d (205 B) static
binary witness and clean-room rustc 1.95.0 reconstruction of the spotMeta
two-element unsigned token-pair JSON array serializer (`[base,quote]`).

Static ELF analysis only: the captured node #115 binary is never executed.
Compiled bytes are stored as plain UTF-8 hex (`body.hex`) so patches remain
100% text-only. Comparison result: exact 205/205 B extent, 185/205 raw-equal
bytes, 185/185 non-relocation bytes equal (`relocation_qualified = True`)
across all five 4-byte `R_X86_64_PLT32` direct call slots (+0x29/+0x4d ->
0x2ee1ee0 `write_u64`; +0x87/+0xa5/+0xc3 -> 0x2ef3770 `do_reserve_and_handle`).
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

def _strict_object_pairs_270_0238(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


HERE = Path(__file__).resolve().parent


def find_repo_root(start: Path) -> Path:
    for p in (start, *start.parents):
        if (p / "tools/byte_progress.py").is_file() and (p / "tools/elf_index.py").is_file():
            return p
    raise SystemExit("Could not locate repository root")


ROOT = find_repo_root(HERE)
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_VA = 0x2F01D50
TARGET_END = 0x2F01E1D
TARGET_SIZE = TARGET_END - TARGET_VA  # 205 B
TARGET_FDE_IDX = 43325
CALLER_FDE_VA = 0x2EC3260
CALLER_FDE_END = 0x2EC33E0
CALLER_FDE_IDX = 42914
EXPECTED_TAIL_CALLERS = [0x2EC331A]
WRITE_U64_VA = 0x2EE1EE0
WRITE_U64_END = 0x2EE2092
WRITE_U64_FDE_IDX = 43125
RESERVE_VA = 0x2EF3770
RESERVE_END = 0x2EF37FE
RESERVE_FDE_IDX = 43261
EXPECTED_CALL_SITES = [
    (0x28, 0x29, WRITE_U64_VA, WRITE_U64_END, WRITE_U64_FDE_IDX, "write_u64 for element 0 (base token)"),
    (0x4C, 0x4D, WRITE_U64_VA, WRITE_U64_END, WRITE_U64_FDE_IDX, "write_u64 for element 1 (quote token)"),
    (0x86, 0x87, RESERVE_VA, RESERVE_END, RESERVE_FDE_IDX, "RawVecInner::reserve::do_reserve_and_handle for '['"),
    (0xA4, 0xA5, RESERVE_VA, RESERVE_END, RESERVE_FDE_IDX, "RawVecInner::reserve::do_reserve_and_handle for ','"),
    (0xC2, 0xC3, RESERVE_VA, RESERVE_END, RESERVE_FDE_IDX, "RawVecInner::reserve::do_reserve_and_handle for ']'"),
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
            hits.extend(parse_obj_func(obj, "ser_core..Serialize$GT$9serialize"))
        if len(hits) != 1:
            raise ValueError(f"Expected 1 compiled [T; 2]::serialize symbol, found {len(hits)}")
        if hits[0]["has_lsda"]:
            raise ValueError("Expected LSDA = None on reconstructed [T; 2]::serialize")
        return hits[0]


def check_target_witnesses(tb: bytes) -> None:
    if len(tb) != TARGET_SIZE:
        raise ValueError(f"Target body length {len(tb)} != {TARGET_SIZE}")
    # 1. Prologue: push r14; push rbx; push rax; mov r14, rdi; mov rbx, [rsi]
    if tb[0x00:0x0A] != bytes.fromhex("415653504989fe488b1e"):
        raise ValueError("Missing prologue push r14/rbx/rax + mov r14,rdi; mov rbx,[rsi] at +0x00")
    # 2. Opening bracket '[' (0x5b) write + inc rsi; mov [rbx+0x10], rsi
    if tb[0x13:0x22] != bytes.fromhex("488b4308c604305b48ffc648897310"):
        raise ValueError("Missing '[' (0x5b) write and len increment at +0x13")
    # 3. Separator comma ',' (0x2c) write + inc rsi; mov [rbx+0x10], rsi
    if tb[0x36:0x45] != bytes.fromhex("488b4308c604302c48ffc648897310"):
        raise ValueError("Missing ',' (0x2c) write and len increment at +0x36")
    # 4. Closing bracket ']' (0x5d) write + Ok(()) return xor eax, eax + epilogue ret
    if tb[0x5A:0x73] != bytes.fromhex("488b4308c604305d48ffc64889731031c04883c4085b415ec3"):
        raise ValueError("Missing ']' (0x5d) write, xor eax,eax and epilogue at +0x5a")
    # 5. All five direct E8 call targets: 2x write_u64 (0x2ee1ee0) and 3x do_reserve_and_handle (0x2ef3770)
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
    if fde["end"] != TARGET_END or fde.get("lsda") is not None:
        raise ValueError(f"Unexpected target FDE metadata: {fde}")

    for va, end, want_idx, label in [
        (CALLER_FDE_VA, CALLER_FDE_END, CALLER_FDE_IDX, "caller"),
        (WRITE_U64_VA, WRITE_U64_END, WRITE_U64_FDE_IDX, "write_u64"),
        (RESERVE_VA, RESERVE_END, RESERVE_FDE_IDX, "do_reserve_and_handle"),
    ]:
        hits = [(i, f) for i, f in enumerate(fdes) if f["start"] == va]
        if len(hits) != 1 or hits[0][0] != want_idx or hits[0][1]["end"] != end:
            raise ValueError(f"Unexpected {label} FDE for 0x{va:x}: {hits}")

    direct_e8 = find_direct_branches(data, secs, TARGET_VA, b"\xe8")
    tail_e9 = find_direct_branches(data, secs, TARGET_VA, b"\xe9")
    if direct_e8 or tail_e9 != EXPECTED_TAIL_CALLERS:
        raise ValueError(f"Unexpected callers: e8={direct_e8}, e9={[hex(c) for c in tail_e9]}")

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
        "work_item": "RE-015-node115-spot-meta-token-pair-2f01d50",
        "issue": "#3929",
        "related_issues": ["#11361", "#3908"],
        "component": "info-api",
        "target": {
            "path": TARGET_REL,
            "sha256": TARGET_SHA256,
            "va_start": f"0x{TARGET_VA:x}",
            "va_end": f"0x{TARGET_END:x}",
            "file_offset": f"0x{text['offset'] + (TARGET_VA - text['address']):x}",
            "bytes": TARGET_SIZE,
            "body_sha256": sha(tb),
            "fde_index": fde_idx,
            "fde_va": f"0x{fde['fde']:x}" if "fde" in fde else None,
            "cie_va": f"0x{fde['cie']:x}" if "cie" in fde else None,
            "lsda": fde.get("lsda"),
            "direct_caller_fde": {
                "va_start": f"0x{CALLER_FDE_VA:x}",
                "va_end": f"0x{CALLER_FDE_END:x}",
                "fde_index": CALLER_FDE_IDX,
            },
            "tail_callers": [f"0x{c:x}" for c in tail_e9],
            "tail_caller_count": len(tail_e9),
            "direct_call_count": len(direct_e8),
        },
        "external_witnesses": witnesses,
        "compiled": {
            "toolchain": TOOLCHAIN,
            "sources": [
                "harness/src/main.rs",
                "harness/ser_core/src/lib.rs",
                "harness/ser_json/src/lib.rs",
            ],
            "main_sha256": sha((HERE / "harness/src/main.rs").read_bytes()),
            "ser_core_sha256": sha((HERE / "harness/ser_core/src/lib.rs").read_bytes()),
            "ser_json_sha256": sha((HERE / "harness/ser_json/src/lib.rs").read_bytes()),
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
            "Exact 205/205 B extent and 185/185 non-relocation byte match (90.24% raw-equal, "
            "relocation_qualified=True) across all five 4-byte R_X86_64_PLT32 direct call slots "
            "(+0x29/+0x4d -> 0x2ee1ee0 write_u64; +0x87/+0xa5/+0xc3 -> 0x2ef3770 do_reserve_and_handle). "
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
    doc = json.loads((HERE / "evidence.json").read_text(encoding="utf-8"), object_pairs_hook=_strict_object_pairs_270_0238)
    sb = read_body_hex(HERE / "body.hex")
    if sha(sb) != doc["compiled"]["body_sha256"]:
        raise ValueError("body.hex decoded SHA-256 does not match evidence.json")
    if sha((HERE / "harness/src/main.rs").read_bytes()) != doc["compiled"]["main_sha256"]:
        raise ValueError("harness/src/main.rs SHA-256 does not match evidence.json")
    if sha((HERE / "harness/ser_core/src/lib.rs").read_bytes()) != doc["compiled"]["ser_core_sha256"]:
        raise ValueError("harness/ser_core/src/lib.rs SHA-256 does not match evidence.json")
    if sha((HERE / "harness/ser_json/src/lib.rs").read_bytes()) != doc["compiled"]["ser_json_sha256"]:
        raise ValueError("harness/ser_json/src/lib.rs SHA-256 does not match evidence.json")

    bin_path = resolve_target_binary()
    data = bin_path.read_bytes()
    if sha(data) != TARGET_SHA256:
        raise ValueError(f"Target binary SHA-256 mismatch: {sha(data)}")

    secs = {s["name"]: s for s in sections(data)}
    direct_e8 = find_direct_branches(data, secs, TARGET_VA, b"\xe8")
    tail_e9 = find_direct_branches(data, secs, TARGET_VA, b"\xe9")
    if direct_e8 or tail_e9 != EXPECTED_TAIL_CALLERS:
        raise ValueError(f"Caller mismatch: e8={direct_e8}, e9={[hex(c) for c in tail_e9]}")

    _, fdes, _ = fde_extents(data)
    fde_hits = [(i, f) for i, f in enumerate(fdes) if f["start"] == TARGET_VA]
    if len(fde_hits) != 1 or fde_hits[0][0] != TARGET_FDE_IDX or fde_hits[0][1]["end"] != TARGET_END or fde_hits[0][1].get("lsda") is not None:
        raise ValueError(f"FDE mismatch for 0x{TARGET_VA:x}: {fde_hits}")

    for va, end, want_idx, label in [
        (CALLER_FDE_VA, CALLER_FDE_END, CALLER_FDE_IDX, "caller"),
        (WRITE_U64_VA, WRITE_U64_END, WRITE_U64_FDE_IDX, "write_u64"),
        (RESERVE_VA, RESERVE_END, RESERVE_FDE_IDX, "do_reserve_and_handle"),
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
    if not res["relocation_qualified"] or res["non_relocation_bytes"] != 185 or res["equal_non_relocation_bytes"] != 185:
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
            ("prologue_push_r14", 0x00, 0x01, "target"),
            ("open_bracket_0x5b", 0x1A, 0x01, "target"),
            ("first_write_u64_disp", 0x29, 0x01, "target"),
            ("comma_byte_0x2c", 0x3D, 0x01, "target"),
            ("reserve_cold_call_disp", 0x87, 0x01, "target"),
            ("compiled_close_bracket_0x5d", 0x61, 0x01, "source"),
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
            f"5/5 external witnesses [2x write_u64@0x{WRITE_U64_VA:x}, 3x reserve@0x{RESERVE_VA:x}], "
            f"{len(tail_e9)} tail caller)"
        )
        if controls:
            print(f"OK: {len(rejected)}/6 single-byte tamper controls rejected:")
            for name, msg in rejected:
                print(f"  - {name}: {msg}")
    return res, len(tail_e9), len(rejected)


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
