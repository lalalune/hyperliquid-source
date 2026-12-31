#!/usr/bin/env python3
"""RE-010 (#3924 / #3919): node #115 FDE 0x3bee3a0..0x3bee48d (237 B) static
binary witness and clean-room rustc 1.95.0 reconstruction of the L1Map
values-fold accumulator entry.

Static ELF analysis only: the captured node #115 binary is never executed.
Comparison result: exact 237/237 B extent, 233/237 raw-equal bytes, 233/233
non-relocation bytes equal (relocation_qualified = True) across the single
four-byte R_X86_64_PLT32 direct call slot (+228..+232 -> 0x37c0340).
The window is registered in
research/byte-windows/pr-triage-a-action-dispatch-l1map-fold-3bee3a0.json.
"""
import argparse
import hashlib
import json
import os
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
TARGET_VA = 0x3BEE3A0
TARGET_END = 0x3BEE48D
TARGET_SIZE = TARGET_END - TARGET_VA  # 237 B
GOT_SLOT_SELF = 0x64E7EB0
EXPECTED_GOT_CALLERS = [0x2C70A01, 0x5600521, 0x5601391]
CALLEE_VA = 0x37C0340
CALLEE_END = 0x37C0738
CALLEE_FDE_IDX = 55406
RELOC_INSN_OFFSET = 0xE3
RELOC_OFFSET = 228  # 0xe4
RELOC_KIND_PLT32 = 4
RELOC_ADDEND = -4
TOOLCHAIN = "rustc 1.95.0 (59807616e 2026-04-14)"

# Exact x86-64 ELF relocation field widths by r_type (never hardcoded blindly).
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


def parse_rela_relative(data: bytes, secs: dict) -> dict:
    rela = secs[".rela.dyn"]
    rel_map = {}
    off0 = rela["offset"]
    for off in range(off0, off0 + rela["size"], 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, off)
        if (r_info & 0xFFFFFFFF) == 8:  # R_X86_64_RELATIVE
            rel_map[r_offset] = r_addend
    return rel_map


def find_got_callers(data: bytes, secs: dict, got_slot: int) -> list:
    text = secs[".text"]
    tva = text["address"]
    tbytes = data[text["offset"]:text["offset"] + text["size"]]
    callers = []
    pos = 0
    end = len(tbytes) - 6
    while True:
        idx = tbytes.find(b"\xff", pos)
        if idx < 0 or idx > end:
            break
        if tbytes[idx + 1] in (0x15, 0x25):
            disp = struct.unpack_from("<i", tbytes, idx + 2)[0]
            if tva + idx + 6 + disp == got_slot:
                callers.append(tva + idx)
        pos = idx + 1
    return callers


def parse_obj_func(obj_path: Path, name_needle: str) -> dict:
    """Minimal pure-stdlib ELF64 relocatable object parser for func bytes + .rela."""
    buf = obj_path.read_bytes()
    if buf[:4] != b"\x7fELF" or buf[4] != 2 or buf[5] != 1:
        raise ValueError("Not a little-endian ELF64 object")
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

    symtab = next(s for s in shdrs if s["type"] == 2)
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
                            "symbol": sym_name(r_info >> 32),
                        })
        matches.append({"symbol": name, "section": sec["name"], "body": body, "relocations": relocs})
    if len(matches) != 1:
        raise ValueError(f"Expected 1 symbol matching {name_needle!r}, found {len(matches)}")
    return matches[0]


def rebuild_object() -> dict:
    src_rs = HERE / "harness/src/lib.rs"
    with tempfile.TemporaryDirectory() as td:
        obj = Path(td) / "hl_action_l1map_fold.o"
        cmd = [
            "rustc", "+1.95.0",
            "--crate-type=lib",
            "--crate-name=hl_action_l1map_fold",
            "--edition=2021",
            "--target", "x86_64-unknown-linux-gnu",
            "-C", "opt-level=3",
            "-C", "overflow-checks=on",
            "-C", "relocation-model=pic",
            "--emit=obj",
            "-o", str(obj),
            str(src_rs),
        ]
        subprocess.run(cmd, check=True)
        return parse_obj_func(obj, "map_values_fold")


def check_target_witnesses(tb: bytes) -> None:
    if len(tb) != TARGET_SIZE:
        raise ValueError(f"Target body length {len(tb)} != {TARGET_SIZE}")
    # 1. 0x68-byte stack frame for c_val (+0x00), FoldCtx (+0x08..+0x20), L1Values (+0x20..+0x68)
    if tb[0x00:0x04] != bytes.fromhex("4883ec68"):
        raise ValueError("Missing stack frame allocation sub rsp, 0x68 at +0x00")
    # 2. L1Map niche discrimination (neg rdx; jno +0x25 -> Flat branch)
    if tb[0x0E:0x13] != bytes.fromhex("48f7da7125"):
        raise ValueError("Missing L1Map niche check neg rdx; jno +0x25 at +0x0e")
    # 3. VecDeque head wrap cmovae + 40-byte element stride scaling (x5 then x8)
    if tb[0x4B:0x4F] != bytes.fromhex("4c0f43c0"):
        raise ValueError("Missing VecDeque head-wrap cmovae r8, rax at +0x4b")
    if tb[0x76:0x7E] != bytes.fromhex("488d14924c8d0cd7"):
        raise ValueError("Missing 40-byte element stride LEA sequence at +0x76")
    # 4. Flat iterator variant discriminant 2 (mov r10d, 0x2)
    if tb[0x8E:0x94] != bytes.fromhex("41ba02000000"):
        raise ValueError("Missing Flat iterator discriminant mov r10d, 0x2 at +0x8e")
    # 5. Zero accumulator init (xor esi, esi) + direct call to 0x37c0340 + epilogue
    if tb[0xE1:0xE3] != bytes.fromhex("31f6"):
        raise ValueError("Missing zero initial accumulator xor esi, esi at +0xe1")
    if tb[RELOC_INSN_OFFSET] != 0xE8:
        raise ValueError("Missing E8 direct relative call at +0xe3")
    disp = struct.unpack_from("<i", tb, RELOC_OFFSET)[0]
    callee = TARGET_VA + RELOC_OFFSET + 4 + disp
    if callee != CALLEE_VA:
        raise ValueError(f"Direct call at +0xe3 resolved to 0x{callee:x}, expected 0x{CALLEE_VA:x}")
    if tb[0xE8:0xED] != bytes.fromhex("4883c468c3"):
        raise ValueError("Missing epilogue add rsp, 0x68; ret at +0xe8")


def generate() -> None:
    bin_path = resolve_target_binary()
    data = bin_path.read_bytes()
    if sha(data) != TARGET_SHA256:
        raise ValueError(f"Target SHA-256 mismatch: {sha(data)}")
    secs = {s["name"]: s for s in sections(data)}
    rel_map = parse_rela_relative(data, secs)
    text = secs[".text"]
    tb = data[text["offset"] + (TARGET_VA - text["address"]):text["offset"] + (TARGET_END - text["address"])]
    check_target_witnesses(tb)

    _, fdes, _ = fde_extents(data)
    fde_hits = [(i, f) for i, f in enumerate(fdes) if f["start"] == TARGET_VA]
    if len(fde_hits) != 1:
        raise ValueError(f"Expected 1 FDE at 0x{TARGET_VA:x}, found {len(fde_hits)}")
    fde_idx, fde = fde_hits[0]
    if fde["end"] != TARGET_END or fde.get("lsda") is not None:
        raise ValueError(f"Unexpected FDE metadata: {fde}")

    callee_hits = [(i, f) for i, f in enumerate(fdes) if f["start"] == CALLEE_VA]
    if len(callee_hits) != 1 or callee_hits[0][0] != CALLEE_FDE_IDX or callee_hits[0][1]["end"] != CALLEE_END:
        raise ValueError(f"Unexpected callee FDE for 0x{CALLEE_VA:x}: {callee_hits}")

    if rel_map.get(GOT_SLOT_SELF) != TARGET_VA:
        raise ValueError(f"Self GOT 0x{GOT_SLOT_SELF:x} mismatch")
    callers = find_got_callers(data, secs, GOT_SLOT_SELF)
    if callers != EXPECTED_GOT_CALLERS:
        raise ValueError(f"Unexpected GOT callers: {[hex(c) for c in callers]}")

    built = rebuild_object()
    sb = built["body"]
    (HERE / "body.bin").write_bytes(sb)

    res = compare(sb, tb, built["relocations"])
    if not res["relocation_qualified"]:
        raise ValueError(f"Expected relocation_qualified=True, got {res}")

    doc = {
        "work_item": "RE-010-node115-l1map-fold-entry-3bee3a0",
        "issue": "#3924",
        "related_issues": ["#3919"],
        "component": "action-dispatch",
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
            "got_slot": f"0x{GOT_SLOT_SELF:x}",
            "got_callers": [f"0x{c:x}" for c in callers],
            "got_caller_count": len(callers),
        },
        "external_witnesses": [
            {
                "offset": RELOC_OFFSET,
                "insn_offset": RELOC_INSN_OFFSET,
                "kind": RELOC_KIND_PLT32,
                "kind_name": "R_X86_64_PLT32",
                "width": RELOC_WIDTH_BY_KIND[RELOC_KIND_PLT32],
                "addend": RELOC_ADDEND,
                "target_va": f"0x{CALLEE_VA:x}",
                "target_end": f"0x{CALLEE_END:x}",
                "target_fde_index": CALLEE_FDE_IDX,
                "role": "Out-of-line L1Map values fold accumulator loop (24 B value stride, 40 B deque entry stride)",
            }
        ],
        "compiled": {
            "toolchain": TOOLCHAIN,
            "source": "harness/src/lib.rs",
            "source_sha256": sha((HERE / "harness/src/lib.rs").read_bytes()),
            "body_path": "body.bin",
            "body_sha256": sha(sb),
            "symbol": built["symbol"],
            "bytes": len(sb),
            "build_command": [
                "rustc", "+1.95.0", "--crate-type=lib", "--crate-name=hl_action_l1map_fold",
                "--edition=2021", "--target", "x86_64-unknown-linux-gnu",
                "-C", "opt-level=3", "-C", "overflow-checks=on",
                "-C", "relocation-model=pic", "--emit=obj", "harness/src/lib.rs",
            ],
            "relocations": built["relocations"],
        },
        "comparison": res,
        "relocation_qualified": bool(res["relocation_qualified"]),
        "registered_in_byte_windows": True,
        "notes": (
            "Exact 237/237 B extent and 233/233 non-relocation byte match (98.31% raw-equal, "
            "relocation_qualified=True) across the single 4-byte R_X86_64_PLT32 direct call "
            "slot (+228..+232 -> 0x37c0340). Uses #![forbid(unsafe_code)] and zero external crates. "
            "The accumulator loop 0x37c0340..0x37c0738 is modeled as an out-of-line boundary; "
            "the window is registered in research/byte-windows/pr-triage-a-action-dispatch-l1map-fold-3bee3a0.json."
        ),
    }
    (HERE / "evidence.json").write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Generated body.bin ({len(sb)} B) and evidence.json; relocation_qualified={res['relocation_qualified']}")


def verify(rebuild: bool = False, controls: bool = True, quiet: bool = False):
    doc = json.loads((HERE / "evidence.json").read_text(encoding="utf-8"))
    sb = (HERE / "body.bin").read_bytes()
    if sha(sb) != doc["compiled"]["body_sha256"]:
        raise ValueError("body.bin SHA-256 does not match evidence.json")
    if sha((HERE / "harness/src/lib.rs").read_bytes()) != doc["compiled"]["source_sha256"]:
        raise ValueError("harness/src/lib.rs SHA-256 does not match evidence.json")

    bin_path = resolve_target_binary()
    data = bin_path.read_bytes()
    if sha(data) != TARGET_SHA256:
        raise ValueError(f"Target binary SHA-256 mismatch: {sha(data)}")

    secs = {s["name"]: s for s in sections(data)}
    rel_map = parse_rela_relative(data, secs)
    if rel_map.get(GOT_SLOT_SELF) != TARGET_VA:
        raise ValueError(f"GOT slot 0x{GOT_SLOT_SELF:x} does not point to 0x{TARGET_VA:x}")

    callers = find_got_callers(data, secs, GOT_SLOT_SELF)
    if callers != EXPECTED_GOT_CALLERS:
        raise ValueError(f"GOT callers mismatch: {[hex(c) for c in callers]}")

    _, fdes, _ = fde_extents(data)
    fde_hits = [f for f in fdes if f["start"] == TARGET_VA]
    if len(fde_hits) != 1 or fde_hits[0]["end"] != TARGET_END or fde_hits[0].get("lsda") is not None:
        raise ValueError(f"FDE mismatch for 0x{TARGET_VA:x}: {fde_hits}")

    callee_hits = [(i, f) for i, f in enumerate(fdes) if f["start"] == CALLEE_VA]
    if len(callee_hits) != 1 or callee_hits[0][0] != CALLEE_FDE_IDX or callee_hits[0][1]["end"] != CALLEE_END:
        raise ValueError(f"Callee FDE mismatch for 0x{CALLEE_VA:x}: {callee_hits}")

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
    if not res["relocation_qualified"] or res["raw_equal_bytes"] != 233 or res["non_relocation_bytes"] != 233:
        raise ValueError(f"Comparison mismatch: {res}")

    if rebuild:
        built = rebuild_object()
        if built["body"] != sb:
            raise ValueError("Offline rustc 1.95.0 rebuild did not reproduce body.bin bit-for-bit")
        if built["relocations"] != relocs:
            raise ValueError(f"Rebuilt relocations mismatch: {built['relocations']} != {relocs}")

    rejected = []
    if controls:
        mutations = [
            ("stack_frame_0x68", 0x03, 0x01, "target"),
            ("l1map_niche_neg_jno", 0x11, 0x01, "target"),
            ("deque_stride_40b_lea", 0x79, 0x01, "target"),
            ("flat_iter_tag_2", 0x90, 0x01, "target"),
            ("direct_call_disp_0x37c0340", 0xE4, 0x01, "target"),
            ("compiled_init_zero_xor_esi", 0xE1, 0x01, "source"),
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
            f"1/1 external witness +0xe3->0x{CALLEE_VA:x}, "
            f"{len(callers)} GOT callers)"
        )
        if controls:
            print(f"OK: {len(rejected)}/6 single-byte tamper controls rejected:")
            for name, msg in rejected:
                print(f"  - {name}: {msg}")
    return res, len(callers), len(rejected)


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
