#!/usr/bin/env python3
"""RE-007 (#3916): node #115 FDE 0x3c41fd0..0x3c42125 (341 B) static binary
witness and clean-room rustc 1.95.0 reconstruction of PerpMeta::max_leverage.

Static ELF analysis only: the captured node #115 binary is never executed.
Comparison result: exact 341/341 B extent, 337/341 raw-equal bytes, 337/337
non-relocation bytes equal (relocation_qualified = True) across the single
four-byte R_X86_64_GOTPCREL call slot (+71..+75 -> GOT 0x64e6dc0 -> 0x3c43150).
Does not edit research/byte-windows.json or any pinned repository file.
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
TARGET_VA = 0x3C41FD0
TARGET_END = 0x3C42125
TARGET_SIZE = TARGET_END - TARGET_VA  # 341 B
GOT_SLOT_SELF = 0x64E6B78
GOT_SLOT_RESOLVER = 0x64E6DC0
TARGET_RESOLVER_VA = 0x3C43150
EXPECTED_GOT_CALLERS = [0x28D37C9, 0x5392890, 0x539D6B0]
RELOC_OFFSET = 71
RELOC_KIND_GOTPCREL = 9
RELOC_ADDEND = -4
TOOLCHAIN = "rustc 1.95.0 (59807616e 2026-04-14)"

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
        st_name = struct.unpack_from("<I", buf, so)[0]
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
                        relocs.append({
                            "offset": r_offset - st_value,
                            "kind": r_info & 0xFFFFFFFF,
                            "width": 4,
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
        obj = Path(td) / "hl_risk_maxlev_l1.o"
        cmd = [
            "rustc", "+1.95.0",
            "--crate-type=lib",
            "--crate-name=hl_risk_maxlev_l1",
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
        return parse_obj_func(obj, "PerpMeta12max_leverage")


def check_target_witnesses(rel_map: dict, tb: bytes) -> None:
    if len(tb) != TARGET_SIZE:
        raise ValueError(f"Target body length {len(tb)} != {TARGET_SIZE}")
    # 1. % 10_000 (0x2710) magic division + multiply-back
    if tb[0x008:0x012] != bytes.fromhex("48ba4b598638d6c56d34"):
        raise ValueError("Missing 10_000 division magic constant at +0x008")
    if tb[0x01F:0x026] != bytes.fromhex("4869d210270000"):
        raise ValueError("Missing imul rdx, rdx, 0x2710 at +0x01f")
    # 2. Universe bounds check [rsi+0x10], stride 32 (shl rax, 5), margin_table_id at +0x18
    if tb[0x02C:0x030] != bytes.fromhex("483b4610"):
        raise ValueError("Missing Vec.len compare [rsi+0x10] at +0x02c")
    if tb[0x03A:0x03E] != bytes.fromhex("48c1e005"):
        raise ValueError("Missing 32-byte stride shift shl rax, 5 at +0x03a")
    if tb[0x03E:0x042] != bytes.fromhex("8b540118"):
        raise ValueError("Missing margin_table_id load [rcx+rax+0x18] at +0x03e")
    # 3. GOT call at +0x045 -> 0x64e6dc0 -> 0x3c43150
    if tb[0x045:0x047] != b"\xff\x15":
        raise ValueError("Missing FF 15 indirect GOT call at +0x045")
    disp = struct.unpack_from("<i", tb, RELOC_OFFSET)[0]
    got_va = TARGET_VA + RELOC_OFFSET + 4 + disp
    if got_va != GOT_SLOT_RESOLVER:
        raise ValueError(f"GOT slot at +0x045 resolved to 0x{got_va:x}, expected 0x{GOT_SLOT_RESOLVER:x}")
    if rel_map.get(got_va) != TARGET_RESOLVER_VA:
        raise ValueError(
            f"GOT 0x{got_va:x} points to 0x{rel_map.get(got_va, 0):x}, expected 0x{TARGET_RESOLVER_VA:x}"
        )
    # 4. Niche check (neg rcx; jno) + BTree edge stride +0x1c8 / len +0x1c2 + Flat stride 40 + leverage +0x18
    if tb[0x056:0x059] != bytes.fromhex("48f7d9"):
        raise ValueError("Missing TierStorage niche neg rcx at +0x056")
    if tb[0x090:0x097] != bytes.fromhex("488b89c8010000"):
        raise ValueError("Missing BTree edges[0] load [rcx+0x1c8] at +0x090")
    if tb[0x0EE:0x0F6] != bytes.fromhex("6683b9c201000000"):
        raise ValueError("Missing BTree leaf len check [rcx+0x1c2] at +0x0ee")
    if tb[0x12B:0x12F] != bytes.fromhex("0fb64118"):
        raise ValueError("Missing TierRow.leverage load [rcx+0x18] at +0x12b")
    # 5. Out-of-bounds error tag 0x64, empty fallback leverage 3, and Ok tag 0x1a2
    if tb[0x0FA:0x102] != bytes.fromhex("48894b0866b86400"):
        raise ValueError("Missing OOB error store ([rbx+8]=rcx, ax=0x64) at +0x0fa")
    if tb[0x063:0x065] != b"\xb0\x03" or tb[0x131:0x133] != b"\xb0\x03":
        raise ValueError("Missing empty-table fallback mov al, 3 at +0x063/+0x131")
    if tb[0x133:0x13D] != bytes.fromhex("88430266b8a201668903"):
        raise ValueError("Missing Ok epilogue ([rbx+2]=al, ax=0x1a2, [rbx]=ax) at +0x133")


def generate() -> None:
    bin_path = resolve_target_binary()
    data = bin_path.read_bytes()
    if sha(data) != TARGET_SHA256:
        raise ValueError(f"Target SHA-256 mismatch: {sha(data)}")
    secs = {s["name"]: s for s in sections(data)}
    rel_map = parse_rela_relative(data, secs)
    text = secs[".text"]
    tb = data[text["offset"] + (TARGET_VA - text["address"]):text["offset"] + (TARGET_END - text["address"])]
    check_target_witnesses(rel_map, tb)

    _, fdes, _ = fde_extents(data)
    fde_hits = [(i, f) for i, f in enumerate(fdes) if f["start"] == TARGET_VA]
    if len(fde_hits) != 1:
        raise ValueError(f"Expected 1 FDE at 0x{TARGET_VA:x}, found {len(fde_hits)}")
    fde_idx, fde = fde_hits[0]
    if fde["end"] != TARGET_END:
        raise ValueError(f"FDE end 0x{fde['end']:x} != 0x{TARGET_END:x}")
    if fde.get("lsda") is not None:
        raise ValueError(f"Unexpected LSDA: {fde.get('lsda')}")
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
        "work_item": "RE-007-node115-perp-max-leverage-3c41fd0",
        "issue": "#3916",
        "component": "risk",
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
                "insn_offset": 0x045,
                "kind": RELOC_KIND_GOTPCREL,
                "kind_name": "R_X86_64_GOTPCREL",
                "width": 4,
                "addend": RELOC_ADDEND,
                "got_slot": f"0x{GOT_SLOT_RESOLVER:x}",
                "target_va": f"0x{TARGET_RESOLVER_VA:x}",
                "target_window_id": "node115-risk-margin-resolver-3c43150",
                "role": "PerpMeta::margin_table borrowed built-in/custom margin table resolver",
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
                "rustc", "+1.95.0", "--crate-type=lib", "--crate-name=hl_risk_maxlev_l1",
                "--edition=2021", "--target", "x86_64-unknown-linux-gnu",
                "-C", "opt-level=3", "-C", "overflow-checks=on",
                "-C", "relocation-model=pic", "--emit=obj", "harness/src/lib.rs",
            ],
            "relocations": built["relocations"],
        },
        "comparison": res,
        "relocation_qualified": bool(res["relocation_qualified"]),
        "registered_in_byte_windows": False,
        "notes": (
            "Exact 341/341 B extent and 337/337 non-relocation byte match (98.83% raw-equal, "
            "relocation_qualified=True) across the single 4-byte GOTPCREL call slot to 0x3c43150. "
            "MaxLeverageOutcome flattens the native Result<u8, l1::Error> niche layout (0x64=UnknownAsset(u64) "
            "at +8, 0x1a2=Ok(u8) at +2) into a single #![forbid(unsafe_code)] enum. "
            "No window is registered in research/byte-windows.json and no existing or pinned file is modified."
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

    text = secs[".text"]
    tb = data[text["offset"] + (TARGET_VA - text["address"]):text["offset"] + (TARGET_END - text["address"])]
    if sha(tb) != doc["target"]["body_sha256"]:
        raise ValueError("Extracted target bytes SHA-256 mismatch")

    check_target_witnesses(rel_map, tb)

    relocs = doc["compiled"]["relocations"]
    res = compare(sb, tb, relocs)
    if not res["relocation_qualified"] or res["raw_equal_bytes"] != 337 or res["non_relocation_bytes"] != 337:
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
            ("mod_10000_imm_0x2710", 0x022, 0x01, "target"),
            ("asset_stride_shift_5", 0x03D, 0x01, "target"),
            ("margin_table_id_off_0x18", 0x041, 0x01, "target"),
            ("oob_err_tag_0x64", 0x100, 0x01, "target"),
            ("empty_default_lev_3", 0x132, 0x01, "target"),
            ("compiled_ok_tag_0x1a2", 0x138, 0x01, "source"),
        ]
        for name, off, xor_val, which in mutations:
            try:
                if which == "target":
                    bad_tb = bytearray(tb)
                    bad_tb[off] ^= xor_val
                    check_target_witnesses(rel_map, bytes(bad_tb))
                else:
                    bad_sb = bytearray(sb)
                    bad_sb[off] ^= xor_val
                    bad_res = compare(bytes(bad_sb), tb, relocs)
                    if not bad_res["relocation_qualified"]:
                        raise ValueError(
                            f"relocation_qualified dropped to False (equal_non_reloc={bad_res['equal_non_relocation_bytes']}/{bad_res['non_relocation_bytes']})"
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
            f"1/1 external witness 0x{GOT_SLOT_RESOLVER:x}->0x{TARGET_RESOLVER_VA:x}, "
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
