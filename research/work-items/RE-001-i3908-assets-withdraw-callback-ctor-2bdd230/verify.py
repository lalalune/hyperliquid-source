#!/usr/bin/env python3
"""RE-001 (#3908 / #3912): node #115 FDE 0x2bdd230..0x2bdd250 (32 B)
static binary witness and clean-room rustc 1.95.0 reconstruction of the 40-byte
tagged enum constructor callback (`tag = 0x8000_0000_0000_0013`, 32-byte payload copy)
passed into `withdraw::withdraw`.

Static ELF analysis only: the captured node #115 binary is never executed.
Compiled bytes are stored as plain UTF-8 hex (`body.hex`) so patches remain
100% text-only. Comparison result: exact 32/32 B extent, 32/32 raw-equal and
32/32 non-relocation bytes equal (`relocation_qualified = True`, `0` relocations,
`non_relocation_difference_offsets = []`). Does not edit research/byte-windows.json
or any pinned repository file.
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
WORK_ITEM = "RE-001-i3908-assets-withdraw-callback-ctor-2bdd230"
CRATE = "assets_withdraw_callback_ctor_2bdd230"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_VA = 0x2BDD230
TARGET_END = 0x2BDD250
TARGET_SIZE = TARGET_END - TARGET_VA  # 32 B
TARGET_FILE_OFFSET = 0x2BDC230
TARGET_FDE_IDX = 37794
TARGET_FDE_VA = 0xD857E4
TARGET_CIE_VA = 0xCA6ED8
EXPECTED_BODY_HEX = "4889f80f10060f104e100f114f180f11470848b9130000000000008048890fc3"
EXPECTED_BODY_SHA256 = "5c353d9ad5b84909bae6ad6a3171f7916d1bee8904a0badef7f310432159c869"
TOOLCHAIN = "rustc 1.95.0 (59807616e 2026-04-14)"

# (lea_site_va, caller_fde_idx, caller_start, caller_end, sink_call_site, sink_va, sink_end, sink_fde_idx, sink_window_id)
LEA_CALLER_SPECS = [(46428448, 38013, 46424688, 46428851, 46428488, 44566832, 44567477, 35506, 'node115-fp-i3908-b7-assets-2a80930')]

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
    sym = re.sub(r"anon\.[0-9a-f]+\.\d+", "anon.HASH_REDACTED", sym)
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


def check_target_witnesses(tb: bytes) -> None:
    if len(tb) != TARGET_SIZE:
        raise ValueError(f"Expected {TARGET_SIZE} B, got {len(tb)} B")
    if tb != bytes.fromhex(EXPECTED_BODY_HEX):
        raise ValueError(f"Target body hex mismatch: got {tb.hex()}")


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
                        relocs.append({"offset": r_offset - st_value, "kind": r_info & 0xFFFFFFFF, "addend": r_addend})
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
        cargo_bin = "cargo"
        cmd = [
            cargo_bin, "+1.95.0", "rustc",
            "--bin", CRATE,
            "--release", "--offline", "--locked",
            "--", "-Csave-temps",
        ]
        # Fallback to plain `cargo` if already pinned to 1.95.0 on PATH without rustup proxy
        proc = subprocess.run(cmd, cwd=harness_dir, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        if proc.returncode != 0 and "no such command: `+1.95.0`" in proc.stderr:
            cmd = [cargo_bin, "rustc", "--bin", CRATE, "--release", "--offline", "--locked", "--", "-Csave-temps"]
            subprocess.run(cmd, cwd=harness_dir, env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elif proc.returncode != 0:
            raise subprocess.CalledProcessError(proc.returncode, cmd, stderr=proc.stderr)
        hits = []
        for obj in sorted((Path(td) / "release/deps").glob(f"*{CRATE}*.rcgu.o")):
            hits.extend(parse_obj_func(obj, "construct_withdraw_callback_record"))
        if len(hits) != 1:
            raise ValueError(f"Expected 1 compiled construct_withdraw_callback_record symbol, found {len(hits)}")
        if hits[0]["has_lsda"]:
            raise ValueError("Expected LSDA = None on reconstructed construct_withdraw_callback_record")
        if hits[0]["relocations"]:
            raise ValueError(f"Expected 0 relocations, found {hits[0]['relocations']}")
        return hits[0]


def generate() -> None:
    built = rebuild_object()
    (HERE / "body.hex").write_text(format_hex(built["body"]), encoding="utf-8")
    bin_path = resolve_target_binary()
    data = bin_path.read_bytes()
    secs = {s["name"]: s for s in sections(data)}
    text = secs[".text"]
    tb = data[text["offset"] + (TARGET_VA - text["address"]):text["offset"] + (TARGET_END - text["address"])]
    res = compare(built["body"], tb, [])
    doc = {
        "work_item": WORK_ITEM,
        "issue": "#3908",
        "related_issues": ["#3912"],
        "component": "assets",
        "target": {
            "path": TARGET_REL,
            "sha256": TARGET_SHA256,
            "va_start": f"0x{TARGET_VA:x}",
            "va_end": f"0x{TARGET_END:x}",
            "file_offset": f"0x{TARGET_FILE_OFFSET:x}",
            "bytes": TARGET_SIZE,
            "body_sha256": sha(tb),
            "fde_index": TARGET_FDE_IDX,
            "fde_va": f"0x{TARGET_FDE_VA:x}",
            "cie_va": f"0x{TARGET_CIE_VA:x}",
            "lsda": None,
            "direct_call_count": 0,
            "tail_call_count": 0,
            "rela_dyn_ref_count": 0,
            "lea_ref_sites": [
                {
                    "lea_site_va": f"0x{s[0]:x}",
                    "caller_fde_index": s[1],
                    "caller_va_start": f"0x{s[2]:x}",
                    "caller_va_end": f"0x{s[3]:x}",
                    "sink_call_site": f"0x{s[4]:x}",
                    "sink_va_start": f"0x{s[5]:x}",
                    "sink_va_end": f"0x{s[6]:x}",
                    "sink_fde_index": s[7],
                    "sink_window_id": s[8],
                }
                for s in LEA_CALLER_SPECS
            ],
        },
        "compiled": {
            "toolchain": TOOLCHAIN,
            "profile": {"opt_level": 3, "lto": "thin", "codegen_units": 16},
            "forbid_unsafe_code": True,
            "external_crates": 0,
            "symbol": built["symbol"],
            "body_path": "body.hex",
            "body_encoding": "hex",
            "bytes": len(built["body"]),
            "body_sha256": sha(built["body"]),
            "has_lsda": built["has_lsda"],
            "relocations": [],
        },
        "comparison": res,
        "relocation_qualified": res["relocation_qualified"],
        "raw_equal": res["raw_equal"],
        "registered_in_byte_windows": False,
        "external_witnesses": [],
    }
    (HERE / "evidence.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")


def verify(rebuild: bool = False, controls: bool = False, quiet: bool = False):
    doc = json.loads((HERE / "evidence.json").read_text(encoding="utf-8"))
    sb = read_body_hex(HERE / "body.hex")
    if sha(sb) != doc["compiled"]["body_sha256"] or len(sb) != TARGET_SIZE:
        raise ValueError("body.hex SHA-256 or length mismatch")

    bin_path = resolve_target_binary()
    data = bin_path.read_bytes()
    if sha(data) != TARGET_SHA256:
        raise ValueError("Target binary SHA-256 mismatch")
    secs = {s["name"]: s for s in sections(data)}
    text = secs[".text"]

    direct_e8 = find_rel32_sites(data, secs, TARGET_VA, b"\xe8")
    tail_e9 = find_rel32_sites(data, secs, TARGET_VA, b"\xe9")
    rela_refs = find_rela_dyn_refs(data, secs, TARGET_VA)
    lea_refs = find_rel32_sites(data, secs, TARGET_VA, b"\x48\x8d\x05")
    expected_leas = [s[0] for s in LEA_CALLER_SPECS]
    if direct_e8 or tail_e9 or rela_refs or lea_refs != expected_leas:
        raise ValueError(
            f"Reference mismatch: e8={direct_e8}, e9={tail_e9}, rela={rela_refs}, "
            f"lea={[hex(x) for x in lea_refs]} != {[hex(x) for x in expected_leas]}"
        )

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

    # Verify caller FDEs and sink call targets
    for lea_va, cidx, cstart, cend, call_va, sva, send, sidx, _swid in LEA_CALLER_SPECS:
        ch = [(i, f) for i, f in enumerate(fdes) if f["start"] == cstart]
        if len(ch) != 1 or ch[0][0] != cidx or ch[0][1]["end"] != cend:
            raise ValueError(f"Caller FDE 0x{cstart:x} mismatch: {ch}")
        sh = [(i, f) for i, f in enumerate(fdes) if f["start"] == sva]
        if len(sh) != 1 or sh[0][0] != sidx or sh[0][1]["end"] != send:
            raise ValueError(f"Sink FDE 0x{sva:x} mismatch: {sh}")
        co = text["offset"] + (call_va - text["address"])
        if data[co] != 0xE8:
            raise ValueError(f"Expected E8 call at 0x{call_va:x}")
        disp = struct.unpack_from("<i", data, co + 1)[0]
        if call_va + 5 + disp != sva:
            raise ValueError(f"Call at 0x{call_va:x} targets 0x{call_va + 5 + disp:x}, expected 0x{sva:x}")

    readme_text = (HERE / "README.md").read_text(encoding="utf-8")
    if f"FDE VA `0x{TARGET_FDE_VA:x}`" not in readme_text or f"CIE 0x{TARGET_CIE_VA:x}" not in readme_text:
        raise ValueError("README.md FDE/CIE VA coordinates mismatch")

    tb = data[text["offset"] + (TARGET_VA - text["address"]):text["offset"] + (TARGET_END - text["address"])]
    if sha(tb) != EXPECTED_BODY_SHA256 or sha(tb) != doc["target"]["body_sha256"]:
        raise ValueError("Extracted target bytes SHA-256 mismatch")

    check_target_witnesses(tb)
    res = compare(sb, tb, [])
    if not res["raw_equal"] or not res["relocation_qualified"] or res["raw_equal_bytes"] != TARGET_SIZE:
        raise ValueError(f"Comparison mismatch: {res}")

    if rebuild:
        built = rebuild_object()
        if built["body"] != sb:
            raise ValueError("Offline rustc 1.95.0 ThinLTO rebuild did not reproduce body.hex bit-for-bit")

    rejected = []
    if controls:
        mutations = [
            ("sret_mov_rax_rdi", 0x02, 0x01, "target"),
            ("payload_load_lo", 0x05, 0x01, "target"),
            ("payload_store_hi", 0x0D, 0x01, "target"),
            ("tag_low_variant_byte", 0x14, 0x01, "target"),
            ("tag_high_bit_byte", 0x1B, 0x80, "target"),
            ("compiled_tag_byte", 0x14, 0x01, "source"),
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
                    bad_res = compare(bytes(bad_sb), tb, [])
                    if not bad_res["raw_equal"] or not bad_res["relocation_qualified"]:
                        raise ValueError(
                            f"raw_equal dropped to {bad_res['raw_equal']} "
                            f"(equal={bad_res['raw_equal_bytes']}/{bad_res['bytes']})"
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
            f"{len(lea_refs)} LEA ref site(s) verified)"
        )
        if controls:
            print(f"OK: {len(rejected)}/6 single-byte tamper controls rejected:")
            for name, msg in rejected:
                print(f"  - {name}: {msg}")
    return res, len(lea_refs), len(rejected)


EXPECTED_OFFLINE_LOG_EXACT = ['$ cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-001-i3908-assets-withdraw-callback-ctor-2bdd230/harness/Cargo.toml', '', 'running 4 tests', 'test tests::constructor_preserves_all_four_qwords ... ok', 'test tests::function_pointer_abi_matches_callback_site ... ok', 'test tests::layout_sizes_match_observed_offsets ... ok', 'test tests::constructor_zero_payload_round_trip ... ok', '', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '', '$ python3 -B research/work-items/RE-001-i3908-assets-withdraw-callback-ctor-2bdd230/verify.py --check --controls --rebuild', 'OK: 0x2bdd230..0x2bdd250 (32 B) verified against a6e2897cd051... (raw_equal=32/32, non_reloc=32/32, relocation_qualified=True, 1 LEA ref site(s) verified)', 'OK: 6/6 single-byte tamper controls rejected:', '  - sret_mov_rax_rdi: Target body hex mismatch: got 4889f90f10060f104e100f114f180f11470848b9130000000000008048890fc3', '  - payload_load_lo: Target body hex mismatch: got 4889f80f10070f104e100f114f180f11470848b9130000000000008048890fc3', '  - payload_store_hi: Target body hex mismatch: got 4889f80f10060f104e100f114f190f11470848b9130000000000008048890fc3', '  - tag_low_variant_byte: Target body hex mismatch: got 4889f80f10060f104e100f114f180f11470848b9120000000000008048890fc3', '  - tag_high_bit_byte: Target body hex mismatch: got 4889f80f10060f104e100f114f180f11470848b9130000000000000048890fc3', '  - compiled_tag_byte: raw_equal dropped to False (equal=31/32)']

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
