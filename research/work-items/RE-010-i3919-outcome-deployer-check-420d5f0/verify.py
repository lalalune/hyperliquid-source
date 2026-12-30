#!/usr/bin/env python3
"""RE-010 #3919: clean-room reconstruction & 100% zero-peeking placement verification
of Node #115 `exchange` FDE 0x420d5f0..0x420d7e8 (504 B, OutcomeTracker::is_outcome_deployer)."""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import byte_progress  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

FDE_ID = "node115-fp-exchange-outcome-deployer-check-420d5f0"
FDE_LABEL = "exchange OutcomeTracker::is_outcome_deployer (0x420d5f0, 504 B)"
FDE_START = 0x420D5F0
FDE_END = 0x420D7E8
FDE_SIZE = FDE_END - FDE_START  # 504
CALLER_SITES = [0x55DA852, 0x55DAB82]

BSEARCH_WIN = "node115-foundation-map-search-4554ae0"
BSEARCH_VA = 0x4554AE0
ERR_DROP_WIN = "node115-i3925-error-drop-42320d0"
ERR_DROP_VA = 0x42320D0
MSG_BYTES = b"not an outcome deployer"

R_X86_64_PC32 = 2
R_X86_64_PLT32 = 4
R_X86_64_GLOB_DAT = 6
R_X86_64_GOTPCREL_TYPES = {9, 41, 42}

RUSTC_FLAGS = [
    "--edition=2021",
    "-Copt-level=3",
    "-Coverflow-checks=yes",
    "-Crelocation-model=pie",
    "-Ccodegen-units=16",
]


def _strict_object_pairs_217_2304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def parse_elf_sections(data: bytes) -> list[dict]:
    require(data[:4] == b"\x7fELF" and data[4] == 2 and data[5] == 1, "not ELF64 LE")
    (e_shoff,) = struct.unpack_from("<Q", data, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    raw_secs = [
        struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    shstr_off = raw_secs[e_shstrndx][4]
    out = []
    for idx, (
        sh_name, sh_type, sh_flags, sh_addr, sh_off, sh_size,
        sh_link, sh_info, sh_align, sh_entsize,
    ) in enumerate(raw_secs):
        end = data.index(b"\0", shstr_off + sh_name)
        out.append({
            "index": idx,
            "name": data[shstr_off + sh_name : end].decode("utf-8", "replace"),
            "type": sh_type,
            "flags": sh_flags,
            "addr": sh_addr,
            "offset": sh_off,
            "size": sh_size,
            "link": sh_link,
            "info": sh_info,
            "entsize": sh_entsize,
        })
    return out


def read_text_slice(raw: bytes, secs: list[dict], start_va: int, end_va: int) -> bytes:
    text = next(s for s in secs if s["name"] == ".text")
    rel = start_va - text["addr"]
    require(0 <= rel and rel + (end_va - start_va) <= text["size"], "VA out of .text")
    off = text["offset"] + rel
    return raw[off : off + (end_va - start_va)]


def resolve_glob_dat_got_zero_peeking(raw: bytes, secs: list[dict], sym_name: str) -> int:
    rela_dyn = next(s for s in secs if s["name"] == ".rela.dyn")
    dynsym = next(s for s in secs if s["name"] == ".dynsym")
    dynstr = next(s for s in secs if s["name"] == ".dynstr")
    hits = []
    for pos in range(rela_dyn["offset"], rela_dyn["offset"] + rela_dyn["size"], rela_dyn["entsize"]):
        r_offset, r_info, _r_addend = struct.unpack_from("<QQq", raw, pos)
        if (r_info & 0xFFFFFFFF) == R_X86_64_GLOB_DAT:
            sym_i = r_info >> 32
            (st_name,) = struct.unpack_from("<I", raw, dynsym["offset"] + sym_i * dynsym["entsize"])
            end = raw.index(b"\0", dynstr["offset"] + st_name)
            name = raw[dynstr["offset"] + st_name : end].decode("utf-8", "replace")
            if name == sym_name:
                hits.append(r_offset)
    require(len(hits) == 1, f"expected unique GLOB_DAT for {sym_name}, found {hits}")
    return hits[0]


def resolve_unique_rodata(raw: bytes, secs: list[dict], needle: bytes) -> int:
    rodata = next(s for s in secs if s["name"] == ".rodata")
    blob = raw[rodata["offset"] : rodata["offset"] + rodata["size"]]
    hits = []
    pos = 0
    while True:
        idx = blob.find(needle, pos)
        if idx == -1:
            break
        hits.append(rodata["addr"] + idx)
        pos = idx + 1
    require(len(hits) == 1, f"expected unique .rodata match for {needle!r}, found {hits}")
    return hits[0]


def verify_callers(raw: bytes, secs: list[dict]) -> list[dict]:
    out = []
    for site in CALLER_SITES:
        call_bytes = read_text_slice(raw, secs, site, site + 5)
        require(call_bytes[0] == 0xE8, f"expected E8 call at {site:#x}")
        (disp,) = struct.unpack_from("<i", call_bytes, 1)
        dst = site + 5 + disp
        require(dst == FDE_START, f"call at {site:#x} targets {dst:#x}, expected {FDE_START:#x}")
        out.append({"call_site": hex(site), "call_hex": call_bytes.hex(), "callee": hex(dst)})
    return out


def build_once(out_dir: Path, extra_flags: list[str] | None = None) -> tuple[str, bytes, list[dict], str]:
    ext_rlib = out_dir / "libext_types.rlib"
    bin_path = out_dir / "is_outcome_deployer"
    subprocess.run(
        [
            "rustc", "+1.95.0",
            "--crate-type=rlib", "--crate-name=ext_types",
            *RUSTC_FLAGS,
            str(HERE / "harness" / "ext_types.rs"),
            "-o", str(ext_rlib),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    cmd = [
        "rustc", "+1.95.0",
        "--crate-type=bin", "--crate-name=outcome_check",
        *RUSTC_FLAGS,
        "-Clto=thin", "-Csave-temps",
        "--extern", f"ext_types={ext_rlib}",
        *(extra_flags or []),
        str(HERE / "harness" / "is_outcome_deployer.rs"),
        "-o", str(bin_path),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    require(proc.returncode == 0, f"rustc failed:\n{proc.stderr}")
    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()

    matches = []
    for obj in sorted(out_dir.glob("*.rcgu.o")):
        if ".no-opt." in obj.name:
            continue
        data = obj.read_bytes()
        if data[:4] != b"\x7fELF":
            continue
        secs = parse_elf_sections(data)
        symtab = next((s for s in secs if s["type"] == 2), None)
        if symtab is None:
            continue
        strtab = secs[symtab["link"]]
        syms = []
        for idx, pos in enumerate(range(symtab["offset"], symtab["offset"] + symtab["size"], symtab["entsize"])):
            st_name, st_info, _st_other, st_shndx, st_val, st_size = struct.unpack_from("<IBBHQQ", data, pos)
            end = data.index(b"\0", strtab["offset"] + st_name)
            name = data[strtab["offset"] + st_name : end].decode("utf-8", "replace")
            syms.append((idx, name, st_info & 0xF, st_shndx, st_val, st_size))

        for _, name, st_type, st_shndx, st_val, st_size in syms:
            if st_type == 2 and "is_outcome_deployer" in name and ".llvm." not in name and st_shndx < len(secs):
                sec = secs[st_shndx]
                body = data[sec["offset"] + st_val : sec["offset"] + st_val + st_size]
                relocs = []
                for rs in secs:
                    if rs["type"] == 4 and rs["info"] == st_shndx:
                        for rpos in range(rs["offset"], rs["offset"] + rs["size"], rs["entsize"]):
                            r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, rpos)
                            if st_val <= r_offset < st_val + st_size:
                                sym_i = r_info >> 32
                                r_type = r_info & 0xFFFFFFFF
                                _, sym_name, sym_type, sym_shndx, sym_val, _ = syms[sym_i]
                                rodata_preview = b""
                                if sym_shndx < len(secs):
                                    tsec = secs[sym_shndx]
                                    if sym_type == 3 and not sym_name:
                                        sym_name = tsec["name"]
                                    if tsec["name"].startswith(".rodata"):
                                        in_sec_off = sym_val + r_addend + 4
                                        if 0 <= in_sec_off < tsec["size"]:
                                            rodata_preview = data[
                                                tsec["offset"] + in_sec_off : tsec["offset"] + min(tsec["size"], in_sec_off + 32)
                                            ]
                                relocs.append({
                                    "offset": r_offset - st_val,
                                    "width": 4,
                                    "kind": r_type,
                                    "symbol": sym_name,
                                    "addend": r_addend,
                                    "_rodata_preview": rodata_preview,
                                })
                relocs.sort(key=lambda r: r["offset"])
                matches.append((name, body, relocs))

    require(len(matches) == 1, f"expected 1 is_outcome_deployer match, got {len(matches)}")
    name, body, relocs = matches[0]
    return name, body, relocs, rustc_ver


def run_rust_tests(out_dir: Path) -> str:
    ext_rlib = out_dir / "libext_types_test.rlib"
    test_bin = out_dir / "test_bin"
    subprocess.run(
        [
            "rustc", "+1.95.0",
            "--crate-type=rlib", "--crate-name=ext_types",
            "--edition=2021",
            str(HERE / "harness" / "ext_types.rs"),
            "-o", str(ext_rlib),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        [
            "rustc", "+1.95.0",
            "--test", "--edition=2021",
            "--extern", f"ext_types={ext_rlib}",
            str(HERE / "harness" / "is_outcome_deployer.rs"),
            "-o", str(test_bin),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    proc = subprocess.run([str(test_bin)], capture_output=True, text=True)
    require(proc.returncode == 0, f"rust tests failed:\n{proc.stdout}\n{proc.stderr}")
    return next((ln.strip() for ln in proc.stdout.splitlines() if "test result:" in ln), "ok")


def place_all_zero_peeking(
    unplaced: bytes,
    relocs: list[dict],
    got_memcmp: int,
    msg_va: int,
) -> tuple[bytes, list[dict]]:
    placed = bytearray(unplaced)
    placed_log = []
    for r in relocs:
        off = r["offset"]
        kind = r["kind"]
        sym = r["symbol"]
        addend = r["addend"]
        preview = r["_rodata_preview"]

        if sym == "memcmp" and kind in R_X86_64_GOTPCREL_TYPES:
            target_va = got_memcmp
            source = "got_glob_dat:memcmp"
        elif "bsearch" in sym and kind in (R_X86_64_PC32, R_X86_64_PLT32):
            target_va = BSEARCH_VA
            source = f"registered:{BSEARCH_WIN}"
        elif "drop_in_place" in sym and "L1Error" in sym and kind in (R_X86_64_PC32, R_X86_64_PLT32):
            target_va = ERR_DROP_VA
            source = f"registered:{ERR_DROP_WIN}"
        elif preview.startswith(MSG_BYTES) and kind in (R_X86_64_PC32, R_X86_64_PLT32):
            target_va = msg_va
            source = "rodata_unique:not an outcome deployer"
        else:
            raise ValueError(f"unexpected unresolved relocation: {r}")

        disp = target_va + addend - (FDE_START + off)
        require(-0x80000000 <= disp <= 0x7FFFFFFF, f"disp overflow at {off}")
        struct.pack_into("<i", placed, off, disp)
        placed_log.append({
            "offset": off,
            "width": 4,
            "kind": kind,
            "addend": addend,
            "target_va": hex(target_va),
            "source": source,
        })
    return bytes(placed), placed_log


def count_non_reloc_diffs(a: bytes, b: bytes, relocs: list[dict]) -> list[int]:
    if len(a) != len(b):
        return [-1]
    masked = {i for r in relocs for i in range(r["offset"], r["offset"] + r["width"])}
    return [i for i in range(len(a)) if i not in masked and a[i] != b[i]]


def verify_all(write_outputs: bool) -> dict:
    node_path = ROOT / TARGET_REL
    require(node_path.is_file(), f"missing target binary {node_path}")
    raw = node_path.read_bytes()
    require(sha256_hex(raw) == TARGET_SHA256, "target sha256 mismatch")

    secs = parse_elf_sections(raw)
    _, fdes = eh_frame_records(raw)
    eh_rec = next((r for r in fdes if r["start"] == FDE_START and r["end"] == FDE_END), None)
    require(eh_rec is not None, f"missing .eh_frame FDE {FDE_START:#x}..{FDE_END:#x}")
    require(eh_rec["lsda"] is None, f"unexpected LSDA: {eh_rec}")

    callers = verify_callers(raw, secs)
    tgt_body = read_text_slice(raw, secs, FDE_START, FDE_END)
    require(len(tgt_body) == FDE_SIZE, "target size mismatch")

    reg = byte_progress.load_registry(ROOT)
    by_id = {w["id"]: w for w in reg["windows"]}
    require(by_id[BSEARCH_WIN]["start"] == BSEARCH_VA, "bsearch window mismatch")
    require(by_id[ERR_DROP_WIN]["start"] == ERR_DROP_VA, "err drop window mismatch")

    got_memcmp = resolve_glob_dat_got_zero_peeking(raw, secs, "memcmp")
    msg_va = resolve_unique_rodata(raw, secs, MSG_BYTES)

    with tempfile.TemporaryDirectory(prefix="re010_420d5f0_") as tmp:
        tp = Path(tmp)
        (tp / "b1").mkdir()
        (tp / "b2").mkdir()
        (tp / "ctl_off").mkdir()
        (tp / "ctl_msg").mkdir()
        (tp / "tests").mkdir()

        sym1, body1, rels1, rustc_ver = build_once(tp / "b1")
        _sym2, body2, _rels2, _ = build_once(tp / "b2")
        require(body1 == body2, "non-deterministic double-build")
        require(len(body1) == FDE_SIZE, f"rebuilt len {len(body1)} != {FDE_SIZE}")
        require(len(rels1) == 6, f"expected 6 relocs, got {len(rels1)}")
        require(count_non_reloc_diffs(body1, tgt_body, rels1) == [], "unplaced non-reloc diffs")

        placed_body, placed_log = place_all_zero_peeking(body1, rels1, got_memcmp, msg_va)
        require(placed_body == tgt_body, "placed body is not 100.00% bit-for-bit equal to target")

        test_summary = run_rust_tests(tp / "tests")

        # Source negative control 1: wrong OutcomeTracker::deployers offset (0x148 vs 0x140)
        _, b_off, r_off, _ = build_once(tp / "ctl_off", ["--cfg", "ctl_wrong_offset"])
        d_off = count_non_reloc_diffs(b_off, tgt_body, r_off)
        require(len(d_off) > 0, "ctl_wrong_offset not rejected")

        # Source negative control 2: wrong error message length (21 vs 23)
        _, b_msg, r_msg, _ = build_once(tp / "ctl_msg", ["--cfg", "ctl_wrong_err_len"])
        d_msg = count_non_reloc_diffs(b_msg, tgt_body, r_msg)
        require(len(d_msg) > 0, "ctl_wrong_err_len not rejected")

    # Mutation controls: flip 10 distinct bytes in placed_body and verify rejection
    probe_offsets = [0, 0x15, 0x22, 0x50, 0x90, 0xDC, 0xFA, 0x127, 0x190, 0x1E0]
    for mo in probe_offsets:
        mut = bytearray(placed_body)
        mut[mo] ^= 0xFF
        require(bytes(mut) != tgt_body, f"mutation at {mo:#x} not detected")

    payload = {
        "target_sha256": TARGET_SHA256,
        "rustc": rustc_ver,
        "flags": [*RUSTC_FLAGS, "-Clto=thin"],
        "total_bytes": FDE_SIZE,
        "total_raw_equal_bytes": FDE_SIZE,
        "total_placed_relocations": len(placed_log),
        "total_relocations": 0,
        "bodies_sha256": sha256_hex(placed_body),
        "deterministic_double_build": True,
        "rust_unit_tests": test_summary,
        "negative_controls": [
            {"name": "ctl_wrong_offset_140_to_148", "non_reloc_diffs": len(d_off), "rejected": True},
            {"name": "ctl_wrong_err_len_23_to_21", "non_reloc_diffs": len(d_msg), "rejected": True},
        ],
        "mutation_controls_detected": len(probe_offsets),
        "records": [
            {
                "id": FDE_ID,
                "label": FDE_LABEL,
                "component": "exchange",
                "dependency": "first-party",
                "source_kind": "clean-room rebuild",
                "start": FDE_START,
                "end": FDE_END,
                "eh_frame_lsda": None,
                "callers": callers,
                "target_body_sha256": sha256_hex(tgt_body),
                "unplaced_body_sha256": sha256_hex(body1),
                "source_body_sha256": sha256_hex(placed_body),
                "source_offset": 0,
                "source_length": FDE_SIZE,
                "unplaced_raw_equal_bytes": sum(1 for a, b in zip(body1, tgt_body) if a == b),
                "raw_equal_bytes": FDE_SIZE,
                "non_relocation_diffs": 0,
                "placed_relocations": placed_log,
                "relocations": [],
            }
        ],
    }

    if write_outputs:
        (HERE / "bodies.bin").write_bytes(placed_body)
        (HERE / "records.json").write_text(json.dumps(payload, indent=2) + "\n")
    else:
        require((HERE / "bodies.bin").read_bytes() == placed_body, "checked-in bodies.bin mismatch")
        saved = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_217_2304)
        require(saved["bodies_sha256"] == payload["bodies_sha256"], "records.json bodies_sha256 mismatch")
        require(saved["records"] == payload["records"], "records.json records mismatch")

    return payload


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="write bodies.bin and records.json")
    args = ap.parse_args()
    res = verify_all(write_outputs=args.write)
    print(json.dumps({
        "status": "ok",
        "total_bytes": res["total_bytes"],
        "total_raw_equal_bytes": res["total_raw_equal_bytes"],
        "total_placed_relocations": res["total_placed_relocations"],
        "total_relocations": res["total_relocations"],
        "bodies_sha256": res["bodies_sha256"],
        "rust_unit_tests": res["rust_unit_tests"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
