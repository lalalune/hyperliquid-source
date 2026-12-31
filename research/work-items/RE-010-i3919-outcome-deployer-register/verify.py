#!/usr/bin/env python3
"""RE-010 #3919: clean-room reconstruction & zero-peeking verification of
Node #115 `exchange` FDEs:
  - 0x55da6f0..0x55daa1f (815 B): Exchange<LiveAux>::register_outcome_deployer
  - 0x55daa20..0x55dad4f (815 B): Exchange<SimAux>::register_outcome_deployer
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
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

FDES = [
    {
        "key": "live",
        "id": "node115-fp-exchange-outcome-deployer-register-live-55da6f0",
        "label": "exchange Exchange<LiveAux>::register_outcome_deployer (0x55da6f0, 815 B)",
        "start": 0x55DA6F0,
        "end": 0x55DAA1F,
        "size": 815,
        "caller_site": 0x59F7288,
        "halted_disp": 0x4E1C,
    },
    {
        "key": "sim",
        "id": "node115-fp-exchange-outcome-deployer-register-sim-55daa20",
        "label": "exchange Exchange<SimAux>::register_outcome_deployer (0x55daa20, 815 B)",
        "start": 0x55DAA20,
        "end": 0x55DAD4F,
        "size": 815,
        "caller_site": 0x59F70A8,
        "halted_disp": 0x42AC,
    },
]

# Registered Node #115 callees (resolved strictly from registry + .rela.dyn, never .text)
LOOKUP_USER_STATE_WIN = "node115-w20-vendored-deps-4ef4480"
LOOKUP_USER_STATE_VA = 0x4EF4480
IS_DUP_VENUE_WIN = "node115-i3924-label-collision-446a8e0"
IS_DUP_VENUE_VA = 0x446A8E0
SDALLOCX_WIN = "node115-native-w3-tls-0320"
SDALLOCX_VA = 0x635DE30

# Unique .rodata strings (strictly verified count == 1 in Node #115 .rodata)
UNIQUE_RODATA_STRINGS = [
    b"already activated",
    b"invalid outcome deployer",
    b"duplicate venue name",
    b"invalid deployer",
]

R_X86_64_PC32 = 2
R_X86_64_PLT32 = 4
R_X86_64_RELATIVE = 8
R_X86_64_GOTPCREL_TYPES = {9, 41, 42}


def _strict_object_pairs_224_0234(pairs):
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


def resolve_got_slot_zero_peeking(raw: bytes, secs: list[dict], target_fn_va: int) -> int:
    got = next(s for s in secs if s["name"] == ".got")
    rela_dyn = next(s for s in secs if s["name"] == ".rela.dyn")
    got_lo, got_hi = got["addr"], got["addr"] + got["size"]
    hits = []
    for pos in range(rela_dyn["offset"], rela_dyn["offset"] + rela_dyn["size"], rela_dyn["entsize"]):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", raw, pos)
        if (r_info & 0xFFFFFFFF) == R_X86_64_RELATIVE and r_addend == target_fn_va and got_lo <= r_offset < got_hi:
            hits.append(r_offset)
    require(len(hits) == 1, f"expected unique .got slot for {target_fn_va:#x}, found {hits}")
    return hits[0]


def resolve_plt_slot_zero_peeking(raw: bytes, secs: list[dict], sym_name: str) -> int:
    plt = next(s for s in secs if s["name"] == ".plt")
    rela_plt = next(s for s in secs if s["name"] == ".rela.plt")
    dynsym = next(s for s in secs if s["name"] == ".dynsym")
    dynstr = next(s for s in secs if s["name"] == ".dynstr")
    hits = []
    for idx, pos in enumerate(range(rela_plt["offset"], rela_plt["offset"] + rela_plt["size"], rela_plt["entsize"])):
        _r_offset, r_info, _r_addend = struct.unpack_from("<QQq", raw, pos)
        sym_idx = r_info >> 32
        (st_name,) = struct.unpack_from("<I", raw, dynsym["offset"] + sym_idx * dynsym["entsize"])
        end = raw.index(b"\0", dynstr["offset"] + st_name)
        name = raw[dynstr["offset"] + st_name : end].decode("utf-8", "replace")
        if name == sym_name:
            hits.append(plt["addr"] + 16 * (idx + 1))
    require(len(hits) == 1, f"expected unique .plt slot for {sym_name}, found {hits}")
    return hits[0]


def resolve_unique_rodata_strings(raw: bytes, secs: list[dict]) -> dict[bytes, int]:
    rodata = next(s for s in secs if s["name"] == ".rodata")
    blob = raw[rodata["offset"] : rodata["offset"] + rodata["size"]]
    out: dict[bytes, int] = {}
    for needle in UNIQUE_RODATA_STRINGS:
        hits = []
        pos = 0
        while True:
            idx = blob.find(needle, pos)
            if idx == -1:
                break
            hits.append(rodata["addr"] + idx)
            pos = idx + 1
        require(len(hits) == 1, f"expected unique .rodata match for {needle!r}, found {hits}")
        out[needle] = hits[0]
    return out


def verify_caller_site(raw: bytes, secs: list[dict], site: int, expected_callee: int) -> dict:
    call_bytes = read_text_slice(raw, secs, site, site + 5)
    require(call_bytes[0] == 0xE8, f"expected E8 call at {site:#x}")
    (disp,) = struct.unpack_from("<i", call_bytes, 1)
    dst = site + 5 + disp
    require(dst == expected_callee, f"call at {site:#x} targets {dst:#x}, expected {expected_callee:#x}")
    return {"call_site": hex(site), "call_hex": call_bytes.hex(), "callee": hex(dst)}


def extract_unplaced_from_objs(obj_dir: Path) -> dict[str, dict]:
    """Extract both LiveAux and SimAux `register_outcome_deployer` sections and SHT_RELA relocs."""
    found: dict[str, dict] = {}
    for obj in sorted(obj_dir.glob("exch-*.rcgu.o")):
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
            if (
                st_type == 2
                and "register_outcome_deployer" in name
                and ".llvm." not in name
                and st_shndx < len(secs)
            ):
                sec = secs[st_shndx]
                body = data[sec["offset"] + st_val : sec["offset"] + st_val + st_size]
                # Classify live vs sim purely from the halted field offset in the rebuilt body
                # (`cmp BYTE PTR [rsi+0x4e1c], 0` vs `cmp BYTE PTR [rsi+0x42ac], 0` at offset 0x17).
                require(len(body) >= 0x1E and body[0x17:0x19] == b"\x80\xbe", f"unexpected entry opcode in {name}")
                (disp,) = struct.unpack_from("<i", body, 0x19)
                if disp == 0x4E1C:
                    key = "live"
                elif disp == 0x42AC:
                    key = "sim"
                else:
                    key = f"other_{disp:#x}"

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
                                        # For PC-relative lea [rip+disp32], addend is (in_sec_off - 4).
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
                require(key not in found, f"duplicate {key} instantiation")
                found[key] = {"symbol": name, "body": body, "relocs": relocs}
    return found


def build_variant(target_dir: Path, extra_rustc_args: list[str] | None = None) -> tuple[dict[str, dict], str]:
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    cmd = [
        "cargo", "+1.95.0", "rustc",
        "--release", "--offline", "--locked",
        "-p", "exch",
        "--manifest-path", str(HERE / "Cargo.toml"),
        "--", "-C", "save-temps",
    ]
    if extra_rustc_args:
        cmd.extend(extra_rustc_args)
    # Remove stale exch*.rcgu.o so we never pick up an older variant's objects
    deps_dir = target_dir / "release" / "deps"
    if deps_dir.is_dir():
        for old in deps_dir.glob("exch*"):
            if old.is_file():
                old.unlink()
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True)
    require(proc.returncode == 0, f"cargo rustc failed:\n{proc.stderr}")
    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    extracted = extract_unplaced_from_objs(deps_dir)
    return extracted, rustc_ver


def run_rust_tests(target_dir: Path) -> str:
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    cmd = [
        "cargo", "+1.95.0", "test",
        "--offline", "--locked",
        "-p", "exch",
        "--manifest-path", str(HERE / "Cargo.toml"),
    ]
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True)
    require(proc.returncode == 0, f"cargo test failed:\n{proc.stderr}\n{proc.stdout}")
    return proc.stdout


def place_zero_peeking(
    fde_start: int,
    unplaced_body: bytes,
    relocs: list[dict],
    got_sdallocx: int,
    got_dup_venue: int,
    plt_unwind: int,
    rodata_map: dict[bytes, int],
) -> tuple[bytes, list[dict], list[dict]]:
    """Apply strict zero-peeking relocation placement for resolvable symbols; keep others unplaced."""
    placed = bytearray(unplaced_body)
    placed_log = []
    surviving = []

    for r in relocs:
        off = r["offset"]
        kind = r["kind"]
        sym = r["symbol"]
        addend = r["addend"]
        preview = r["_rodata_preview"]

        resolved_va: int | None = None
        source = ""

        if "lookup_user_state" in sym and kind in (R_X86_64_PC32, R_X86_64_PLT32):
            resolved_va = LOOKUP_USER_STATE_VA
            source = f"registered:{LOOKUP_USER_STATE_WIN}"
        elif "is_dup_venue" in sym and kind in R_X86_64_GOTPCREL_TYPES:
            resolved_va = got_dup_venue
            source = f"got:{IS_DUP_VENUE_WIN}"
        elif "_rjem_sdallocx" in sym and kind in R_X86_64_GOTPCREL_TYPES:
            resolved_va = got_sdallocx
            source = f"got:{SDALLOCX_WIN}"
        elif sym == "_Unwind_Resume" and kind in (R_X86_64_PC32, R_X86_64_PLT32):
            resolved_va = plt_unwind
            source = "plt:.rela.plt[_Unwind_Resume]"
        elif preview and kind in (R_X86_64_PC32, R_X86_64_PLT32):
            for needle, va in rodata_map.items():
                if preview.startswith(needle):
                    resolved_va = va
                    source = f"rodata_unique:{needle.decode()}"
                    break

        if resolved_va is not None:
            disp = resolved_va + addend - (fde_start + off)
            require(-0x80000000 <= disp <= 0x7FFFFFFF, f"reloc disp overflow at {off}")
            struct.pack_into("<i", placed, off, disp)
            placed_log.append({
                "offset": off,
                "kind": kind,
                "symbol": sym,
                "target_va": hex(resolved_va),
                "source": source,
            })
        else:
            surviving.append({
                "offset": off,
                "width": 4,
                "kind": kind,
                "symbol": sym,
                "addend": addend,
            })

    return bytes(placed), placed_log, surviving


def count_non_reloc_diffs(a: bytes, b: bytes, relocs: list[dict]) -> list[int]:
    if len(a) != len(b):
        return [-1]
    masked = set()
    for r in relocs:
        for i in range(r["offset"], r["offset"] + r["width"]):
            masked.add(i)
    return [i for i in range(len(a)) if i not in masked and a[i] != b[i]]


def verify_all(write_outputs: bool) -> dict:
    node_path = ROOT / TARGET_REL
    require(node_path.is_file(), f"missing target binary {node_path}")
    raw = node_path.read_bytes()
    actual_sha = sha256_hex(raw)
    require(actual_sha == TARGET_SHA256, f"target sha mismatch: {actual_sha}")

    secs = parse_elf_sections(raw)
    _, fdes = eh_frame_records(raw)
    eh_map = {(rec["start"], rec["end"]): rec for rec in fdes}

    # Verify registered dependency windows exist in live registry
    reg = byte_progress.load_registry(ROOT)
    by_id = {w["id"]: w for w in reg["windows"]}
    for wid, expected_va in [
        (LOOKUP_USER_STATE_WIN, LOOKUP_USER_STATE_VA),
        (IS_DUP_VENUE_WIN, IS_DUP_VENUE_VA),
        (SDALLOCX_WIN, SDALLOCX_VA),
    ]:
        require(wid in by_id, f"missing dependency window {wid}")
        require(by_id[wid]["start"] == expected_va, f"unexpected start for {wid}")

    got_sdallocx = resolve_got_slot_zero_peeking(raw, secs, SDALLOCX_VA)
    got_dup_venue = resolve_got_slot_zero_peeking(raw, secs, IS_DUP_VENUE_VA)
    plt_unwind = resolve_plt_slot_zero_peeking(raw, secs, "_Unwind_Resume")
    rodata_map = resolve_unique_rodata_strings(raw, secs)

    with tempfile.TemporaryDirectory(prefix="re010_55da6f0_") as tmp:
        tmp_path = Path(tmp)
        ext1, rustc_ver = build_variant(tmp_path / "b1")
        ext2, _ = build_variant(tmp_path / "b2")
        require("live" in ext1 and "sim" in ext1, f"missing instantiations: {list(ext1)}")
        require(ext1["live"]["body"] == ext2["live"]["body"], "non-deterministic live build")
        require(ext1["sim"]["body"] == ext2["sim"]["body"], "non-deterministic sim build")

        test_out = run_rust_tests(tmp_path / "b1")
        test_summary = next((ln.strip() for ln in test_out.splitlines() if "test result:" in ln), "ok")

        # Source negative control 1: wrong LiveAux shift (0xb78 vs 0xb70)
        ext_ctl_aux, _ = build_variant(tmp_path / "b1", ["--cfg", "ctl_wrong_aux_shift"])
        require("live" not in ext_ctl_aux, "ctl_wrong_aux_shift unexpectedly matched 0x4e1c")
        ctl_aux_key = next(k for k in ext_ctl_aux if k != "sim")
        tgt_live = read_text_slice(raw, secs, FDES[0]["start"], FDES[0]["end"])
        ctl_aux_diffs = count_non_reloc_diffs(ext_ctl_aux[ctl_aux_key]["body"], tgt_live, ext_ctl_aux[ctl_aux_key]["relocs"])
        require(len(ctl_aux_diffs) > 0, "ctl_wrong_aux_shift was not rejected")

        # Source negative control 2: wrong tier comparison order (`st.tier < C2 || self.flag_tier2`)
        ext_ctl_tier, _ = build_variant(tmp_path / "b1", ["--cfg", "ctl_wrong_tier_cmp"])
        ctl_tier_diffs = count_non_reloc_diffs(ext_ctl_tier["live"]["body"], tgt_live, ext_ctl_tier["live"]["relocs"])
        require(len(ctl_tier_diffs) > 0, "ctl_wrong_tier_cmp was not rejected")

    bodies_buf = bytearray()
    records = []
    mutation_results = []
    total_raw_equal = 0
    total_surviving_relocs = 0

    for spec in FDES:
        key = spec["key"]
        fde_start, fde_end, fde_size = spec["start"], spec["end"], spec["size"]
        require((fde_start, fde_end) in eh_map, f"missing .eh_frame FDE {fde_start:#x}..{fde_end:#x}")
        eh_rec = eh_map[(fde_start, fde_end)]
        caller_info = verify_caller_site(raw, secs, spec["caller_site"], fde_start)
        tgt_body = read_text_slice(raw, secs, fde_start, fde_end)
        require(len(tgt_body) == fde_size, "target body size mismatch")

        item = ext1[key]
        unplaced_body = item["body"]
        unplaced_relocs = item["relocs"]
        require(len(unplaced_body) == fde_size, f"{key} body size {len(unplaced_body)} != {fde_size}")
        unplaced_diffs = count_non_reloc_diffs(unplaced_body, tgt_body, unplaced_relocs)
        require(unplaced_diffs == [], f"{key} unplaced non-reloc diffs: {unplaced_diffs[:10]}")

        placed_body, placed_log, surviving = place_zero_peeking(
            fde_start,
            unplaced_body,
            unplaced_relocs,
            got_sdallocx,
            got_dup_venue,
            plt_unwind,
            rodata_map,
        )
        placed_diffs = count_non_reloc_diffs(placed_body, tgt_body, surviving)
        require(placed_diffs == [], f"{key} placed non-reloc diffs: {placed_diffs[:10]}")
        require(len(placed_log) == 9, f"expected 9 placed relocs for {key}, got {len(placed_log)}")
        require(len(surviving) == 8, f"expected 8 surviving relocs for {key}, got {len(surviving)}")

        raw_eq = sum(1 for a, b in zip(placed_body, tgt_body) if a == b)
        total_raw_equal += raw_eq
        total_surviving_relocs += len(surviving)

        # Mutation controls: flip 8 distinct non-relocation bytes across the FDE and ensure each is detected
        masked = {i for r in surviving for i in range(r["offset"], r["offset"] + r["width"])}
        probe_offsets = [0, 0x19, 0x20, 0x7F, 0xC4, 0x10A, 0x240, 0x310]
        for mo in probe_offsets:
            require(mo not in masked, f"mutation offset {mo:#x} is masked")
            mut = bytearray(placed_body)
            mut[mo] ^= 0xFF
            mdiffs = count_non_reloc_diffs(bytes(mut), tgt_body, surviving)
            require(mdiffs == [mo], f"mutation at {key}+{mo:#x} not detected: {mdiffs}")
        mutation_results.append({"fde": hex(fde_start), "mutations_detected": len(probe_offsets)})

        src_offset = len(bodies_buf)
        bodies_buf.extend(placed_body)
        records.append({
            "id": spec["id"],
            "label": spec["label"],
            "component": "exchange",
            "dependency": "first-party",
            "source_kind": "clean-room rebuild",
            "start": fde_start,
            "end": fde_end,
            "eh_frame_lsda": hex(eh_rec["lsda"]) if eh_rec["lsda"] is not None else None,
            "caller": caller_info,
            "target_body_sha256": sha256_hex(tgt_body),
            "unplaced_body_sha256": sha256_hex(unplaced_body),
            "source_body_sha256": sha256_hex(placed_body),
            "source_offset": src_offset,
            "source_length": len(placed_body),
            "unplaced_raw_equal_bytes": sum(1 for a, b in zip(unplaced_body, tgt_body) if a == b),
            "raw_equal_bytes": raw_eq,
            "non_relocation_diffs": 0,
            "harness_symbol": item["symbol"],
            "placed_relocations": placed_log,
            "relocations": surviving,
        })

    bodies_bytes = bytes(bodies_buf)
    payload = {
        "target_sha256": TARGET_SHA256,
        "rustc": rustc_ver,
        "profile": {
            "opt_level": 3,
            "overflow_checks": True,
            "codegen_units": 16,
            "lto": "thin",
        },
        "total_bytes": sum(r["source_length"] for r in records),
        "total_raw_equal_bytes": total_raw_equal,
        "total_placed_relocations": sum(len(r["placed_relocations"]) for r in records),
        "total_relocations": total_surviving_relocs,
        "bodies_sha256": sha256_hex(bodies_bytes),
        "deterministic_double_build": True,
        "rust_unit_tests": test_summary,
        "negative_controls": [
            {
                "name": "ctl_wrong_aux_shift_b70_to_b78",
                "non_reloc_diffs": len(ctl_aux_diffs),
                "rejected": True,
            },
            {
                "name": "ctl_wrong_tier_cmp_order",
                "non_reloc_diffs": len(ctl_tier_diffs),
                "rejected": True,
            },
        ],
        "mutation_controls": mutation_results,
        "records": records,
    }

    def _strip_host_hashes(recs: list[dict]) -> list[dict]:
        """Strip path-salted rustc symbol hashes while retaining all byte/reloc invariants."""
        cleaned = []
        for r in recs:
            c = {k: v for k, v in r.items() if k not in ("harness_symbol", "placed_relocations", "relocations")}
            c["placed_relocations"] = [
                {k: v for k, v in pr.items() if k != "symbol"} for pr in r["placed_relocations"]
            ]
            c["relocations"] = [
                {k: v for k, v in rel.items() if k != "symbol"} for rel in r["relocations"]
            ]
            cleaned.append(c)
        return cleaned

    if write_outputs:
        (HERE / "bodies.bin").write_bytes(bodies_bytes)
        (HERE / "records.json").write_text(json.dumps(payload, indent=2) + "\n")
    else:
        require((HERE / "bodies.bin").read_bytes() == bodies_bytes, "checked-in bodies.bin mismatch")
        saved = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_224_0234)
        require(saved["bodies_sha256"] == payload["bodies_sha256"], "records.json bodies_sha256 mismatch")
        require(
            _strip_host_hashes(saved["records"]) == _strip_host_hashes(payload["records"]),
            "records.json records mismatch",
        )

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
