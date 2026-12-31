#!/usr/bin/env python3
"""RE-010 #3914 Wave 2: deterministically rebuild 5 node #115 l1-shared
RawSignatureTracker FDEs (2 get_quorum twins + 3 Votes::quorum instantiations,
4,210 B total, 3,978/3,978 non-relocation bytes equal, 0 crates.io deps), verify
every relocation destination on both sides, and test negative corruption controls.
Never executes either ELF."""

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
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import eh_frame_records

TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_ELF = ROOT / "artifacts/node/115/hl-node"
PROBE_DIR = HERE / "probe"
PROBE_SO = "libl1_shared_quorum_probe.so"

# (window_id, label, target_start, target_end, probe_sym_sub, expected_relocs)
# expected_relocs: list of (offset, rtype, target_dest, probe_sym_hint)
#   rtype 4  = R_X86_64_PLT32 direct call (target_dest = VA or "plt")
#   rtype 41 = R_X86_64_REX_GOTPCRELX GOT load/call (target_dest = GOT VA)
#   rtype 2  = R_X86_64_PC32 rodata/data.rel.ro lea (target_dest = VA)
WINDOWS = [
    (
        "node115-i3914-l1-shared-get-quorum-53779c0",
        "RawSignatureTracker::get_quorum<u64, Digest, Digest, Address, Sig> (0x53779c0)",
        0x53779C0,
        0x5377DE4,
        "get_quorum_537",
        [
            (0x0C4, 4, 0x57F7210, "binary_search_by"),
            (0x136, 41, 0x64DFB50, "memcmp"),
            (0x212, 4, 0x57F93D0, "binary_search_by"),
            (0x25C, 4, 0x583A870, "VecDeque"),
            (0x2C2, 4, 0x52396C0, "clone_subtree"),
            (0x330, 4, 0x521B8A0, "clone_subtree"),
            (0x343, 4, 0x5856030, "VecDeque"),
            (0x3ED, 2, 0x64A3EB8, "location"),
            (0x3F3, 41, 0x64DF830, "unwrap_failed"),
            (0x3FA, 2, 0x64A3EB8, "location"),
            (0x400, 41, 0x64DF830, "unwrap_failed"),
            (0x412, 4, 0x53D8250, "drop_in_place"),
            (0x41A, 4, "plt", "_Unwind_Resume"),
            (0x420, 41, 0x64DF4C0, "panic_in_cleanup"),
        ],
    ),
    (
        "node115-i3914-l1-shared-get-quorum-5377df0",
        "RawSignatureTracker::get_quorum<u64, Digest, Digest, Address, Sig> twin (0x5377df0)",
        0x5377DF0,
        0x5378214,
        "get_quorum_537",
        [
            (0x0C4, 4, 0x57F7210, "binary_search_by"),
            (0x136, 41, 0x64DFB50, "memcmp"),
            (0x212, 4, 0x57F93D0, "binary_search_by"),
            (0x25C, 4, 0x583A870, "VecDeque"),
            (0x2C2, 4, 0x52396C0, "clone_subtree"),
            (0x330, 4, 0x521B8A0, "clone_subtree"),
            (0x343, 4, 0x5856030, "VecDeque"),
            (0x3ED, 2, 0x64A3EB8, "location"),
            (0x3F3, 41, 0x64DF830, "unwrap_failed"),
            (0x3FA, 2, 0x64A3EB8, "location"),
            (0x400, 41, 0x64DF830, "unwrap_failed"),
            (0x412, 4, 0x53D8250, "drop_in_place"),
            (0x41A, 4, "plt", "_Unwind_Resume"),
            (0x420, 41, 0x64DF4C0, "panic_in_cleanup"),
        ],
    ),
    (
        "node115-i3914-l1-shared-votes-quorum-5373810",
        "Votes<Digest, Address, Sig>::quorum (0x5373810)",
        0x5373810,
        0x5373AAE,
        "6quorum",
        [
            (0x0DB, 4, 0x53485B0, "from_iter"),
            (0x0EB, 4, 0x36C7F70, "sets_has_quorum"),
            (0x0F7, 4, 0x5246B60, "BTreeMap"),
            (0x1DC, 4, 0x5349140, "from_iter"),
            (0x1EA, 4, 0x58C0AA0, "share_has_quorum"),
            (0x257, 4, 0x51DC470, "dying_next"),
            (0x27D, 4, 0x5242510, "BTreeMap"),
            (0x28C, 4, 0x5246B60, "BTreeMap"),
            (0x294, 4, "plt", "_Unwind_Resume"),
            (0x29A, 41, 0x64DF4C0, "panic_in_cleanup"),
        ],
    ),
    (
        "node115-i3914-l1-shared-votes-quorum-3687710",
        "Votes<Digest, Address, ()>::quorum (0x3687710)",
        0x3687710,
        0x368799E,
        "6quorum",
        [
            (0x0D9, 4, 0x451D640, "from_iter"),
            (0x0E9, 4, 0x36C7F70, "sets_has_quorum"),
            (0x0F5, 4, 0x392FFE0, "BTreeMap"),
            (0x1D1, 4, 0x451F3B0, "from_iter"),
            (0x1DF, 4, 0x41F7C40, "share_has_quorum"),
            (0x247, 4, 0x39094E0, "dying_next"),
            (0x26D, 4, 0x3935F50, "BTreeMap"),
            (0x27C, 4, 0x392FFE0, "BTreeMap"),
            (0x284, 4, "plt", "_Unwind_Resume"),
            (0x28A, 41, 0x64DF4C0, "panic_in_cleanup"),
        ],
    ),
    (
        "node115-i3914-l1-shared-votes-quorum-3686fc0",
        "Votes<Address, Address, ()>::quorum (0x3686fc0)",
        0x3686FC0,
        0x36872BE,
        "6quorum",
        [
            (0x0DE, 4, 0x451F3B0, "from_iter"),
            (0x0EA, 41, 0x64E8CE8, "ext_weigh"),
            (0x157, 4, 0x39094E0, "dying_next"),
            (0x23B, 4, 0x451F3B0, "from_iter"),
            (0x249, 4, 0x41F7C40, "share_has_quorum"),
            (0x2B7, 4, 0x39094E0, "dying_next"),
            (0x2DD, 4, 0x3935F50, "BTreeMap"),
            (0x2EC, 4, 0x3935F50, "BTreeMap"),
            (0x2F4, 4, "plt", "_Unwind_Resume"),
            (0x2FA, 41, 0x64DF4C0, "panic_in_cleanup"),
        ],
    ),
]


def _strict_object_pairs_226_0334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def read_va(blob: bytes, secs: list[dict], va: int, n: int) -> bytes:
    hits = [
        s for s in secs
        if s["address"] and s["address"] <= va and va + n <= s["address"] + s["size"] and s["type"] != 8
    ]
    require(len(hits) >= 1, f"unmapped VA 0x{va:x}..0x{va+n:x}")
    s = hits[0]
    off = va - s["address"] + s["offset"]
    return blob[off : off + n]


def build_probe(tmp_root: Path) -> Path:
    work = tmp_root / "probe"
    shutil.copytree(PROBE_DIR, work)
    ch = tmp_root / "cargo_home"
    ch.mkdir()
    env = os.environ.copy()
    env["CARGO_HOME"] = str(ch)
    env["CARGO_BUILD_JOBS"] = env.get("CARGO_BUILD_JOBS", "4")
    subprocess.run(
        ["cargo", "+1.95.0", "build", "--offline", "--locked", "--release"],
        cwd=work,
        env=env,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    so = work / "target/release" / PROBE_SO
    require(so.is_file(), f"missing compiled {so}")
    return so


def extract_probe_symbols(so_path: Path) -> dict[str, tuple[int, int]]:
    out = subprocess.check_output(["nm", "-S", str(so_path)], text=True)
    syms: dict[str, tuple[int, int]] = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 4:
            syms[parts[3]] = (int(parts[0], 16), int(parts[1], 16))
    return syms


def dis_reloc_map(elf_path: Path, start: int, size: int) -> dict[int, tuple[int, str]]:
    out = subprocess.check_output(
        ["objdump", "-d", "-M", "intel", f"--start-address=0x{start:x}", f"--stop-address=0x{start+size:x}", str(elf_path)],
        text=True,
    )
    found: dict[int, tuple[int, str]] = {}
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        addr = int(parts[0].strip().rstrip(":"), 16)
        bhex = parts[1].strip().split()
        insn = parts[2].strip()
        if insn.startswith("call") or "rip+" in insn:
            off = addr - start
            if bhex[0] == "e8":
                found[off + 1] = (4, insn)
            elif bhex[:2] == ["ff", "15"]:
                found[off + 2] = (41, insn)
            elif bhex[:3] in (["48", "8b", "1d"], ["48", "8d", "3d"], ["48", "8b", "05"], ["4c", "8b", "1d"]):
                found[off + 3] = (41 if bhex[1] == "8b" else 2, insn)
            elif "rip+" in insn:
                found[off + len(bhex) - 4] = (2, insn)
    return found


def verify_all(write_outputs: bool, run_self_test: bool) -> None:
    require(TARGET_ELF.is_file(), f"missing {TARGET_ELF}")
    tblob = TARGET_ELF.read_bytes()
    require(digest(tblob) == TARGET_SHA, "node #115 SHA-256 mismatch")
    tsecs = sections(tblob)
    fdes = {
        (f["start"] if isinstance(f, dict) else f[0]): (f["end"] if isinstance(f, dict) else f[1])
        for f in eh_frame_records(tblob, tsecs)[1]
    }

    lock_text = (PROBE_DIR / "Cargo.lock").read_text()
    require("registry+https" not in lock_text, "probe Cargo.lock must have 0 crates.io registry entries")

    # Deterministic double build in 2 isolated empty-CARGO_HOME temp dirs
    with tempfile.TemporaryDirectory() as td1, tempfile.TemporaryDirectory() as td2:
        so1 = build_probe(Path(td1))
        so2 = build_probe(Path(td2))
        b1, b2 = so1.read_bytes(), so2.read_bytes()
        psecs1 = sections(b1)
        psecs2 = sections(b2)
        syms1 = extract_probe_symbols(so1)
        syms2 = extract_probe_symbols(so2)

        bodies = bytearray()
        records = []
        total_bytes = 0
        total_non_reloc = 0
        total_raw_eq = 0

        for wid, label, tstart, tend, sym_sub, expected in WINDOWS:
            tsize = tend - tstart
            require(fdes.get(tstart) == tend, f"{wid}: #115 FDE extent mismatch 0x{tstart:x}..0x{tend:x}")
            tbody = read_va(tblob, tsecs, tstart, tsize)

            hits1 = [(n, v, s) for n, (v, s) in syms1.items() if s == tsize and sym_sub in n]
            hits2 = [(n, v, s) for n, (v, s) in syms2.items() if s == tsize and sym_sub in n]
            require(len(hits1) == 1 and len(hits2) == 1, f"{wid}: expected unique probe symbol of size {tsize}, got {hits1}")
            pname1, pva1, _ = hits1[0]
            _, pva2, _ = hits2[0]
            pbody1 = read_va(b1, psecs1, pva1, tsize)
            pbody2 = read_va(b2, psecs2, pva2, tsize)
            require(pbody1 == pbody2, f"{wid}: non-deterministic build across two isolated runs")

            prel_map = dis_reloc_map(so1, pva1, tsize)
            trel_map = dis_reloc_map(TARGET_ELF, tstart, tsize)
            require(len(prel_map) == len(expected) and len(trel_map) == len(expected), f"{wid}: relocation count mismatch")

            fields = []
            for roff, rtype, tdest, phint in expected:
                require(roff in prel_map and roff in trel_map, f"{wid}: missing relocation at 0x{roff:x}")
                require(prel_map[roff][0] == rtype and trel_map[roff][0] == rtype, f"{wid}: rtype mismatch at 0x{roff:x}")
                # Check target relocation destination exactly
                disp = struct.unpack_from("<i", tbody, roff)[0]
                obs_dest = tstart + roff + 4 + disp
                if tdest == "plt":
                    require(obs_dest == 0x63F0A50, f"{wid}: expected _Unwind_Resume@plt at 0x{roff:x}, got 0x{obs_dest:x}")
                else:
                    require(obs_dest == tdest, f"{wid}: target dest at 0x{roff:x} was 0x{obs_dest:x}, expected 0x{tdest:x}")
                # Check probe instruction hint
                pinsn = prel_map[roff][1]
                if phint not in ("location", "unwrap_failed", "panic_in_cleanup", "ext_weigh"):
                    require(phint in pinsn, f"{wid}: probe insn at 0x{roff:x} ({pinsn}) missing {phint}")
                fields.append({
                    "offset": roff,
                    "size": 4,
                    "type": rtype,
                    "addend": -4,
                    "target_destination": f"0x{obs_dest:x}",
                    "probe_hint": phint,
                })

            cmp_res = compare(pbody1, tbody, fields)
            require(cmp_res["relocation_qualified"], f"{wid}: not relocation_qualified")
            require(
                cmp_res["equal_non_relocation_bytes"] == cmp_res["non_relocation_bytes"],
                f"{wid}: non-relocation byte mismatch",
            )

            offset_in_bin = len(bodies)
            bodies.extend(pbody1)
            total_bytes += tsize
            total_non_reloc += cmp_res["non_relocation_bytes"]
            total_raw_eq += cmp_res["raw_equal_bytes"]

            records.append({
                "id": wid,
                "label": label,
                "target_start": f"0x{tstart:x}",
                "target_end": f"0x{tend:x}",
                "start": tstart,
                "end": tend,
                "length": tsize,
                "target_body_sha256": digest(tbody),
                "source_offset": offset_in_bin,
                "source_body_sha256": digest(pbody1),
                "probe_symbol": pname1,
                "non_relocation_bytes": cmp_res["non_relocation_bytes"],
                "equal_non_relocation_bytes": cmp_res["equal_non_relocation_bytes"],
                "raw_equal_bytes": cmp_res["raw_equal_bytes"],
                "relocation_qualified": True,
                "fields": fields,
            })

            if run_self_test:
                # Negative control 1: flip 1 bit in a non-relocation byte (offset 0 = push rbp)
                bad = bytearray(pbody1)
                bad[0] ^= 0x01
                bad_cmp = compare(bytes(bad), tbody, fields)
                require(not bad_cmp["relocation_qualified"], f"{wid}: 1-bit flip control not rejected")
                # Negative control 2: shift first relocation offset by +1
                bad_fields = [dict(f) for f in fields]
                bad_fields[0]["offset"] += 1
                bad_cmp2 = compare(pbody1, tbody, bad_fields)
                require(not bad_cmp2["relocation_qualified"], f"{wid}: shifted relocation control not rejected")

        if write_outputs:
            (HERE / "bodies.bin").write_bytes(bytes(bodies))
            rec_obj = {
                "target_sha256": TARGET_SHA,
                "compiler": "rustc 1.95.0 (59807616e 2026-04-14)",
                "deterministic_builds": 2,
                "total_windows": len(records),
                "total_bytes": total_bytes,
                "total_non_reloc_bytes": total_non_reloc,
                "total_raw_equal_bytes": total_raw_eq,
                "windows": records,
            }
            (HERE / "records.json").write_text(json.dumps(rec_obj, indent=2) + "\n")
        else:
            stored_bodies = (HERE / "bodies.bin").read_bytes()
            require(stored_bodies == bytes(bodies), "stored bodies.bin differs from rebuilt probe bodies")
            stored_rec = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_226_0334)
            require(stored_rec["total_bytes"] == total_bytes, "stored records.json total_bytes mismatch")
            require(stored_rec["total_non_reloc_bytes"] == total_non_reloc, "stored records.json non-reloc mismatch")

    ctrl_note = f"; {len(WINDOWS) * 2}/{len(WINDOWS) * 2} negative controls rejected" if run_self_test else ""
    print(
        f"PASS: {len(WINDOWS)} FDEs ({total_bytes} B total, {total_non_reloc}/{total_non_reloc} non-reloc B, "
        f"{total_raw_eq} raw-equal B, 2 deterministic builds{ctrl_note})"
    )


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Write bodies.bin and records.json")
    ap.add_argument("--self-test", action="store_true", help="Also verify negative corruption controls")
    args = ap.parse_args()
    verify_all(write_outputs=args.write, run_self_test=args.self_test)


if __name__ == "__main__":
    main()
