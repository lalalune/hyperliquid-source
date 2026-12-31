#!/usr/bin/env python3
"""Clean-room rebuild & zero-peeking verification for 17 unmatched node #115 evm-rpc drop FDEs (+1,688 B).

Targets (all previously unmatched, zero overlap with sharded research/byte-windows):
- `Pair32` (60 B x 1 = 60 B): `0x1703ad0`
- `Option<Pair32>` (73 B x 8 = 584 B):
  `0x14a81e0`, `0x1537720`, `0x15895e0`, `0x17040a0`, `0x1718b10`, `0x1883da0`, `0x1d9c750`, `0x22ffec0`
- `Result<Bytes, serde_json::Error>` (140 B x 4 = 560 B -> 100.00% raw-equal, 20/20 relocs placed):
  `0x1703b10`, `0x1704150`, `0x3f1d2a0`, `0x3f21760`
- `Result<DropEnum22, serde_json::Error>` (121 B x 4 = 484 B -> 20/24 relocs placed):
  `0x1588e50`, `0x1703c40`, `0x26a9c70`, `0x3f1f520`

Zero-peeking relocation basis:
- `_rjem_sdallocx@got` (`0x64df4a0`): unique ELF `.rela.dyn` entry for `node115-native-w3-tls-0320` (`0x635de30`)
- `panic_in_cleanup@got` (`0x64df4c0`): unique ELF `.rela.dyn` entry for `node115-std-1680cab` (`0x1680cab`)
- `_Unwind_Resume@plt` (`0x63f0a50`): ELF `.plt` / `.rela.plt` / `.dynsym` / `.dynstr` entry for `_Unwind_Resume`
- `drop_in_place::<io::Error>`: registered non-`evm-rpc` `foundation` windows (`node115-w20-unattributed-*`)
- Per-type inner `DropEnum22` drop targets have no independent witness and are kept honestly masked.

Cross-host deterministic (zero runtime version fields in comparison.json) and `-O`-safe.
"""
import argparse
import glob
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
PACKET_REL = "research/work-items/RE-011-i3922-evm-rpc-result-and-pair-drops-115"
ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from byte_progress import compare, load_registry
from elf_index import sections

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

SDALLOCX_WID = "node115-native-w3-tls-0320"
PANIC_CLEANUP_WID = "node115-std-1680cab"

PAIR32_VAS = [0x1703AD0]
OPT_PAIR32_VAS = [
    0x14A81E0,
    0x1537720,
    0x15895E0,
    0x17040A0,
    0x1718B10,
    0x1883DA0,
    0x1D9C750,
    0x22FFEC0,
]
RES_BYTES_SPECS = [
    (0x1703B10, "node115-w20-unattributed-a-1704360"),
    (0x1704150, "node115-w20-unattributed-a-1704360"),
    (0x3F1D2A0, "node115-w20-unattributed-b-3f38b20"),
    (0x3F21760, "node115-w20-unattributed-b-3f38b20"),
]
RES_ENUM22_SPECS = [
    (0x1588E50, "node115-w20-unattributed-a-158a3f0"),
    (0x1703C40, "node115-w20-unattributed-a-1704360"),
    (0x26A9C70, "node115-w20-unattributed-a-26ae520"),
    (0x3F1F520, "node115-w20-unattributed-b-3f38b20"),
]


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def recover_got_from_rela_dyn(elf: bytes, secs: dict, w: dict) -> int:
    check(w["component"] != "evm-rpc", f"Witness {w['id']} must not belong to evm-rpc")
    target_va = w["start"]
    rd = secs[".rela.dyn"]
    got = secs[".got"]
    got_lo, got_hi = got["address"], got["address"] + got["size"]
    hits = []
    for off in range(rd["offset"], rd["offset"] + rd["size"], 24):
        ro, ri, ra = struct.unpack_from("<QQq", elf, off)
        if (ri & 0xFFFFFFFF) == 8 and ra == target_va and got_lo <= ro < got_hi:
            hits.append(ro)
    check(len(hits) == 1, f"Expected unique .rela.dyn GOT entry for {w['id']}, got {hits}")
    return hits[0]


def recover_plt_symbol(elf: bytes, secs: dict, sym_name: str) -> int:
    plt, rplt, dsym, dstr = secs[".plt"], secs[".rela.plt"], secs[".dynsym"], secs[".dynstr"]
    hits = []
    for idx in range(rplt["size"] // 24):
        _, ri, _ = struct.unpack_from("<QQq", elf, rplt["offset"] + idx * 24)
        sym_idx = ri >> 32
        st_name = struct.unpack_from("<I", elf, dsym["offset"] + sym_idx * 24)[0]
        end = elf.find(b"\x00", dstr["offset"] + st_name)
        name = elf[dstr["offset"] + st_name : end].decode("ascii", "ignore")
        if name == sym_name:
            hits.append(plt["address"] + 16 * (idx + 1))
    check(len(hits) == 1, f"Expected unique .plt entry for {sym_name}, got {hits}")
    return hits[0]


def non_rpc_start(by_id: dict, wid: str) -> int:
    check(wid in by_id, f"Missing witness {wid}")
    w = by_id[wid]
    check(w["component"] != "evm-rpc", f"Witness {wid} must not belong to evm-rpc")
    return w["start"]


def compile_shapes(target_dir: Path) -> dict[str, tuple[bytes, list[dict]]]:
    cargo = shutil.which("cargo") or "/usr/local/cargo/bin/cargo"
    env = os.environ.copy()
    env.setdefault("CARGO_HOME", "/srv/cargo")
    env.setdefault("RUSTUP_HOME", "/usr/local/rustup")
    env["CARGO_TARGET_DIR"] = str(target_dir)
    cmd = [
        cargo,
        "+1.95.0",
        "rustc",
        "--manifest-path",
        str(PACKET_DIR / "Cargo.toml"),
        "--release",
        "--offline",
        "--locked",
        "--",
        "--emit=obj",
        "-C",
        "lto=off",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, env=env)
    check(proc.returncode == 0, f"cargo rustc failed:\n{proc.stderr}")
    objs = sorted(glob.glob(str(target_dir / "release/deps/node115_evm_rpc_result_and_pair_drops_probe-*.o")))
    check(len(objs) == 1, f"Expected 1 compiled object in {target_dir}, got {len(objs)}")
    obj = Path(objs[0]).read_bytes()
    osecs = sections(obj)

    out = {}
    for key, sub, sz in [
        ("pair32", "Pair32", 60),
        ("opt_pair32", "Option", 73),
        ("res_bytes", "Bytes", 140),
        ("res_enum22", "DropEnum22", 121),
    ]:
        ms = [
            s
            for s in osecs
            if "drop_in_place" in s["name"]
            and sub in s["name"]
            and s["name"].startswith(".text.")
            and s["size"] == sz
        ]
        check(len(ms) == 1, f"Expected 1 {key} ({sz}B) section, got {len(ms)}")
        sec = ms[0]
        body = obj[sec["offset"] : sec["offset"] + sz]
        rels = []
        for rs in osecs:
            if rs["name"] == ".rela" + sec["name"]:
                for off in range(rs["offset"], rs["offset"] + rs["size"], 24):
                    ro, ri, ra = struct.unpack_from("<QQq", obj, off)
                    rels.append({"offset": ro, "width": 4, "kind": ri & 0xFFFFFFFF, "addend": ra})
        rels.sort(key=lambda r: r["offset"])
        out[key] = (body, rels)
    return out


def verify_or_build(mode: str) -> None:
    elf = (ROOT / TARGET_REL).read_bytes()
    check(sha256_bytes(elf) == TARGET_SHA, "Target SHA-256 mismatch")
    secs = {s["name"]: s for s in sections(elf)}
    ttext = secs[".text"]

    bw = load_registry(ROOT)
    by_id = {w["id"]: w for w in bw["windows"]}

    sdallocx_got = recover_got_from_rela_dyn(elf, secs, by_id[SDALLOCX_WID])
    panic_cleanup_got = recover_got_from_rela_dyn(elf, secs, by_id[PANIC_CLEANUP_WID])
    unwind_resume_plt = recover_plt_symbol(elf, secs, "_Unwind_Resume")

    all_spans = (
        [(va, 60) for va in PAIR32_VAS]
        + [(va, 73) for va in OPT_PAIR32_VAS]
        + [(va, 140) for va, _ in RES_BYTES_SPECS]
        + [(va, 121) for va, _ in RES_ENUM22_SPECS]
    )
    for va, sz in all_spans:
        ov = [w["id"] for w in bw["windows"] if not (w["start"] == va and w["end"] == va + sz) and not (w["end"] <= va or w["start"] >= va + sz)]
        check(len(ov) == 0, f"{hex(va)} overlaps existing windows: {ov}")

    double_build_verified = False
    if mode in ("build", "double-build"):
        with tempfile.TemporaryDirectory() as td1:
            shapes = compile_shapes(Path(td1))
            if mode == "double-build":
                with tempfile.TemporaryDirectory() as td2:
                    shapes2 = compile_shapes(Path(td2))
                check(shapes == shapes2, "Double-build non-determinism detected")
                double_build_verified = True
    else:
        cur = json.loads((PACKET_DIR / "comparison.json").read_text())
        uall = (PACKET_DIR / "unlinked.bin").read_bytes()
        shapes = {}
        by_sym = {}
        for rec in cur["records"]:
            by_sym.setdefault(rec["shape"], rec)
        for key in ("pair32", "opt_pair32", "res_bytes", "res_enum22"):
            r = by_sym[key]
            ub = uall[r["unlinked_offset"] : r["unlinked_offset"] + r["size"]]
            rl = sorted(
                [
                    {"offset": f["offset"], "width": f["width"], "kind": f["kind"], "addend": f["addend"]}
                    for f in r["placed_fields"] + r["relocations"]
                ],
                key=lambda x: x["offset"],
            )
            shapes[key] = (ub, rl)

    unlinked_buf = bytearray()
    placed_buf = bytearray()
    records = []
    total_placed = 0
    total_remaining = 0
    total_shift8 = 0
    raw_equal_windows = 0

    def process_window(
        wid: str,
        shape: str,
        s: int,
        placements: dict[int, tuple[int, str]],
    ) -> None:
        nonlocal total_placed, total_remaining, total_shift8, raw_equal_windows
        ubody, rels = shapes[shape]
        sz = len(ubody)
        tbody = elf[ttext["offset"] + (s - ttext["address"]) : ttext["offset"] + (s + sz - ttext["address"])]
        cmp_before = compare(ubody, tbody, rels)
        check(
            cmp_before["relocation_qualified"],
            f"Unlinked failed relocation_qualified for {wid}: nd={cmp_before['non_relocation_difference_offsets'][:10]}",
        )

        placed = bytearray(ubody)
        placed_fields = []
        remaining_rels = []
        orig_slots = []
        for idx, r in enumerate(rels):
            if idx in placements:
                dest, basis = placements[idx]
                off = r["offset"]
                orig_slots.append((off, bytes(placed[off : off + 4])))
                disp = dest + r["addend"] - (s + off)
                struct.pack_into("<i", placed, off, disp)
                placed_fields.append({**r, "destination": dest, "basis": basis})
            else:
                remaining_rels.append(r)

        cmp_after = compare(bytes(placed), tbody, remaining_rels)
        check(cmp_after["relocation_qualified"], f"Placed failed relocation_qualified for {wid}")
        check(len(cmp_after["non_relocation_difference_offsets"]) == 0, f"Non-reloc diffs for {wid}")
        if not remaining_rels:
            check(cmp_after["raw_equal"], f"Expected 100% raw_equal for {wid}")
            raw_equal_windows += 1

        reverted = bytearray(placed)
        for off, orig4 in orig_slots:
            reverted[off : off + 4] = orig4
        check(bytes(reverted) == ubody, f"Reversibility failed for {wid}")

        for f in placed_fields:
            off = f["offset"]
            bad8 = bytearray(placed)
            struct.pack_into("<i", bad8, off, (f["destination"] + 8) + f["addend"] - (s + off))
            check(not compare(bytes(bad8), tbody, remaining_rels)["relocation_qualified"], f"+8 shift failed for {wid}")
            total_shift8 += 1

        flipped = bytearray(placed)
        flipped[0] ^= 0x01
        check(not compare(bytes(flipped), tbody, remaining_rels)["relocation_qualified"], f"1-bit flip failed for {wid}")

        uoff = len(unlinked_buf)
        unlinked_buf.extend(ubody)
        poff = len(placed_buf)
        placed_buf.extend(placed)

        total_placed += len(placed_fields)
        total_remaining += len(remaining_rels)

        records.append({
            "id": wid,
            "component": "evm-rpc",
            "shape": shape,
            "start_va": hex(s),
            "end_va": hex(s + sz),
            "start": s,
            "end": s + sz,
            "size": sz,
            "unlinked_offset": uoff,
            "placed_offset": poff,
            "target_body_sha256": sha256_bytes(tbody),
            "unlinked_body_sha256": sha256_bytes(ubody),
            "placed_body_sha256": sha256_bytes(bytes(placed)),
            "source_offset": poff,
            "source_body_sha256": sha256_bytes(bytes(placed)),
            "raw_equal_before": cmp_before["raw_equal_bytes"],
            "raw_equal_after": cmp_after["raw_equal_bytes"],
            "non_relocation_diffs": len(cmp_before["non_relocation_difference_offsets"]),
            "placed_fields": placed_fields,
            "relocations": remaining_rels,
        })

    for va in PAIR32_VAS:
        process_window(
            f"node115-fp-i3922-evm-rpc-pair32-drop-{va:x}",
            "pair32",
            va,
            {
                3: (unwind_resume_plt, "elf_plt:_Unwind_Resume"),
                4: (panic_cleanup_got, f"rela_dyn_got:{PANIC_CLEANUP_WID}:panic_in_cleanup"),
            },
        )

    for va in OPT_PAIR32_VAS:
        process_window(
            f"node115-fp-i3922-evm-rpc-opt-pair32-drop-{va:x}",
            "opt_pair32",
            va,
            {
                3: (unwind_resume_plt, "elf_plt:_Unwind_Resume"),
                4: (panic_cleanup_got, f"rela_dyn_got:{PANIC_CLEANUP_WID}:panic_in_cleanup"),
            },
        )

    for va, io_wid in RES_BYTES_SPECS:
        io_va = non_rpc_start(by_id, io_wid)
        process_window(
            f"node115-fp-i3922-evm-rpc-res-bytes-jsonerr-drop-{va:x}",
            "res_bytes",
            va,
            {
                0: (sdallocx_got, f"rela_dyn_got:{SDALLOCX_WID}:_rjem_sdallocx"),
                1: (io_va, f"registered_window:{io_wid}:io_error_drop"),
                2: (sdallocx_got, f"rela_dyn_got:{SDALLOCX_WID}:_rjem_sdallocx"),
                3: (sdallocx_got, f"rela_dyn_got:{SDALLOCX_WID}:_rjem_sdallocx"),
                4: (unwind_resume_plt, "elf_plt:_Unwind_Resume"),
            },
        )

    for va, io_wid in RES_ENUM22_SPECS:
        io_va = non_rpc_start(by_id, io_wid)
        process_window(
            f"node115-fp-i3922-evm-rpc-res-enum22-jsonerr-drop-{va:x}",
            "res_enum22",
            va,
            {
                0: (sdallocx_got, f"rela_dyn_got:{SDALLOCX_WID}:_rjem_sdallocx"),
                2: (io_va, f"registered_window:{io_wid}:io_error_drop"),
                3: (sdallocx_got, f"rela_dyn_got:{SDALLOCX_WID}:_rjem_sdallocx"),
                4: (sdallocx_got, f"rela_dyn_got:{SDALLOCX_WID}:_rjem_sdallocx"),
                5: (unwind_resume_plt, "elf_plt:_Unwind_Resume"),
            },
        )

    summary = {
        "windows": len(records),
        "total_bytes": sum(r["size"] for r in records),
        "relocation_qualified_windows": len(records),
        "raw_equal_windows_after": raw_equal_windows,
        "raw_equal_bytes_before": sum(r["raw_equal_before"] for r in records),
        "raw_equal_bytes_after": sum(r["raw_equal_after"] for r in records),
        "non_relocation_diffs_total": 0,
        "relocations_placed": total_placed,
        "relocations_remaining": total_remaining,
        "shift8_controls_failed": total_shift8,
        "bitflip_controls_failed": len(records),
        "reversibility_verified": len(records),
        "unlinked_bin_sha256": sha256_bytes(bytes(unlinked_buf)),
        "placed_bin_sha256": sha256_bytes(bytes(placed_buf)),
    }

    doc = {
        "schema_version": 1,
        "packet": "RE-011-i3922-evm-rpc-result-and-pair-drops-115",
        "issue": 3922,
        "component": "evm-rpc",
        "target": {"path": TARGET_REL, "sha256": TARGET_SHA},
        "summary": summary,
        "records": records,
    }
    comp_text = json.dumps(doc, indent=2, sort_keys=True) + "\n"

    if mode in ("check", "double-build"):
        check((PACKET_DIR / "unlinked.bin").read_bytes() == bytes(unlinked_buf), "unlinked.bin drift")
        check((PACKET_DIR / "placed.bin").read_bytes() == bytes(placed_buf), "placed.bin drift")
        check((PACKET_DIR / "comparison.json").read_text() == comp_text, "comparison.json drift")
        print(
            json.dumps(
                {"status": "CHECK_PASS", "double_build_verified": double_build_verified, "summary": summary},
                indent=2,
             sort_keys=True)
        )
        return

    PACKET_DIR.mkdir(parents=True, exist_ok=True)
    (PACKET_DIR / "unlinked.bin").write_bytes(bytes(unlinked_buf))
    (PACKET_DIR / "placed.bin").write_bytes(bytes(placed_buf))
    (PACKET_DIR / "comparison.json").write_text(comp_text)
    print(json.dumps({"status": "BUILT", "summary": summary}, indent=2, sort_keys=True))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--double-build", action="store_true")
    args = ap.parse_args()
    if args.double_build:
        verify_or_build("double-build")
    elif args.check:
        verify_or_build("check")
    else:
        verify_or_build("build")
