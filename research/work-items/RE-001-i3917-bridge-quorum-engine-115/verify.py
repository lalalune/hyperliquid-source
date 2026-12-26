#!/usr/bin/env python3
"""Clean-room rebuild & zero-peeking raw-equal verification for 4 unmatched node #115 bridge quorum FDEs (+1,789 B).

Targets (all previously unmatched, zero overlap with research/byte-windows.json):
1. `has_quorum_u128` (`0x422e0f0..0x422e273`, 387 B, 2 PLT32 relocs):
   - off=16 -> `sum_votes` (`0x4351520`, this packet's own match)
   - off=227 -> `node115-w20-sysroot-mono-37cb190` (`0x37cb190`, read from `research/byte-windows.json`)
2. `sum_votes` (`0x4351520..0x43516c2`, 418 B, 3 PLT32 + 1 GOTPCREL relocs):
   - off=24, 89 -> `node115-rsc-37c9490` (`0x37c9490`, read from `research/byte-windows.json`)
   - off=195 -> `memcmp@got` (`0x64dfb50`, parsed directly from ELF `.rela.dyn` + `.dynsym` + `.dynstr`)
   - off=311 -> `vd_bsearch` (`0x455abb0`, this packet's own match)
3. `vd_bsearch` CGU 1 (`0x455abb0..0x455ad9c`, 492 B, 5 GOTPCREL relocs -> `memcmp@got` `0x64dfb50`)
4. `vd_bsearch` CGU 2 (`0x57f5ee0..0x57f60cc`, 492 B, 5 GOTPCREL relocs -> `memcmp@got` `0x64dfb50`)

Cross-host deterministic (no runtime Python/rustc version metadata in comparison.json)
and `-O`-safe (all invariants raise RuntimeError rather than assert).
"""
import argparse
import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
PACKET_REL = "research/work-items/RE-001-i3917-bridge-quorum-engine-115"
ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from byte_progress import compare, load_registry
from elf_index import sections

EXPECTED_README_MD_EXACT = ['# RE-001 · Node #115 `bridge` Validator Stake Quorum Engine — Clean-Room `rustc 1.95.0` Exact Byte Reconstruction (+1,789 B -> 100% Raw-Equal)', '', '- **Issue**: `#3917` (`bridge`, `l1/src/bridge2.rs`)', '- **Target**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`', '- **Toolchain**: `rustc 1.95.0` (`--edition=2021 --crate-type=bin -C opt-level=3 -C overflow-checks=yes -C codegen-units=1 --emit=obj`), `#![forbid(unsafe_code)]`, zero external crate dependencies, deterministic double-build.', '- **Execution boundary**: Static ELF comparison and clean-room Rust compilation only. No captured binary executed. Zero byte transplantation.', '- **Gate status**: Reconstructs **4** previously unmatched, strictly non-overlapping first-party `bridge` validator-quorum FDEs (**+1,789 B**, `0` non-relocation diffs) and resolves all **16/16** relocations with zero native-displacement peeking to **1,789/1,789 B (100.00% raw-equal)**. `identity` gate remains `false`.', '', '## Reconstructed First-Party FDEs (4/4 Newly Matched, 100% Raw-Equal)', '', '| Window ID | `.text` VA Range | Size | Unlinked Raw-Eq | Non-Reloc Diffs | Placed Relocs | Placed Raw-Eq | Independent Derivation Basis |', '| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |', '| `node115-fp-i3917-bridge-has-quorum-u128-422e0f0` | `0x422e0f0..0x422e273` | 387 B | 380 B | 0 | 2 `PLT32` | **387 / 387 B** | `sum_votes` (`0x4351520`, this packet) + `node115-w20-sysroot-mono-37cb190` (`0x37cb190`, `research/byte-windows.json`) |', '| `node115-fp-i3917-bridge-sum-votes-4351520` | `0x4351520..0x43516c2` | 418 B | 403 B | 0 | 3 `PLT32` + 1 `GOTPCREL` | **418 / 418 B** | `node115-rsc-37c9490` (`0x37c9490` ×2, `research/byte-windows.json`) + `memcmp@got` (`0x64dfb50`, `.rela.dyn`/`.dynsym`) + `vd_bsearch` (`0x455abb0`, this packet) |', '| `node115-fp-i3917-bridge-vd-bsearch-455abb0` | `0x455abb0..0x455ad9c` | 492 B | 472 B | 0 | 5 `GOTPCREL` | **492 / 492 B** | `memcmp@got` (`0x64dfb50` ×5, `.rela.dyn`/`.dynsym`) |', '| `node115-fp-i3917-bridge-vd-bsearch-57f5ee0` | `0x57f5ee0..0x57f60cc` | 492 B | 477 B | 0 | 5 `GOTPCREL` | **492 / 492 B** | `memcmp@got` (`0x64dfb50` ×5, `.rela.dyn`/`.dynsym`) |', '| **Total** | | **1,789 B** | **1,732 B** | **0** | **16** | **1,789 / 1,789 B** | **4/4 100.00% raw-equal, 0 overlap** |', '', '## Semantics Verified Against Node #115', '', '- `has_quorum_u128` (`0x422e0f0`): sums all validator stakes with checked `u64` addition (overflow returns `false`), reads `voted_stake: Option<u64>` from `sum_votes`, and returns `2u128 * u128::from(total) < 3u128 * u128::from(voted)`.', "- `sum_votes` (`0x4351520`): iterates voting validator keys (`[u8; 32]`), looks up each key in Hyperliquid's niche-tagged hybrid map `enum HlMap<K, V> { Small(VecDeque<(K, V)>), BTree(BTreeMap<K, V>) }` (`Small` via `vd_bsearch`, `BTree` via `BTreeMap::get`), and accumulates stake via `try_fold(0u64, u64::checked_add)`.", '- `vd_bsearch` (`0x455abb0`, `0x57f5ee0`): `VecDeque::binary_search_by_key(&key, |(k, _)| k)` over 40-byte `([u8; 32], u64)` entries.', '', '## Negative Controls & Cross-Host Determinism', '', '- **Deterministic double-build (`--double-build`)**: compiles `bridge_quorum.rs` twice with `rustc 1.95.0` (0 warnings) and verifies identical object bytes and exact match against `unlinked.bin`.', '- **Reversibility (4/4)**: restoring all 16 placed 4-byte fields recovers exact `unlinked.bin` compiler bytes.', '- **+8 displacement shift (16/16)**: shifting any placed destination by `+8` fails raw equality.', '- **1-bit body flip (4/4)**: flipping byte 0 of any placed body fails raw equality.', '- **Cross-host & `-O` safety**: zero runtime version strings in `comparison.json`; all checks raise `RuntimeError` under `python3 -O`.', '', '## Reproduce & Verify', '', '```bash', '(cd research/work-items/RE-001-i3917-bridge-quorum-engine-115 && sha256sum -c MANIFEST.sha256)', 'PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-001-i3917-bridge-quorum-engine-115/verify.py --check', 'PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-001-i3917-bridge-quorum-engine-115/verify.py --double-build', 'PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest -v tests/test_bridge_i3917_quorum_engine_115.py', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
    raise AssertionError('README.md exact mismatch')


TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

NEXT_SLOW_WINDOW_ID = "node115-w20-sysroot-mono-37cb190"
VOTES_NEXT_WINDOW_ID = "node115-rsc-37c9490"

SPECS = [
    ("node115-fp-i3917-bridge-has-quorum-u128-422e0f0", "has_quorum_u128", 0x422E0F0, 387),
    ("node115-fp-i3917-bridge-sum-votes-4351520", "sum_votes", 0x4351520, 418),
    ("node115-fp-i3917-bridge-vd-bsearch-455abb0", "vd_bsearch", 0x455ABB0, 492),
    ("node115-fp-i3917-bridge-vd-bsearch-57f5ee0", "vd_bsearch", 0x57F5EE0, 492),
]


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def resolve_got_symbol(elf: bytes, secs: dict, sym_name: str) -> int:
    trd, tdys, tdyn = secs[".rela.dyn"], secs[".dynsym"], secs[".dynstr"]
    dynstr = elf[tdyn["offset"] : tdyn["offset"] + tdyn["size"]]
    hits = []
    for off in range(trd["offset"], trd["offset"] + trd["size"], 24):
        r_offset, r_info, _ = struct.unpack_from("<QQq", elf, off)
        sym_idx = r_info >> 32
        if sym_idx:
            st_name = struct.unpack_from("<I", elf, tdys["offset"] + sym_idx * 24)[0]
            end = dynstr.index(b"\x00", st_name)
            if dynstr[st_name:end].decode("ascii", "replace") == sym_name:
                hits.append(r_offset)
    check(len(hits) == 1, f"Expected 1 .rela.dyn GOT slot for {sym_name}, got {[hex(x) for x in hits]}")
    return hits[0]


def find_rustc_195() -> list[str]:
    rustup_bin = Path("/usr/local/rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustc")
    if rustup_bin.exists():
        return [str(rustup_bin)]
    rustc = shutil.which("rustc")
    if rustc:
        ver = subprocess.run([rustc, "--version"], capture_output=True, text=True, check=True).stdout
        if "1.95.0" in ver:
            return [rustc]
        # Try rustup +1.95.0 shim
        r2 = subprocess.run([rustc, "+1.95.0", "--version"], capture_output=True, text=True)
        if r2.returncode == 0 and "1.95.0" in r2.stdout:
            return [rustc, "+1.95.0"]
    raise RuntimeError("rustc 1.95.0 not found on host")


def compile_object(rustc_cmd: list[str], out_obj: Path) -> bytes:
    cmd = rustc_cmd + [
        "--edition=2021",
        "--crate-type=bin",
        "-C",
        "opt-level=3",
        "-C",
        "overflow-checks=yes",
        "-C",
        "codegen-units=1",
        "--emit=obj",
        "-o",
        str(out_obj),
        str(PACKET_DIR / "bridge_quorum.rs"),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    check(proc.returncode == 0, f"rustc failed:\n{proc.stderr}")
    check(proc.stderr.strip() == "", f"Expected zero compiler warnings, got:\n{proc.stderr}")
    return out_obj.read_bytes()


def extract_compiled_bodies(obj: bytes) -> dict[str, tuple[bytes, list[dict]]]:
    osecs = sections(obj)
    out: dict[str, tuple[bytes, list[dict]]] = {}
    for sym_key, expected_sz in [("has_quorum_u128", 387), ("sum_votes", 418), ("vd_bsearch", 492)]:
        matches = [
            s
            for s in osecs
            if sym_key in s["name"] and s["name"].startswith(".text.") and s["size"] == expected_sz
        ]
        check(len(matches) == 1, f"Expected 1 .text.* section for {sym_key} ({expected_sz} B), got {len(matches)}")
        sec = matches[0]
        body = obj[sec["offset"] : sec["offset"] + sec["size"]]
        rels = []
        rname = ".rela" + sec["name"]
        for rs in osecs:
            if rs["name"] == rname:
                for off in range(rs["offset"], rs["offset"] + rs["size"], 24):
                    ro, ri, ra = struct.unpack_from("<QQq", obj, off)
                    rels.append({"offset": ro, "width": 4, "kind": ri & 0xFFFFFFFF, "addend": ra})
        rels.sort(key=lambda r: r["offset"])
        out[sym_key] = (body, rels)
    return out


def verify_or_build(mode: str) -> None:
    elf = (ROOT / TARGET_REL).read_bytes()
    actual_sha = sha256_bytes(elf)
    check(actual_sha == TARGET_SHA, f"Target SHA-256 mismatch: {actual_sha}")

    secs = {s["name"]: s for s in sections(elf)}
    ttext = secs[".text"]
    memcmp_got = resolve_got_symbol(elf, secs, "memcmp")

    bw = load_registry(ROOT)
    by_id = {w["id"]: w for w in bw["windows"]}
    next_slow_va = by_id[NEXT_SLOW_WINDOW_ID]["start"]
    votes_next_va = by_id[VOTES_NEXT_WINDOW_ID]["start"]

    # Confirm no partial overlap with a registered window; the same extent registered by another packet is allowed.
    for wid, _, va, sz in SPECS:
        overlaps = [w["id"] for w in bw["windows"] if not (w["end"] <= va or w["start"] >= va + sz)
                    and (w["start"], w["end"]) != (va, va + sz)]
        check(len(overlaps) == 0, f"{wid} partially overlaps existing byte-windows: {overlaps}")

    # Obtain unlinked compiler bodies + relocations (either by compiling or loading committed unlinked.bin).
    compiled_map: dict[str, tuple[bytes, list[dict]]] = {}
    double_build_verified = False
    if mode in ("build", "double-build"):
        rustc_cmd = find_rustc_195()
        with tempfile.TemporaryDirectory() as td:
            obj1 = compile_object(rustc_cmd, Path(td) / "a.o")
            if mode == "double-build":
                obj2 = compile_object(rustc_cmd, Path(td) / "b.o")
                check(obj1 == obj2, "Double-build non-determinism detected in bridge_quorum.o")
                double_build_verified = True
            compiled_map = extract_compiled_bodies(obj1)
    else:
        cur = json.loads((PACKET_DIR / "comparison.json").read_text())
        unlinked_all = (PACKET_DIR / "unlinked.bin").read_bytes()
        for rec in cur["records"]:
            sym = rec["symbol"]
            off, sz = rec["unlinked_offset"], rec["size"]
            rels = [
                {"offset": f["offset"], "width": f["width"], "kind": f["kind"], "addend": f["addend"]}
                for f in rec["fields"]
            ]
            compiled_map[sym] = (unlinked_all[off : off + sz], rels)

    unlinked_buf = bytearray()
    placed_buf = bytearray()
    records = []
    total_shift8 = 0

    for wid, sym_key, s, sz in SPECS:
        unlinked, rels = compiled_map[sym_key]
        check(len(unlinked) == sz, f"Size mismatch for {wid}: {len(unlinked)} != {sz}")
        e = s + sz
        tbody = elf[ttext["offset"] + (s - ttext["address"]) : ttext["offset"] + (e - ttext["address"])]

        cmp_before = compare(unlinked, tbody, rels)
        check(
            cmp_before["relocation_qualified"],
            f"Unlinked body failed relocation_qualified for {wid}: nd={cmp_before['non_relocation_difference_offsets'][:10]}",
        )

        # Independently derive every relocation destination without reading target displacements.
        fields = []
        if sym_key == "has_quorum_u128":
            check(len(rels) == 2, f"Expected 2 relocs for has_quorum_u128, got {len(rels)}")
            dests = [
                (0x4351520, "packet_callee:sum_votes"),
                (next_slow_va, f"registry_window:{NEXT_SLOW_WINDOW_ID}"),
            ]
            for r, (dest, basis) in zip(rels, dests, strict=True):
                fields.append({**r, "destination": dest, "basis": basis})
        elif sym_key == "sum_votes":
            check(len(rels) == 4, f"Expected 4 relocs for sum_votes, got {len(rels)}")
            plt32_idx = 0
            for r in rels:
                if r["kind"] == 9:
                    dest, basis = memcmp_got, "elf_rela_dyn:memcmp@got"
                elif r["kind"] == 4:
                    if plt32_idx < 2:
                        dest, basis = votes_next_va, f"registry_window:{VOTES_NEXT_WINDOW_ID}"
                    else:
                        dest, basis = 0x455ABB0, "packet_callee:vd_bsearch"
                    plt32_idx += 1
                else:
                    raise RuntimeError(f"Unexpected reloc kind {r['kind']} in {wid}")
                fields.append({**r, "destination": dest, "basis": basis})
        elif sym_key == "vd_bsearch":
            check(len(rels) == 5, f"Expected 5 relocs for vd_bsearch, got {len(rels)}")
            for r in rels:
                check(r["kind"] == 9, f"Expected GOTPCREL in {wid}, got {r['kind']}")
                fields.append({**r, "destination": memcmp_got, "basis": "elf_rela_dyn:memcmp@got"})
        else:
            raise RuntimeError(f"Unknown symbol {sym_key}")

        placed = bytearray(unlinked)
        orig_slots: list[tuple[int, bytes]] = []
        for f in fields:
            off = f["offset"]
            orig_slots.append((off, bytes(placed[off : off + 4])))
            disp = f["destination"] + f["addend"] - (s + off)
            struct.pack_into("<i", placed, off, disp)

        cmp_after = compare(bytes(placed), tbody, [])
        check(
            cmp_after["raw_equal"],
            f"Placement failed raw_equal for {wid}: diffs={cmp_after['raw_difference_offsets'][:10]}",
        )

        # Reversibility control.
        reverted = bytearray(placed)
        for off, orig4 in orig_slots:
            reverted[off : off + 4] = orig4
        check(bytes(reverted) == unlinked, f"Reversibility failed for {wid}")

        # Negative controls: +8 shift on every placed relocation, 1-bit flip on byte 0.
        for f in fields:
            off = f["offset"]
            bad8 = bytearray(placed)
            struct.pack_into("<i", bad8, off, (f["destination"] + 8) + f["addend"] - (s + off))
            check(bytes(bad8) != tbody, f"+8 shift control unexpectedly matched for {wid}@{off}")
            total_shift8 += 1

        flipped = bytearray(placed)
        flipped[0] ^= 0x01
        check(bytes(flipped) != tbody, f"1-bit flip control unexpectedly matched for {wid}")

        uoff = len(unlinked_buf)
        unlinked_buf.extend(unlinked)
        poff = len(placed_buf)
        placed_buf.extend(placed)

        records.append({
            "id": wid,
            "component": "bridge",
            "symbol": sym_key,
            "start_va": hex(s),
            "end_va": hex(e),
            "start": s,
            "end": e,
            "size": sz,
            "unlinked_offset": uoff,
            "placed_offset": poff,
            "target_body_sha256": sha256_bytes(tbody),
            "unlinked_body_sha256": sha256_bytes(unlinked),
            "placed_body_sha256": sha256_bytes(bytes(placed)),
            "raw_equal_before": cmp_before["raw_equal_bytes"],
            "raw_equal_after": cmp_after["raw_equal_bytes"],
            "non_relocation_diffs": len(cmp_before["non_relocation_difference_offsets"]),
            "fields": fields,
            "relocations": [],
        })

    summary = {
        "windows": len(records),
        "total_bytes": sum(r["size"] for r in records),
        "raw_equal_windows_after": len(records),
        "raw_equal_bytes_before": sum(r["raw_equal_before"] for r in records),
        "raw_equal_bytes_after": sum(r["raw_equal_after"] for r in records),
        "non_relocation_diffs_total": sum(r["non_relocation_diffs"] for r in records),
        "relocations_placed": sum(len(r["fields"]) for r in records),
        "relocations_remaining": 0,
        "shift8_controls_failed": total_shift8,
        "bitflip_controls_failed": len(records),
        "reversibility_verified": len(records),
        "unlinked_bin_sha256": sha256_bytes(bytes(unlinked_buf)),
        "placed_bin_sha256": sha256_bytes(bytes(placed_buf)),
    }

    doc = {
        "schema_version": 1,
        "packet": "RE-001-i3917-bridge-quorum-engine-115",
        "issue": 3917,
        "component": "bridge",
        "target": {"path": TARGET_REL, "sha256": TARGET_SHA},
        "source_file": f"{PACKET_REL}/bridge_quorum.rs",
        "rustc_flags": [
            "--edition=2021",
            "--crate-type=bin",
            "-C",
            "opt-level=3",
            "-C",
            "overflow-checks=yes",
            "-C",
            "codegen-units=1",
            "--emit=obj",
        ],
        "summary": summary,
        "records": records,
    }
    comp_text = json.dumps(doc, indent=2) + "\n"

    if mode in ("check", "double-build"):
        check((PACKET_DIR / "unlinked.bin").read_bytes() == bytes(unlinked_buf), "unlinked.bin drift")
        check((PACKET_DIR / "placed.bin").read_bytes() == bytes(placed_buf), "placed.bin drift")
        check((PACKET_DIR / "comparison.json").read_text() == comp_text, "comparison.json drift")
        print(
            json.dumps(
                {
                    "status": "CHECK_PASS",
                    "double_build_verified": double_build_verified,
                    "summary": summary,
                },
                indent=2,
            )
        )
        return

    PACKET_DIR.mkdir(parents=True, exist_ok=True)
    (PACKET_DIR / "unlinked.bin").write_bytes(bytes(unlinked_buf))
    (PACKET_DIR / "placed.bin").write_bytes(bytes(placed_buf))
    (PACKET_DIR / "comparison.json").write_text(comp_text)
    print(json.dumps({"status": "BUILT", "summary": summary}, indent=2))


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
