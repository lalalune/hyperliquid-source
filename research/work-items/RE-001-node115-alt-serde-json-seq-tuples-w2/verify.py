#!/usr/bin/env python3
"""Verify RE-001-node115-alt-serde-json-seq-tuples-w2 against Linux x86-64 node #115."""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import byte_progress as bp  # noqa: E402
from elftools.dwarf.callframe import FDE  # noqa: E402
from elftools.elf.elffile import ELFFile  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load_node_index(node_path: Path):
    raw = node_path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != TARGET_SHA256:
        raise ValueError(f"Target digest mismatch: {digest} != {TARGET_SHA256}")
    with node_path.open("rb") as f:
        ef = ELFFile(f)
        text = ef.get_section_by_name(".text")
        plt = ef.get_section_by_name(".plt")
        text_addr = text["sh_addr"]
        text_off = text["sh_offset"]
        text_end = text_addr + text["sh_size"]
        plt_range = (plt["sh_addr"], plt["sh_addr"] + plt["sh_size"]) if plt else (0, 0)
        fdes: dict[int, int] = {}
        for entry in ef.get_dwarf_info().EH_CFI_entries():
            if isinstance(entry, FDE):
                hdr = entry.header
                s = hdr["initial_location"]
                ln = hdr["address_range"]
                if text_addr <= s and s + ln <= text_end and ln > 0:
                    fdes[s] = ln
    return raw, text_addr, text_off, plt_range, fdes


def verify_window(w, raw, text_addr, text_off, plt_range, fdes, bodies):
    start = w["start"]
    end = w["end"]
    length = end - start
    if fdes.get(start) != length:
        raise ValueError(f"FDE mismatch at 0x{start:x}: expected {length}, got {fdes.get(start)}")
    tb = raw[text_off + (start - text_addr):text_off + (end - text_addr)]
    if hashlib.sha256(tb).hexdigest() != w["target_body_sha256"]:
        raise ValueError(f"Target body SHA-256 mismatch for {w[chr(105)+chr(100)]}")
    sb = bodies[w["body_offset"]:w["body_offset"] + length]
    if len(sb) != length or hashlib.sha256(sb).hexdigest() != w["body_sha256"]:
        raise ValueError(f"Source body SHA-256 mismatch for {w[chr(105)+chr(100)]}")
    if w["dependency"] not in ("vendored-crates", "rust-core", "rust-alloc", "rust-std"):
        raise ValueError(f"Unexpected dependency bucket for {w[chr(105)+chr(100)]}: {w[chr(100)+chr(101)+chr(112)+chr(101)+chr(110)+chr(100)+chr(101)+chr(110)+chr(99)+chr(121)]}")
    res = bp.compare(sb, tb, w["relocations"])
    if not res["relocation_qualified"]:
        raise ValueError(f"Non-relocation mismatch in {w[chr(105)+chr(100)]}")
    for r in w["relocations"]:
        off = r["offset"]
        if r["kind"] in (2, 4) and off >= 1 and tb[off - 1] in (0xE8, 0xE9):
            disp = struct.unpack_from("<i", tb, off)[0]
            dest = start + off + 4 + disp
            if dest not in fdes and not (plt_range[0] <= dest < plt_range[1]):
                raise ValueError(f"Direct call/jmp target 0x{dest:x} in {w[chr(105)+chr(100)]} not an FDE start or .plt")
    return res


def run_verify(pkt_dir: Path, self_test: bool, rebuild_dir: Path | None):
    census = json.loads((pkt_dir / "census.json").read_text())
    bodies = (pkt_dir / census["bodies_file"]).read_bytes()
    if hashlib.sha256(bodies).hexdigest() != census["bodies_sha256"]:
        raise ValueError("bodies.bin SHA-256 mismatch")

    raw, text_addr, text_off, plt_range, fdes = load_node_index(ROOT / TARGET_REL)

    total_bytes = 0
    total_raw = 0
    seen_starts = set()
    for w in census["windows"]:
        if w["start"] in seen_starts:
            raise ValueError(f"Duplicate start 0x{w[chr(115)+chr(116)+chr(97)+chr(114)+chr(116)]:x}")
        seen_starts.add(w["start"])
        res = verify_window(w, raw, text_addr, text_off, plt_range, fdes, bodies)
        total_bytes += w["end"] - w["start"]
        total_raw += res["raw_equal_bytes"]

    if total_bytes != census["summary"]["total_bytes"]:
        raise ValueError("Summary total_bytes mismatch")
    if total_raw != census["summary"]["raw_equal_bytes"]:
        raise ValueError("Summary raw_equal_bytes mismatch")

    if rebuild_dir is not None:
        rebuilt_hashes = set()
        for p in sorted(glob.glob(str(rebuild_dir / "x86_64-unknown-linux-gnu/release/deps/hl_nes_bin-*.rcgu.o"))):
            with open(p, "rb") as f:
                if f.read(4) != b"\x7fELF":
                    continue
                f.seek(0)
                ef = ELFFile(f)
                for s in ef.iter_sections():
                    if not s.name.startswith(".text."):
                        continue
                    b = s.data()
                    rel_s = ef.get_section_by_name(".rela" + s.name)
                    rels = []
                    if rel_s:
                        for r in rel_s.iter_relocations():
                            rk = r["r_info_type"]
                            relax = "gottpoff-ie-le" if rk == 22 else ("rex-gotpcrelx-mov-lea" if rk == 42 else None)
                            rels.append((r["r_offset"], rk, r["r_addend"], relax))
                    rebuilt_hashes.add((hashlib.sha256(b).hexdigest(), tuple(rels)))
                    # Also accept without rex-gotpcrelx-mov-lea relaxation if unrelaxed
                    rels_nr = tuple((o, k, a, "gottpoff-ie-le" if k == 22 else None) for (o, k, a, _) in rels)
                    rebuilt_hashes.add((hashlib.sha256(b).hexdigest(), rels_nr))
        for w in census["windows"]:
            key = (
                w["body_sha256"],
                tuple((r["offset"], r["kind"], r["addend"], r.get("relaxation")) for r in w["relocations"]),
            )
            if key not in rebuilt_hashes:
                raise ValueError(f"Window {w[chr(105)+chr(100)]} not reproduced by rebuild in {rebuild_dir}")

    controls_rejected = 0
    if self_test:
        # Pick a large StrRead SeqAccess window with relocations for negative controls
        w0 = max(census["windows"], key=lambda x: x["end"] - x["start"])
        s0 = w0["start"]
        ln0 = w0["end"] - s0
        tb0 = raw[text_off + (s0 - text_addr):text_off + (w0["end"] - text_addr)]
        sb0 = bodies[w0["body_offset"]:w0["body_offset"] + ln0]

        # 1. Flip a non-relocation byte in source body
        bad_sb = bytearray(sb0)
        bad_sb[0] ^= 0x01
        if not bp.compare(bytes(bad_sb), tb0, w0["relocations"])["relocation_qualified"]:
            controls_rejected += 1
        # 2. Flip a non-relocation byte in target body
        bad_tb = bytearray(tb0)
        bad_tb[0] ^= 0xFF
        if not bp.compare(sb0, bytes(bad_tb), w0["relocations"])["relocation_qualified"]:
            controls_rejected += 1
        # 3. Truncate length by 1
        w_trunc = dict(w0, end=w0["end"] - 1)
        try:
            verify_window(w_trunc, raw, text_addr, text_off, plt_range, fdes, bodies)
        except ValueError:
            controls_rejected += 1
        # 4. Drop a relocation
        w_drop_rel = dict(w0, relocations=w0["relocations"][1:])
        try:
            verify_window(w_drop_rel, raw, text_addr, text_off, plt_range, fdes, bodies)
        except ValueError:
            controls_rejected += 1
        # 5. Shift start by +1 (not an FDE start)
        w_shift = dict(w0, start=w0["start"] + 1, end=w0["end"] + 1)
        try:
            verify_window(w_shift, raw, text_addr, text_off, plt_range, fdes, bodies)
        except ValueError:
            controls_rejected += 1
        # 6. Wrong target digest
        w_bad_sha = dict(w0, target_body_sha256="0" * 64)
        try:
            verify_window(w_bad_sha, raw, text_addr, text_off, plt_range, fdes, bodies)
        except ValueError:
            controls_rejected += 1

        if controls_rejected != 6:
            raise ValueError(f"Expected 6/6 negative controls rejected, got {controls_rejected}")

    print(
        f"VERIFIED RE-001-node115-alt-serde-json-seq-tuples-w2: "
        f"windows={len(census[chr(119)+chr(105)+chr(110)+chr(100)+chr(111)+chr(119)+chr(115)])} bytes={total_bytes} raw_equal={total_raw} "
        f"controls={controls_rejected}"
    )


EXPECTED_README_MD_EXACT = ['# RE-001-node115-alt-serde-json-seq-tuples-w2', '', 'Clean-room offline Rust 1.95.0 reconstruction and relocation-qualified `.eh_frame` FDE verification of **`serde_json` (`1.0.154`, `raw_value` + `unbounded_depth`) `StrRead` `SeqAccess::next_element_seed`** 2-tuple deserializers and companion stdlib/vendored monomorphizations in Linux x86-64 node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).', '', '## Summary', '', '- **Target:** `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)', '- **Toolchain & Profile:** `rustc 1.95.0 (59807616e 2026-04-14)`, `--edition=2021`, `opt-level = 3`, `lto = "thin"`, `overflow-checks = true`, `tikv-jemallocator = "=0.6.0"`, `--target x86_64-unknown-linux-gnu`', '- **Zero external registry dependencies:** `harness/Cargo.lock` has `0` `registry+` entries and builds offline under an empty `CARGO_HOME` using only repository-vendored crates (`src/node-runtime/vendor/`, `src/net-utils/vendor/`, `src/node115-consensus/vendor/`, `src/node115-risk-spot-keyed-refresh/vendor/`).', '- **Verified windows:** `523` previously unregistered `#115` `.eh_frame` FDEs, `+69,309 B` (`+59,915 B` raw-equal, `0` non-relocation byte diffs, `0` extent mismatches):', '  - `vendored-crates`: `120` FDEs, `63,740 B` (`56,107 B` raw-equal) — including `60` `serde_json::de::SeqAccess<StrRead>::next_element_seed` 2-tuple FDEs (`+54,596 B`) in `0x1dbe700..0x1df5000` covering `Address`/`User` (`H160`), `Hash` (`H256`), `Cloid` (`H128`) hex newtypes (`HexVisitor::Value = usize`), `L1Map<K, V>` (`Small(VecDeque)` / `Large(BTreeMap)` `Cap` niche `0x8000000000000001`/`2`), `NonZeroU32`/`NonZeroU64`, `Vec`-niched and out-of-line-`Drop` structs.', '  - `rust-std`: `250` FDEs, `3,369 B` (`2,380 B` raw-equal)', '  - `rust-core`: `111` FDEs, `1,321 B` (`876 B` raw-equal)', '  - `rust-alloc`: `42` FDEs, `879 B` (`552 B` raw-equal)', '', '## Verification', '', '```bash', 'python3 research/work-items/RE-001-node115-alt-serde-json-seq-tuples-w2/verify.py --self-test', 'python3 -m unittest tests/test_alt_serde_json_seq_tuples_w2_115.py', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
        raise AssertionError('README.md exact mismatch')
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--rebuild", type=Path, default=None)
    args = ap.parse_args()
    run_verify(Path(__file__).resolve().parent, args.self_test, args.rebuild)


if __name__ == "__main__":
    main()
