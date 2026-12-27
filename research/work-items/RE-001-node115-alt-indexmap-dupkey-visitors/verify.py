#!/usr/bin/env python3
"""Verify RE-001-node115-alt-indexmap-dupkey-visitors against Linux x86-64 node #115."""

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
                addr = entry.header["initial_location"]
                sz = entry.header["address_range"]
                if text_addr <= addr < text_end:
                    fdes[addr] = sz
    return raw, text_addr, text_off, plt_range, fdes


def check_window(raw: bytes, text_addr: int, text_off: int, plt_range: tuple[int, int],
                 fdes: dict[int, int], bodies: bytes, w: dict) -> dict:
    start = w["start"]
    end = w["end"]
    length = end - start
    if start not in fdes or fdes[start] != length:
        raise ValueError(f"Window {w['id']} 0x{start:x}..0x{end:x} is not an exact #115 FDE")
    tb = raw[text_off + (start - text_addr):text_off + (end - text_addr)]
    if hashlib.sha256(tb).hexdigest() != w["target_body_sha256"]:
        raise ValueError(f"Target body SHA-256 mismatch for {w['id']}")
    sb = bodies[w["body_offset"]:w["body_offset"] + length]
    if len(sb) != length or hashlib.sha256(sb).hexdigest() != w["body_sha256"]:
        raise ValueError(f"Source body SHA-256 mismatch for {w['id']}")
    if w["dependency"] is None and b"cate key" not in tb:
        raise ValueError(f"First-party MapVisitor {w['id']} missing duplicate-key literal")
    res = bp.compare(sb, tb, w["relocations"])
    if not res["relocation_qualified"]:
        raise ValueError(f"Non-relocation mismatch in {w['id']}: {res['non_relocation_difference_offsets'][:8]}")
    # Verify every E8/E9 direct call/jump target lands on a real #115 FDE start or .plt stub
    for r in w["relocations"]:
        off = r["offset"]
        if r["kind"] in (2, 4) and off >= 1 and tb[off - 1] in (0xE8, 0xE9):
            disp = struct.unpack_from("<i", tb, off)[0]
            dest = start + off + 4 + disp
            if dest not in fdes and not (plt_range[0] <= dest < plt_range[1]):
                raise ValueError(f"Direct call/jmp target 0x{dest:x} in {w['id']} not an FDE start or .plt")
    return res


def verify_packet(pkt_dir: Path, rebuild_dir: Path | None = None, self_test: bool = False) -> dict:
    census = json.loads((pkt_dir / "census.json").read_text())
    bodies = (pkt_dir / "bodies.bin").read_bytes()
    if census["target_sha256"] != TARGET_SHA256:
        raise ValueError("census.json target_sha256 mismatch")
    if hashlib.sha256(bodies).hexdigest() != census["bodies_sha256"]:
        raise ValueError("bodies.bin sha256 mismatch")
    lock_txt = (pkt_dir / "harness" / "Cargo.lock").read_text()
    if "registry+" in lock_txt:
        raise ValueError("External registry+ entry found in harness/Cargo.lock")

    raw, text_addr, text_off, plt_range, fdes = load_node_index(ROOT / TARGET_REL)

    seen_ranges: list[tuple[int, int]] = []
    tot_bytes = 0
    tot_raw = 0
    fp_bytes = 0
    fp_count = 0
    for w in census["windows"]:
        res = check_window(raw, text_addr, text_off, plt_range, fdes, bodies, w)
        seen_ranges.append((w["start"], w["end"]))
        tot_bytes += res["bytes"]
        tot_raw += res["raw_equal_bytes"]
        if w["dependency"] is None:
            fp_count += 1
            fp_bytes += res["bytes"]
    seen_ranges.sort()
    for i in range(1, len(seen_ranges)):
        if seen_ranges[i][0] < seen_ranges[i - 1][1]:
            raise ValueError("Overlapping windows in census.json")

    if rebuild_dir is not None:
        rebuilt_hashes: set[tuple[str, tuple]] = set()
        for p in sorted(glob.glob(str(rebuild_dir / "*.rcgu.o"))):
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
                            rels.append((r["r_offset"], rk, r["r_addend"], "gottpoff-ie-le" if rk == 22 else None))
                    rebuilt_hashes.add((hashlib.sha256(b).hexdigest(), tuple(rels)))
        for w in census["windows"]:
            key = (
                w["body_sha256"],
                tuple((r["offset"], r["kind"], r["addend"], r.get("relaxation")) for r in w["relocations"]),
            )
            if key not in rebuilt_hashes:
                raise ValueError(f"Window {w['id']} not reproduced by rebuild in {rebuild_dir}")

    controls_rejected = 0
    if self_test:
        w0 = census["windows"][0]
        # Control 1: flip 1 non-relocation byte in source body
        bad_bodies = bytearray(bodies)
        rel_mask = set()
        for r in w0["relocations"]:
            off = r["offset"]
            for k in range(max(0, off - (3 if r.get("relaxation") else 0)), off + r["width"]):
                rel_mask.add(k)
        flip_i = next(i for i in range(w0["end"] - w0["start"]) if i not in rel_mask)
        bad_bodies[w0["body_offset"] + flip_i] ^= 0xFF
        w_bad1 = dict(w0)
        w_bad1["body_sha256"] = hashlib.sha256(bad_bodies[w0["body_offset"]:w0["body_offset"] + (w0["end"] - w0["start"])]).hexdigest()
        try:
            check_window(raw, text_addr, text_off, plt_range, fdes, bytes(bad_bodies), w_bad1)
            raise AssertionError("Control 1 failed to reject flipped non-relocation byte")
        except ValueError:
            controls_rejected += 1

        # Control 2: truncated extent (extent mismatch)
        w_bad2 = dict(w0, end=w0["end"] - 1)
        try:
            check_window(raw, text_addr, text_off, plt_range, fdes, bodies, w_bad2)
            raise AssertionError("Control 2 failed to reject truncated extent")
        except ValueError:
            controls_rejected += 1

        # Control 3: missing relocation entry
        w_bad3 = dict(w0, relocations=w0["relocations"][1:])
        try:
            check_window(raw, text_addr, text_off, plt_range, fdes, bodies, w_bad3)
            raise AssertionError("Control 3 failed to reject missing relocation")
        except ValueError:
            controls_rejected += 1

        # Control 4: corrupt target_body_sha256
        w_bad4 = dict(w0, target_body_sha256="0" * 64)
        try:
            check_window(raw, text_addr, text_off, plt_range, fdes, bodies, w_bad4)
            raise AssertionError("Control 4 failed to reject bad target_body_sha256")
        except ValueError:
            controls_rejected += 1

        # Control 5: corrupt TLS relaxation tag on a TLS window
        tls_w = next((w for w in census["windows"] if any(r.get("relaxation") == "gottpoff-ie-le" for r in w["relocations"])), None)
        if tls_w is not None:
            bad_rels = [dict(r, relaxation="bogus") if r.get("relaxation") else r for r in tls_w["relocations"]]
            try:
                check_window(raw, text_addr, text_off, plt_range, fdes, bodies, dict(tls_w, relocations=bad_rels))
                raise AssertionError("Control 5 failed to reject bogus TLS relaxation")
            except ValueError:
                controls_rejected += 1

        # Control 6: corrupt E8 call target byte in target image
        call_w = next((w for w in census["windows"] if any(r["kind"] in (2, 4) and r["offset"] >= 1 and raw[text_off + (w["start"] - text_addr) + r["offset"] - 1] == 0xE8 for r in w["relocations"])), None)
        if call_w is not None:
            r_call = next(r for r in call_w["relocations"] if r["kind"] in (2, 4) and r["offset"] >= 1 and raw[text_off + (call_w["start"] - text_addr) + r["offset"] - 1] == 0xE8)
            bad_raw = bytearray(raw)
            pos = text_off + (call_w["start"] - text_addr) + r_call["offset"]
            bad_raw[pos] ^= 0x01
            tb_bad = bytes(bad_raw[text_off + (call_w["start"] - text_addr):text_off + (call_w["end"] - text_addr)])
            w_bad6 = dict(call_w, target_body_sha256=hashlib.sha256(tb_bad).hexdigest())
            try:
                check_window(bytes(bad_raw), text_addr, text_off, plt_range, fdes, bodies, w_bad6)
                raise AssertionError("Control 6 failed to reject off-FDE call target")
            except ValueError:
                controls_rejected += 1

    return {
        "windows": len(census["windows"]),
        "bytes": tot_bytes,
        "raw_equal_bytes": tot_raw,
        "fp_windows": fp_count,
        "fp_bytes": fp_bytes,
        "controls_rejected": controls_rejected,
    }


EXPECTED_README_MD_EXACT = ['# RE-001 · Duplicate-Key `IndexMap` Sequence Visitors (`foundation` Wave 1)', '', 'Linux x86-64 node `#115`, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', '', 'Clean-room `rustc 1.95.0` offline rebuild (`opt-level = 3`, `lto = "thin"`,', '`overflow-checks = true`, `tikv-jemallocator 0.6.0`, `indexmap 2.7.1`,', '`hashbrown 0.15.2` with `allocator-api2` zero-size dealloc check and', '`inline-more`, `serde_json 1.0.154` with `raw_value` + `unbounded_depth`,', '`rmp-serde 1.3.0`, and clean-room `FxHasher210` with `K = 0xf1357aea2e62a9c5`,', '`ROTATE = 20`) targeting first-party `foundation` duplicate-rejecting', '`IndexMap` sequence deserializers (`MapVisitor::visit_seq`, returning', '`Error::custom(String::from("duplicate key"))` with `cautious_cap::<(K, V)>`', 'preallocation) plus their associated `serde_json` / `rmp_serde` / `indexmap` /', '`core` / `std` monomorphizations.', '', '## Comparison', '', '| Attribution | Windows | Bytes | Raw-equal bytes |', '|---|---:|---:|---:|', '| `foundation` (first-party `MapVisitor::visit_seq`) | 43 | 33,288 | 29,381 |', '| `vendored-crates` | 90 | 21,724 | 18,807 |', '| `rust-core` | 65 | 1,799 | 1,447 |', '| `rust-std` | 3 | 114 | 94 |', '| **Total** | **201** | **56,925** | **49,729** |', '', '## Evidence and Limits', '', '- Every registered window matches an exact `#115` `.eh_frame` FDE start and', '  length (`0` extent mismatches), passes `tools/byte_progress.py::compare()`', '  with `0` non-relocation byte differences (including psABI `gottpoff-ie-le`', '  TLS relaxation on `RandomState::new()`), and verifies every direct `E8`/`E9`', '  call/jump destination resolves to a `#115` `.eh_frame` FDE start or `.plt`', '  stub.', '- Only `MapVisitor::visit_seq` bodies containing the `#115` inline', '  `"duplicate key"` literal are credited as first-party `foundation`. All', '  library/sysroot bodies are tagged under their respective dependency buckets.', '- `harness/Cargo.lock` contains `0` external `registry+` entries and compiles', '  under an empty `CARGO_HOME` with `--offline --locked`.', '- Stand-in value/key types reproduce ABI/layout equivalence only; no progress', '  gate is changed.', '', '## Replay', '', '```sh', 'p=research/work-items/RE-001-node115-alt-indexmap-dupkey-visitors', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'CARGO_HOME=$(mktemp -d) RUSTFLAGS="-C save-temps" cargo +1.95.0 build \\', '  --release --offline --locked --manifest-path "$p/harness/Cargo.toml" \\', '  --target-dir work/target-alt-dupkey-w1', 'python3 "$p/verify.py" --self-test --rebuild work/target-alt-dupkey-w1/release/deps', 'python3 -B -m unittest -v tests/test_alt_indexmap_dupkey_visitors_115.py', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
        raise AssertionError('README.md exact mismatch')
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", type=Path, default=None)
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    pkt_dir = Path(__file__).resolve().parent
    res = verify_packet(pkt_dir, rebuild_dir=args.rebuild, self_test=args.self_test)
    print(
        f"OK: RE-001-node115-alt-indexmap-dupkey-visitors verified "
        f"windows={res['windows']} bytes={res['bytes']:,} raw_equal={res['raw_equal_bytes']:,} "
        f"fp_windows={res['fp_windows']} fp_bytes={res['fp_bytes']:,} controls={res['controls_rejected']}"
    )


if __name__ == "__main__":
    main()
