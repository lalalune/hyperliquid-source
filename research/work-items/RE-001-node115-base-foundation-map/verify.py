#!/usr/bin/env python3
"""Verify RE-001-node115-base-foundation-map/records.json against node #115 ELF."""
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from artifacts import manifest_item
from elf_index import sections

PACKET = Path(__file__).resolve().parent
EXPECTED_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def verify_records(rec, elf, sec_list):
    if rec.get('target', {}).get('sha256') != EXPECTED_SHA256:
        raise ValueError('Target digest is not node #115')
    secs = {s['name']: s for s in sec_list}
    rela = secs['.rela.dyn']

    def va_to_off(va):
        for s in sec_list:
            if s['type'] != 8 and s['size'] and s['address'] <= va < s['address'] + s['size']:
                return s['offset'] + (va - s['address'])
        return None

    rela_bytes = elf[rela['offset']:rela['offset'] + rela['size']]
    reloc_map = {}
    for i in range(0, len(rela_bytes), 24):
        r_offset, r_info, r_addend = struct.unpack_from('<QQq', rela_bytes, i)
        if (r_info & 0xffffffff) == 8:
            reloc_map[r_offset] = r_addend

    # 1. Verify all 33 base/src/*.rs files and every Location struct + first xref site
    files = rec['files']
    if len(files) != rec['summary']['observed_source_files'] or len(files) != 33:
        raise ValueError(f"Expected 33 observed base files, got {len(files)}")

    total_locs = 0
    for rel, fdata in files.items():
        if fdata['source_path'] != f'base/src/{rel}':
            raise ValueError(f"Mismatched source_path for {rel}")
        locs = fdata['locations']
        if len(locs) != fdata['location_count']:
            raise ValueError(f"{rel}: location_count mismatch")
        for loc in locs:
            total_locs += 1
            lva = int(loc['loc_va'], 16)
            sva = int(loc['str_va'], 16)
            slen = loc['str_len']
            if reloc_map.get(lva) != sva:
                raise ValueError(f"{rel}: loc {loc['loc_va']} relocation mismatch")
            loff = va_to_off(lva)
            if loff is None or loff + 24 > len(elf):
                raise ValueError(f"{rel}: loc {loc['loc_va']} outside ELF")
            obs_len, obs_line, obs_col = struct.unpack_from('<QII', elf, loff + 8)
            if (obs_len, obs_line, obs_col) != (slen, loc['line'], loc['col']):
                raise ValueError(f"{rel}: loc {loc['loc_va']} fields mismatch")
            soff = va_to_off(sva)
            if soff is None or soff + slen > len(elf):
                raise ValueError(f"{rel}: str {loc['str_va']} outside ELF")
            sval = elf[soff:soff + slen].decode('utf-8')
            if sval != f'base/src/{rel}':
                raise ValueError(f"{rel}: string mismatch {sval!r}")
            if loc['first_xref_site'] is not None:
                xva = int(loc['first_xref_site'], 16)
                xoff = va_to_off(xva)
                if xoff is None or xoff + 7 > len(elf):
                    raise ValueError(f"{rel}: xref {loc['first_xref_site']} outside ELF")
                b0, b1, b2 = elf[xoff], elf[xoff + 1], elf[xoff + 2]
                if b0 not in (0x48, 0x4c) or b1 != 0x8d or (b2 & 0xc7) != 0x05:
                    raise ValueError(f"{rel}: xref {loc['first_xref_site']} is not RIP-relative LEA")
                disp = struct.unpack_from('<i', elf, xoff + 3)[0]
                if xva + 7 + disp != lva:
                    raise ValueError(f"{rel}: xref {loc['first_xref_site']} does not target {loc['loc_va']}")

    if total_locs != rec['summary']['total_location_structs']:
        raise ValueError('total_location_structs mismatch')

    # 2. Verify all 12 .rodata literal anchors
    for anchor in rec['rodata_anchors']:
        va = int(anchor['va'], 16)
        off = int(anchor['file_offset'], 16)
        expected = anchor['ascii'].encode('ascii')
        if va_to_off(va) != off:
            raise ValueError(f"Anchor {anchor['name']} VA/offset mismatch")
        if elf[off:off + len(expected)] != expected:
            raise ValueError(f"Anchor {anchor['name']} bytes mismatch")

    # 3. Verify time.rs FDE body SHA-256 and embedded immediates
    tfde = rec['time_unix_day_fde']
    ts, te = int(tfde['start'], 16), int(tfde['end'], 16)
    toff = va_to_off(ts)
    tbody = elf[toff:toff + (te - ts)]
    if len(tbody) != tfde['size'] or hashlib.sha256(tbody).hexdigest() != tfde['sha256']:
        raise ValueError('time_unix_day_fde SHA-256 or size mismatch')
    for cname, cval in tfde['constants'].items():
        if struct.pack('<I', cval) not in tbody:
            raise ValueError(f"Missing time constant {cname}={cval} in FDE body")

    return {
        'files': len(files),
        'locations': total_locs,
        'rodata_anchors': len(rec['rodata_anchors']),
        'time_fde_size': len(tbody),
    }


EXPECTED_README_MD_EXACT = ['# RE-001: Node #115 `base` (`foundation`) Crate Map & Binary Anchors', '', '- **Target**: Linux x86-64 `artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`', '- **Component**: `foundation` (`base/*`)', '- **Method**: Static ELF parsing of `.rodata`, `.data.rel.ro`, `.rela.dyn`, `.eh_frame_hdr`/`.eh_frame` FDEs, and `.text` RIP-relative xrefs. No captured execution or emulation.', '', '## Observations (ELF-verified in `records.json`)', '', '- **33/33** observed `base/src/*.rs` diagnostic source paths are bound to **247** `.data.rel.ro` `core::panic::Location` structs and **839** distinct referencing `.text` FDEs (`l1_map/entry.rs`: 410 FDEs, `lock_id.rs`: 153, `lu.rs`: 82, `u.rs`: 60, `bucket_guard.rs`: 30, `file_mod_time_tracker.rs`: 27, `wallet.rs`: 23, `fu.rs`: 12, and all 25 remaining files).', '- **12 exact `.rodata` anchors** verified by file offset and VA:', '  - `base/src/cid.rs` (`0x154d390..0x154e96a`): `Usdc2Mainnet` (`0xaf88d065e77c8cC2239327C5EDb3A432268e5831`), `Bridge2Mainnet` (`0x2Df1c51E09aECF9cacB7bc98cB1742757f163dF7`), `Bridge2Testnet` (`0x08cfc1B6b2dCF36A1480b99353A354AA8AC56f89`), `Usdc2Testnet` (`0x1baAbB04529D43a73232B713C0FE471f7c7334d5`).', '  - `base/src/api_url.rs` (`0x154afa0..0x154b3ac`): `https://api.hyperliquid.xyz/`, `https://api.hyperliquid-testnet.xyz/`, `http://localhost:3001/` (`WebSandbox`).', '  - `base/src/build_mode.rs` (`0x1564870..0x1564b2b`): `"debug"`, `"release"`, `"run-client"`.', '  - `base/src/c_guard.rs`: `"CGuard was set too many times"`.', '  - `base/src/singleton_set.rs` (`0x1560ab0..0x1560e2f`): `"SingletonSet could not register "`.', '  - `base/src/ema_tracker.rs` (`0x5a30130..0x5a305da`): `"assertion failed: self.denom > 0."`.', '  - `base/src/chain_ext.rs` (`0x14cd400..0x14cdb33`): `"non-testing local chain"`.', '- **`base/src/time.rs` FDE `0x15027d0..0x15028e1` (273 B)**:', '  - Body SHA-256 recorded in `records.json`; embeds `1_000_000_000` (`0x3b9aca00`, nanoseconds/sec), `86_400` (`0x15180`, seconds/day), and `719_163` (`0xaf93b`, `1970-01-01` proleptic Gregorian day offset passed into `daycount-date`).', '', '## Integrated Reconstruction (`src/node115-base`)', '', '`src/node115-base` is an independently authored, `#![forbid(unsafe_code)]`, zero-external-dependency Rust crate that links all 39 Cargo-packaged `foundation` micro-crates and implements the `#115`-grounded `cid`, `api_url`, `build_mode`, `time`, and `guards` (`CGuard`, `SingletonSet`, `EmaTracker`) modules.', '', '## Verification', '', '```sh', 'PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-node115-base-foundation-map/verify.py', 'PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_base_foundation_map_115 -v', 'CARGO_BUILD_JOBS=4 RUST_TEST_THREADS=4 CARGO_TARGET_DIR=work/target/deps-forks cargo test --offline --locked --manifest-path src/node115-base/Cargo.toml', '```', '', '## Unknowns and Limitations', '', '- Diagnostic paths only enumerate `base` files that emit surviving `Location` structs; panic-free or inlined modules inside `base` are not bounded by this table alone.', '- Networked HTTP/Slack/shell side-effect wrappers (`http_client.rs`, `curl.rs`, `slack_alert.rs`, `shell.rs`) are intentionally excluded from offline execution and deferred until runtime wiring.', '- All `foundation` acceptance gates remain `false` until full-component behavior and whole-crate identity are verified.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
        raise AssertionError('README.md exact mismatch')
    rec = json.loads((PACKET / 'records.json').read_text(encoding='utf-8'))
    rel = rec['target']['path']
    item = manifest_item(ROOT, rel)
    elf = (ROOT / rel).read_bytes()
    if len(elf) != item['size'] or hashlib.sha256(elf).hexdigest() != item['sha256']:
        raise SystemExit(f'Artifact size/SHA-256 mismatch: {rel}')
    summary = verify_records(rec, elf, sections(elf))
    print(f"Verified RE-001-node115-base-foundation-map: {summary}")


if __name__ == '__main__':
    main()
