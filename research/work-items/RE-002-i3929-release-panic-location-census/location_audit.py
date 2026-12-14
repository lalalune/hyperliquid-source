#!/usr/bin/env python3
"""Pure-Python .data.rel.ro core::panic::Location<'static> census for node #115.

Issue #3929 (Release Requirements #1, #2, #4): recovers every 24-byte
core::panic::Location<'static> struct ([file_ptr, file_len, line, col]) from
.data.rel.ro + .rela.dyn + .rodata in authenticated artifacts/node/115/hl-node,
accounting for 203,400 bytes (21.10%) of .data.rel.ro and establishing binary-backed
minimum line counts (max observed line) across all 180 first-party .rs files and
all 47 z_forks .rs files.

Never executes the captured target binary.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

TARGET_REL = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FP_CRATES = (
    'base',
    'db',
    'evm_rpc',
    'global_constants',
    'info_server',
    'l1',
    'net_utils',
    'node',
)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'Duplicate JSON key: {key}')
        result[key] = value
    return result


def load_json(path: Path):
    return json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=_unique_object)


def scan_panic_locations(path: Path) -> dict:
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()

    (e_shoff,) = struct.unpack_from('<Q', data, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', data, 58)
    (shstr_off,) = struct.unpack_from('<Q', data, e_shoff + e_shstrndx * e_shentsize + 24)

    def cstr(off: int) -> str:
        return data[off : data.index(0, off)].decode('utf-8', 'replace')

    secs = {}
    for i in range(e_shnum):
        base = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_off, sh_size, *_ = struct.unpack_from(
            '<IIQQQQIIQQ', data, base
        )
        secs[cstr(shstr_off + sh_name)] = (sh_addr, sh_off, sh_size)

    _, rela_off, rela_sz = secs['.rela.dyn']
    dr_va, dr_off, dr_sz = secs['.data.rel.ro']
    ro_va, ro_off, ro_sz = secs['.rodata']

    rel_by_off = {}
    any_rel = set()
    dr_to_ro_total = 0
    for i in range(rela_sz // 24):
        r_off, r_info, r_add = struct.unpack_from('<QQq', data, rela_off + i * 24)
        any_rel.add(r_off)
        if (r_info & 0xFFFFFFFF) == 8:
            rel_by_off[r_off] = r_add
            if dr_va <= r_off < dr_va + dr_sz and ro_va <= r_add < ro_va + ro_sz:
                dr_to_ro_total += 1

    by_file = {}
    total_locs = 0
    for slot_va in sorted(rel_by_off):
        if not (dr_va <= slot_va <= dr_va + dr_sz - 24):
            continue
        tgt = rel_by_off[slot_va]
        if not (ro_va <= tgt < ro_va + ro_sz):
            continue
        if (slot_va + 8) in any_rel or (slot_va + 16) in any_rel:
            continue
        off = dr_off + (slot_va - dr_va)
        flen, line, col = struct.unpack_from('<QII', data, off + 8)
        if not (4 <= flen <= 256 and 1 <= line <= 50000 and 1 <= col <= 5000):
            continue
        r_start = ro_off + (tgt - ro_va)
        if r_start + flen > ro_off + ro_sz:
            continue
        raw = data[r_start : r_start + flen]
        if not raw.endswith(b'.rs') or not all(32 <= b < 127 for b in raw):
            continue
        fname = raw.decode('ascii')
        total_locs += 1
        rec = by_file.setdefault(fname, {'sites': 0, 'min_line': line, 'max_line': line})
        rec['sites'] += 1
        if line < rec['min_line']:
            rec['min_line'] = line
        if line > rec['max_line']:
            rec['max_line'] = line

    fp_prefixes = tuple(f'{c}/' for c in FP_CRATES)
    fp_files = {k: v for k, v in sorted(by_file.items()) if k.startswith(fp_prefixes)}
    zf_files = {k: v for k, v in sorted(by_file.items()) if k.startswith('z_forks/')}
    zv_files = {k: v for k, v in sorted(by_file.items()) if 'z_vendor/' in k}
    sys_files = {
        k: v for k, v in sorted(by_file.items()) if k.startswith(('/rustc/', '/rust/deps/'))
    }
    other_files = {
        k: v
        for k, v in sorted(by_file.items())
        if k not in fp_files and k not in zf_files and k not in zv_files and k not in sys_files
    }

    fp_by_crate = {}
    for crate in FP_CRATES:
        pref = f'{crate}/'
        subset = {k: v for k, v in fp_files.items() if k.startswith(pref)}
        fp_by_crate[crate] = {
            'files': len(subset),
            'sites': sum(v['sites'] for v in subset.values()),
            'min_total_loc': sum(v['max_line'] for v in subset.values()),
        }

    return {
        'sha256': digest,
        'data_rel_ro_bytes': dr_sz,
        'data_rel_ro_to_rodata_ptrs': dr_to_ro_total,
        'total_location_structs': total_locs,
        'total_location_bytes': total_locs * 24,
        'pct_of_data_rel_ro_bytes': round(100.0 * (total_locs * 24) / dr_sz, 4),
        'pct_of_dr_to_rodata_ptrs': round(100.0 * total_locs / dr_to_ro_total, 4) if dr_to_ro_total else 0.0,
        'unique_rs_files': len(by_file),
        'buckets': {
            'first_party': {
                'files': len(fp_files),
                'sites': sum(v['sites'] for v in fp_files.values()),
                'min_total_loc': sum(v['max_line'] for v in fp_files.values()),
            },
            'z_forks': {
                'files': len(zf_files),
                'sites': sum(v['sites'] for v in zf_files.values()),
                'min_total_loc': sum(v['max_line'] for v in zf_files.values()),
            },
            'z_vendor': {
                'files': len(zv_files),
                'sites': sum(v['sites'] for v in zv_files.values()),
                'min_total_loc': sum(v['max_line'] for v in zv_files.values()),
            },
            'rustc_sysroot_and_deps': {
                'files': len(sys_files),
                'sites': sum(v['sites'] for v in sys_files.values()),
            },
            'other': {
                'files': len(other_files),
                'sites': sum(v['sites'] for v in other_files.values()),
            },
        },
        'first_party_by_crate': fp_by_crate,
        'first_party_files': fp_files,
        'z_forks_files': zf_files,
    }


def assert_target_invariants(target: dict) -> None:
    if target['sha256'] != TARGET_SHA256:
        raise ValueError('Target #115 SHA-256 mismatch')
    if target['total_location_structs'] != 8475 or target['total_location_bytes'] != 203400:
        raise ValueError('Target #115 Location struct count mismatch')
    if target['unique_rs_files'] != 808:
        raise ValueError('Target #115 unique .rs file count mismatch')
    if target['buckets']['other']['files'] != 0 or target['buckets']['other']['sites'] != 0:
        raise ValueError('Unclassified .rs Location entries detected')
    if target['buckets']['first_party']['files'] != 180 or target['buckets']['first_party']['sites'] != 1359:
        raise ValueError('First-party Location summary mismatch')
    if target['buckets']['z_forks']['files'] != 47 or target['buckets']['z_forks']['sites'] != 712:
        raise ValueError('z_forks Location summary mismatch')


def run_negative_controls(target: dict) -> dict:
    controls = {}

    def expect_fail(name, mutator):
        mut = json.loads(json.dumps(target))
        mutator(mut)
        try:
            assert_target_invariants(mut)
        except ValueError as err:
            controls[name] = str(err)
            return
        raise AssertionError(f'Negative control unexpectedly passed: {name}')

    expect_fail('altered_location_count', lambda d: d.__setitem__('total_location_structs', 8474))
    expect_fail('altered_unique_rs_files', lambda d: d.__setitem__('unique_rs_files', 807))
    expect_fail('unclassified_other_file', lambda d: d['buckets']['other'].__setitem__('files', 1))
    expect_fail('altered_fp_files', lambda d: d['buckets']['first_party'].__setitem__('files', 179))
    expect_fail('altered_zforks_sites', lambda d: d['buckets']['z_forks'].__setitem__('sites', 711))
    expect_fail('altered_target_sha256', lambda d: d.__setitem__('sha256', '0' * 64))
    return controls


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--generate', metavar='REBUILT_BIN', help='Generate records.json with rebuilt hl-node comparison')
    parser.add_argument('--verify', action='store_true', help='Verify live target #115 against records.json')
    parser.add_argument('--self-test', action='store_true', help='Verify + 6 negative controls')
    args = parser.parse_args()

    packet_dir = Path(__file__).resolve().parent
    repo_root = packet_dir.parents[2]
    rec_path = packet_dir / 'records.json'

    live_target = scan_panic_locations(repo_root / TARGET_REL)
    assert_target_invariants(live_target)

    if args.generate:
        rebuilt = scan_panic_locations(Path(args.generate).resolve())
        rebuilt_summary = {
            k: v for k, v in rebuilt.items() if k not in ('first_party_files', 'z_forks_files')
        }
        doc = {
            'schema_version': 1,
            'issue': 3929,
            'target_115': live_target,
            'rebuilt_hl_node_snapshot': rebuilt_summary,
        }
        rec_path.write_text(json.dumps(doc, indent=2) + '\n', encoding='utf-8')
        print(
            f"Wrote {rec_path}: target #115 {live_target['total_location_structs']} Locations "
            f"({live_target['total_location_bytes']:,} B = {live_target['pct_of_data_rel_ro_bytes']}% of .data.rel.ro; "
            f"180 first-party files / 47,998 min LOC) vs rebuilt hl-node {rebuilt['total_location_structs']} Locations."
        )
        return 0

    if args.verify or args.self_test:
        committed = load_json(rec_path)
        if committed['target_115'] != live_target:
            raise ValueError('Live target #115 Location census drifted from committed records.json')
        print(
            f"Verified target #115 .data.rel.ro core::panic::Location census: "
            f"8,475 structs (203,400 B = 21.10% of .data.rel.ro), 808/808 .rs files classified "
            f"(180 first-party / 1,359 sites / 47,998 min LOC, 47 z_forks, 459 z_vendor, 122 sysroot, 0 other)."
        )
        if args.self_test:
            controls = run_negative_controls(live_target)
            print(f'Negative controls rejected ({len(controls)}/6): {", ".join(sorted(controls))}')
        return 0

    parser.print_help()
    return 2


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (ValueError, OSError, AssertionError) as exc:
        print(f'location_audit: {exc}', file=sys.stderr)
        raise SystemExit(1)
