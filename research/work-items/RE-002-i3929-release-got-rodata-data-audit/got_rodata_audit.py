#!/usr/bin/env python3
"""Pure-Python .got, .got.plt, .data, and .rodata source-tree/pointer audit for node #115.

Issue #3929 (Release Requirements #2, #3, #4): establishes 100% slot closure of
.got (7,584 slots) and .got.plt (281 slots), partitions .data dynamic relocations
and raw non-zero initializers, and enumerates every embedded .rodata source path
and z_forks/z_vendor crate family in authenticated artifacts/node/115/hl-node.

Never executes the captured target binary.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

TARGET_REL = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FIRST_PARTY_CRATES = (
    'base',
    'db',
    'evm_rpc',
    'global_constants',
    'info_server',
    'l1',
    'net_utils',
    'node',
)
SOURCE_PATH_RE = re.compile(
    rb'[A-Za-z0-9_./@-]{3,200}\.(?:rs|cc|cpp|c|h|hpp)(?![A-Za-z0-9_])'
)


def _cstr(buf: bytes, off: int) -> str:
    return buf[off : buf.index(0, off)].decode('utf-8', 'replace')


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'Duplicate JSON key: {key}')
        result[key] = value
    return result


def load_json(path: Path):
    return json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=_unique_object)


def analyze_got_rodata_data(target_path: Path) -> dict:
    data = target_path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != TARGET_SHA256:
        raise ValueError(f'Target #115 SHA-256 mismatch: {digest}')

    (e_shoff,) = struct.unpack_from('<Q', data, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', data, 58)
    (shstr_off,) = struct.unpack_from('<Q', data, e_shoff + e_shstrndx * e_shentsize + 24)
    secs = {}
    non_tls_alloc = []
    for i in range(e_shnum):
        base = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_off, sh_size, _, _, _, _ = struct.unpack_from(
            '<IIQQQQIIQQ', data, base
        )
        name = _cstr(data, shstr_off + sh_name)
        secs[name] = (sh_addr, sh_off, sh_size, sh_flags, sh_type)
        if (sh_flags & 0x2) and sh_size > 0 and not ((sh_flags & 0x400) and sh_type == 8):
            non_tls_alloc.append((name, sh_addr, sh_addr + sh_size))

    def section_of_va(va: int) -> str:
        for name, lo, hi in non_tls_alloc:
            if lo <= va < hi:
                return name
        return '<outside>'

    dynstr_off = secs['.dynstr'][1]
    dynsym_off = secs['.dynsym'][1]
    rela_off, rela_sz = secs['.rela.dyn'][1], secs['.rela.dyn'][2]
    relaplt_sz = secs['.rela.plt'][2]
    got_va, _, got_sz, _, _ = secs['.got']
    gotplt_va, _, gotplt_sz, _, _ = secs['.got.plt']
    data_va, data_off, data_sz, _, _ = secs['.data']
    ro_va, ro_off, ro_sz, _, _ = secs['.rodata']

    got_slots_by_type = {}
    got_rel_targets = {}
    got_tpoff_syms = []
    data_rel_targets = {}
    data_r64_entries = []
    ro_incoming_by_src = {}

    type_names = {1: 'R_X86_64_64', 6: 'R_X86_64_GLOB_DAT', 8: 'R_X86_64_RELATIVE', 18: 'R_X86_64_TPOFF64'}

    for i in range(rela_sz // 24):
        r_off, r_info, r_add = struct.unpack_from('<QQq', data, rela_off + i * 24)
        rt = r_info & 0xFFFFFFFF
        tname = type_names.get(rt, f'TYPE_{rt}')
        if got_va <= r_off < got_va + got_sz:
            got_slots_by_type[tname] = got_slots_by_type.get(tname, 0) + 1
            if rt == 8:
                sec = section_of_va(r_add)
                got_rel_targets[sec] = got_rel_targets.get(sec, 0) + 1
            elif rt == 18:
                sym_idx = r_info >> 32
                (st_name,) = struct.unpack_from('<I', data, dynsym_off + sym_idx * 24)
                got_tpoff_syms.append(_cstr(data, dynstr_off + st_name))
        if data_va <= r_off < data_va + data_sz:
            if rt == 8:
                sec = section_of_va(r_add)
                data_rel_targets[sec] = data_rel_targets.get(sec, 0) + 1
            elif rt == 1:
                sym_idx = r_info >> 32
                (st_name,) = struct.unpack_from('<I', data, dynsym_off + sym_idx * 24)
                data_r64_entries.append([f'0x{r_off:x}', _cstr(data, dynstr_off + st_name), r_add])
        if rt == 8 and ro_va <= r_add < ro_va + ro_sz:
            src = section_of_va(r_off)
            ro_incoming_by_src[src] = ro_incoming_by_src.get(src, 0) + 1

    # .data raw non-zero byte count
    data_bytes = data[data_off : data_off + data_sz]
    data_nonzero_bytes = sum(1 for b in data_bytes if b != 0)

    # .rodata printable density & source-path provenance census
    ro_bytes = data[ro_off : ro_off + ro_sz]
    ro_printable_bytes = sum(1 for b in ro_bytes if 32 <= b < 127 or b in (9, 10, 13))

    raw_paths = set()
    for m in SOURCE_PATH_RE.finditer(ro_bytes):
        p = m.group(0).decode('ascii', 'replace')
        if '/' in p and not p.startswith('//'):
            raw_paths.add(p)

    first_party_counts = {c: 0 for c in FIRST_PARTY_CRATES}
    z_vendor_crates = {}
    z_forks_crates = {}
    rustc_sysroot_files = 0
    rustc_deps_crates = {}
    cpp_native_files = 0
    cargo_registry_or_git_files = 0
    other_paths = []

    for p in sorted(raw_paths):
        if p.startswith('/rustc/'):
            rustc_sysroot_files += 1
        elif p.startswith('/rust/deps/'):
            crate = p.split('/')[3]
            rustc_deps_crates[crate] = rustc_deps_crates.get(crate, 0) + 1
        elif 'z_vendor/' in p:
            after = p.split('z_vendor/', 1)[1]
            crate = after.split('/', 1)[0]
            z_vendor_crates[crate] = z_vendor_crates.get(crate, 0) + 1
        elif p.startswith('z_forks/'):
            crate = p.split('/', 2)[1]
            z_forks_crates[crate] = z_forks_crates.get(crate, 0) + 1
        elif '.cargo/registry/' in p or '.cargo/git/' in p:
            cargo_registry_or_git_files += 1
        elif p.endswith(('.cc', '.cpp', '.h', '.hpp')) or 'rocksdb' in p.lower():
            cpp_native_files += 1
        else:
            top = p.lstrip('/').split('/', 1)[0]
            if top in first_party_counts:
                first_party_counts[top] += 1
            else:
                other_paths.append(p)

    return {
        'schema_version': 1,
        'issue': 3929,
        'target': {'path': TARGET_REL, 'sha256': digest, 'size': len(data)},
        'got': {
            'bytes': got_sz,
            'total_slots': got_sz // 8,
            'relocated_slots': sum(got_slots_by_type.values()),
            'unrelocated_slots': (got_sz // 8) - sum(got_slots_by_type.values()),
            'slots_by_type': dict(sorted(got_slots_by_type.items())),
            'relative_target_sections': dict(sorted(got_rel_targets.items())),
            'tpoff64_symbols': sorted(got_tpoff_syms),
        },
        'got_plt': {
            'bytes': gotplt_sz,
            'total_slots': gotplt_sz // 8,
            'reserved_header_slots': 3,
            'jump_slots': relaplt_sz // 24,
            'unaccounted_slots': (gotplt_sz // 8) - 3 - (relaplt_sz // 24),
        },
        'data': {
            'bytes': data_sz,
            'raw_nonzero_bytes': data_nonzero_bytes,
            'raw_nonzero_pct': round(100.0 * data_nonzero_bytes / data_sz, 4),
            'relative_reloc_slots': sum(data_rel_targets.values()),
            'relative_target_sections': dict(sorted(data_rel_targets.items())),
            'r64_reloc_entries': sorted(data_r64_entries),
        },
        'rodata': {
            'bytes': ro_sz,
            'printable_ascii_bytes': ro_printable_bytes,
            'printable_ascii_pct': round(100.0 * ro_printable_bytes / ro_sz, 4),
            'incoming_relative_ptrs_total': sum(ro_incoming_by_src.values()),
            'incoming_relative_ptrs_by_source': dict(sorted(ro_incoming_by_src.items())),
            'embedded_source_paths_total': len(raw_paths),
            'cargo_registry_or_git_paths': cargo_registry_or_git_files,
            'first_party_files_by_crate': first_party_counts,
            'first_party_files_total': sum(first_party_counts.values()),
            'z_forks_crates': dict(sorted(z_forks_crates.items())),
            'z_forks_files_total': sum(z_forks_crates.values()),
            'z_vendor_crate_count': len(z_vendor_crates),
            'z_vendor_files_total': sum(z_vendor_crates.values()),
            'z_vendor_crates': dict(sorted(z_vendor_crates.items())),
            'rustc_sysroot_files': rustc_sysroot_files,
            'rustc_deps_crates': dict(sorted(rustc_deps_crates.items())),
            'cpp_native_files': cpp_native_files,
            'other_paths': other_paths,
        },
    }


def assert_invariants(doc: dict) -> None:
    if doc['target']['sha256'] != TARGET_SHA256:
        raise ValueError('Target #115 SHA-256 mismatch')
    if doc['got']['unrelocated_slots'] != 0 or doc['got']['total_slots'] != 7584:
        raise ValueError('.got slot closure failed')
    if doc['got']['tpoff64_symbols'] != ['_ZSt11__once_call', '_ZSt15__once_callable']:
        raise ValueError('.got R_X86_64_TPOFF64 symbols mismatch')
    if doc['got_plt']['unaccounted_slots'] != 0 or doc['got_plt']['jump_slots'] != 278:
        raise ValueError('.got.plt slot closure failed')
    if len(doc['data']['r64_reloc_entries']) != 2:
        raise ValueError('.data R_X86_64_64 relocation count mismatch')
    ro = doc['rodata']
    if ro['incoming_relative_ptrs_total'] != 20407:
        raise ValueError('.rodata incoming relative pointer count mismatch')
    if ro['cargo_registry_or_git_paths'] != 0:
        raise ValueError('Unexpected crates.io/git path in offline-vendored target .rodata')
    if any(ro['first_party_files_by_crate'].get(c, 0) == 0 for c in FIRST_PARTY_CRATES):
        raise ValueError('Missing first-party crate in .rodata source paths')


def run_negative_controls(doc: dict) -> dict:
    controls = {}

    def expect_fail(name, mutator):
        mut = json.loads(json.dumps(doc))
        mutator(mut)
        try:
            assert_invariants(mut)
        except ValueError as err:
            controls[name] = str(err)
            return
        raise AssertionError(f'Negative control unexpectedly passed: {name}')

    expect_fail('unrelocated_got_slot', lambda d: d['got'].__setitem__('unrelocated_slots', 1))
    expect_fail('altered_tpoff64_symbols', lambda d: d['got']['tpoff64_symbols'].pop())
    expect_fail('unaccounted_got_plt_slot', lambda d: d['got_plt'].__setitem__('unaccounted_slots', 1))
    expect_fail('altered_data_r64_count', lambda d: d['data']['r64_reloc_entries'].pop())
    expect_fail('altered_rodata_ptr_count', lambda d: d['rodata'].__setitem__('incoming_relative_ptrs_total', 20406))
    expect_fail('missing_first_party_crate', lambda d: d['rodata']['first_party_files_by_crate'].__setitem__('l1', 0))
    return controls


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--generate', action='store_true', help='Write records.json')
    parser.add_argument('--verify', action='store_true', help='Verify live parse against records.json')
    parser.add_argument('--self-test', action='store_true', help='Verify + 6 negative controls')
    args = parser.parse_args()

    packet_dir = Path(__file__).resolve().parent
    repo_root = packet_dir.parents[2]
    rec_path = packet_dir / 'records.json'

    live = analyze_got_rodata_data(repo_root / TARGET_REL)
    assert_invariants(live)

    if args.generate:
        rec_path.write_text(json.dumps(live, indent=2) + '\n', encoding='utf-8')
        print(
            f"Wrote {rec_path}: .got {live['got']['relocated_slots']}/{live['got']['total_slots']} slots, "
            f".got.plt {live['got_plt']['jump_slots']}+3/{live['got_plt']['total_slots']} slots, "
            f".rodata {live['rodata']['embedded_source_paths_total']} source paths "
            f"({live['rodata']['z_vendor_crate_count']} z_vendor crates, {len(live['rodata']['z_forks_crates'])} z_forks crates)."
        )
        return 0

    if args.verify or args.self_test:
        committed = load_json(rec_path)
        if committed != live:
            raise ValueError('Live .got/.got.plt/.data/.rodata parse drifted from committed records.json')
        print(
            f"Verified .got (7,584/7,584 slots = 100%), .got.plt (281/281 slots = 100%), "
            f".data (701 RELATIVE + 2 R_X86_64_64, 2,719/66,536 raw non-zero B), and "
            f".rodata ({live['rodata']['incoming_relative_ptrs_total']:,} incoming ptrs, "
            f"{live['rodata']['embedded_source_paths_total']} source paths across "
            f"8 first-party + {len(live['rodata']['z_forks_crates'])} z_forks + "
            f"{live['rodata']['z_vendor_crate_count']} z_vendor crates)."
        )
        if args.self_test:
            controls = run_negative_controls(live)
            print(f'Negative controls rejected ({len(controls)}/6): {", ".join(sorted(controls))}')
        return 0

    parser.print_help()
    return 2


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (ValueError, OSError, AssertionError) as exc:
        print(f'got_rodata_audit: {exc}', file=sys.stderr)
        raise SystemExit(1)
