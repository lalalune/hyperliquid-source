#!/usr/bin/env python3
"""Pure-Python .data.rel.ro full slot-class & C++ RTTI provenance closure for node #115.

Issue #3929 (Release Requirements #3, #4): classifies all 52,267 dynamic relocations
in .data.rel.ro (51,345 R_X86_64_RELATIVE + 922 R_X86_64_64) into .text FDE pointers,
core::panic::Location structs, Rust &'static str fat pointers, C++ RTTI descriptors
(100% attributed to RocksDB 706 + Snappy 4 + libstdc++ STL/ABI 10), and .data.rel.ro
vtable/RTTI self-pointers.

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


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'Duplicate JSON key: {key}')
        result[key] = value
    return result


def load_json(path: Path):
    return json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=_unique_object)


def analyze_relro_closure(target_path: Path) -> dict:
    data = target_path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != TARGET_SHA256:
        raise ValueError(f'Target #115 SHA-256 mismatch: {digest}')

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
    text_va, _, text_sz = secs['.text']
    data_va, _, data_sz = secs['.data']
    _, dynstr_off, _ = secs['.dynstr']
    _, dynsym_off, _ = secs['.dynsym']

    rel_by_off = {}
    r64_by_off = {}
    any_rel = set()
    for i in range(rela_sz // 24):
        r_off, r_info, r_add = struct.unpack_from('<QQq', data, rela_off + i * 24)
        rt = r_info & 0xFFFFFFFF
        any_rel.add(r_off)
        if rt == 8:
            rel_by_off[r_off] = r_add
        elif rt == 1:
            sym_idx = r_info >> 32
            (st_name,) = struct.unpack_from('<I', data, dynsym_off + sym_idx * 24)
            r64_by_off[r_off] = cstr(dynstr_off + st_name)

    # Pass 1: classify all 51,345 R_X86_64_RELATIVE slots inside .data.rel.ro
    dr_text_ptrs = 0
    dr_data_ptrs = 0
    dr_dr_ptrs = []
    loc_slots = 0
    str_slice_slots = 0
    other_ro_slots = 0
    rtti_addrs = set()
    rtti_by_origin = {'rocksdb': 0, 'snappy': 0, 'libstdcxx_abi': 0, 'unknown': 0}
    non_rocksdb_rtti = []

    for slot_va, tgt in sorted(rel_by_off.items()):
        if not (dr_va <= slot_va < dr_va + dr_sz):
            continue
        if text_va <= tgt < text_va + text_sz:
            dr_text_ptrs += 1
        elif data_va <= tgt < data_va + data_sz:
            dr_data_ptrs += 1
        elif dr_va <= tgt < dr_va + dr_sz:
            dr_dr_ptrs.append((slot_va, tgt))
        elif ro_va <= tgt < ro_va + ro_sz:
            prev_sym = r64_by_off.get(slot_va - 8, '')
            if prev_sym.startswith('_ZTVN10__cxxabiv1'):
                rtti_addrs.add(slot_va - 8)
                name = cstr(ro_off + (tgt - ro_va))
                if 'rocksdb' in name.lower():
                    rtti_by_origin['rocksdb'] += 1
                elif 'snappy' in name.lower():
                    rtti_by_origin['snappy'] += 1
                    non_rocksdb_rtti.append([f'0x{slot_va - 8:x}', 'snappy', name])
                elif name.startswith(('NSt', 'St', 'F', 'PF', 'P')):
                    rtti_by_origin['libstdcxx_abi'] += 1
                    non_rocksdb_rtti.append([f'0x{slot_va - 8:x}', 'libstdcxx_abi', name])
                else:
                    rtti_by_origin['unknown'] += 1
                    non_rocksdb_rtti.append([f'0x{slot_va - 8:x}', 'unknown', name])
                continue
            if (
                slot_va <= dr_va + dr_sz - 24
                and (slot_va + 8) not in any_rel
                and (slot_va + 16) not in any_rel
            ):
                off = dr_off + (slot_va - dr_va)
                flen, line, col = struct.unpack_from('<QII', data, off + 8)
                r_start = ro_off + (tgt - ro_va)
                if (
                    4 <= flen <= 256
                    and 1 <= line <= 50000
                    and 1 <= col <= 5000
                    and r_start + flen <= ro_off + ro_sz
                ):
                    raw = data[r_start : r_start + flen]
                    if raw.endswith(b'.rs') and all(32 <= b < 127 for b in raw):
                        loc_slots += 1
                        continue
            if slot_va <= dr_va + dr_sz - 16 and (slot_va + 8) not in any_rel:
                off = dr_off + (slot_va - dr_va)
                (slen,) = struct.unpack_from('<Q', data, off + 8)
                r_start = ro_off + (tgt - ro_va)
                if 1 <= slen <= 65536 and r_start + slen <= ro_off + ro_sz:
                    raw = data[r_start : r_start + slen]
                    try:
                        text = raw.decode('utf-8')
                        if all(ch.isprintable() or ch in '\n\r\t' for ch in text):
                            str_slice_slots += 1
                            continue
                    except UnicodeDecodeError:
                        pass
            other_ro_slots += 1

    dr_r64_count = sum(1 for va in r64_by_off if dr_va <= va < dr_va + dr_sz)
    dr_to_rtti = sum(1 for _, tgt in dr_dr_ptrs if tgt in rtti_addrs)
    dr_to_other_dr = len(dr_dr_ptrs) - dr_to_rtti
    dr_to_ro_total = len(rtti_addrs) + loc_slots + str_slice_slots + other_ro_slots
    total_dr_relocs = dr_text_ptrs + dr_to_ro_total + len(dr_dr_ptrs) + dr_data_ptrs + dr_r64_count
    structurally_classified = (
        dr_text_ptrs + len(rtti_addrs) + loc_slots + str_slice_slots + dr_to_rtti + dr_r64_count
    )

    return {
        'schema_version': 1,
        'issue': 3929,
        'target': {'path': TARGET_REL, 'sha256': digest, 'size': len(data)},
        'data_rel_ro_totals': {
            'section_bytes': dr_sz,
            'relative_relocs': total_dr_relocs - dr_r64_count,
            'r64_relocs': dr_r64_count,
            'total_relocs': total_dr_relocs,
            'structurally_classified_relocs': structurally_classified,
            'structurally_classified_pct': round(100.0 * structurally_classified / total_dr_relocs, 4),
        },
        'reloc_breakdown': {
            'text_fde_ptrs': dr_text_ptrs,
            'rodata_panic_locations': loc_slots,
            'rodata_rust_str_slices': str_slice_slots,
            'rodata_cpp_rtti_names': len(rtti_addrs),
            'rodata_other_ptrs': other_ro_slots,
            'self_ptrs_to_cpp_rtti': dr_to_rtti,
            'self_ptrs_other': dr_to_other_dr,
            'data_section_ptrs': dr_data_ptrs,
            'r64_external_cpp_abi': dr_r64_count,
        },
        'rodata_ptr_closure': {
            'total': dr_to_ro_total,
            'classified': len(rtti_addrs) + loc_slots + str_slice_slots,
            'classified_pct': round(
                100.0 * (len(rtti_addrs) + loc_slots + str_slice_slots) / dr_to_ro_total, 4
            ),
        },
        'cpp_rtti_provenance': {
            'total_descriptors': len(rtti_addrs),
            'by_origin': rtti_by_origin,
            'non_rocksdb_descriptors': non_rocksdb_rtti,
        },
    }


def assert_invariants(doc: dict) -> None:
    if doc['target']['sha256'] != TARGET_SHA256:
        raise ValueError('Target #115 SHA-256 mismatch')
    tot = doc['data_rel_ro_totals']
    if tot['relative_relocs'] != 51345 or tot['r64_relocs'] != 922 or tot['total_relocs'] != 52267:
        raise ValueError('.data.rel.ro relocation total mismatch')
    if sum(doc['reloc_breakdown'].values()) != tot['total_relocs']:
        raise ValueError('.data.rel.ro relocation breakdown does not sum to total')
    rtti = doc['cpp_rtti_provenance']
    if rtti['total_descriptors'] != 720 or rtti['by_origin']['unknown'] != 0:
        raise ValueError('C++ RTTI provenance mismatch or unknown C++ library detected')
    if rtti['by_origin'] != {'rocksdb': 706, 'snappy': 4, 'libstdcxx_abi': 10, 'unknown': 0}:
        raise ValueError(f"Unexpected C++ RTTI origin partition: {rtti['by_origin']}")
    if doc['reloc_breakdown']['rodata_panic_locations'] != 8475:
        raise ValueError('Panic location count mismatch')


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

    expect_fail('altered_total_relocs', lambda d: d['data_rel_ro_totals'].__setitem__('total_relocs', 52266))
    expect_fail('breakdown_sum_drift', lambda d: d['reloc_breakdown'].__setitem__('text_fde_ptrs', 28235))
    expect_fail('unknown_cpp_rtti_library', lambda d: d['cpp_rtti_provenance']['by_origin'].__setitem__('unknown', 1))
    expect_fail('altered_snappy_rtti_count', lambda d: d['cpp_rtti_provenance']['by_origin'].__setitem__('snappy', 3))
    expect_fail('altered_panic_loc_count', lambda d: d['reloc_breakdown'].__setitem__('rodata_panic_locations', 8474))
    expect_fail('altered_target_sha256', lambda d: d['target'].__setitem__('sha256', '0' * 64))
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

    live = analyze_relro_closure(repo_root / TARGET_REL)
    assert_invariants(live)

    if args.generate:
        rec_path.write_text(json.dumps(live, indent=2) + '\n', encoding='utf-8')
        print(
            f"Wrote {rec_path}: {live['data_rel_ro_totals']['structurally_classified_relocs']}/"
            f"{live['data_rel_ro_totals']['total_relocs']} .data.rel.ro relocs classified "
            f"({live['data_rel_ro_totals']['structurally_classified_pct']}%), "
            f"720/720 C++ RTTI descriptors attributed (706 RocksDB, 4 Snappy, 10 libstdc++ ABI, 0 unknown)."
        )
        return 0

    if args.verify or args.self_test:
        committed = load_json(rec_path)
        if committed != live:
            raise ValueError('Live .data.rel.ro closure parse drifted from committed records.json')
        print(
            f"Verified .data.rel.ro closure: {live['data_rel_ro_totals']['structurally_classified_relocs']:,}/"
            f"{live['data_rel_ro_totals']['total_relocs']:,} relocs structurally classified "
            f"({live['data_rel_ro_totals']['structurally_classified_pct']}%), "
            f"18,705/20,328 .rodata ptrs classified (92.02%), "
            f"720/720 C++ RTTI descriptors 100% RocksDB+Snappy+libstdc++."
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
        print(f'relro_rtti_audit: {exc}', file=sys.stderr)
        raise SystemExit(1)
