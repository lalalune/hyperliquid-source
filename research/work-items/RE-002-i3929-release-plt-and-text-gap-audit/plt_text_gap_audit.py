#!/usr/bin/env python3
"""Pure-Python .plt stub binding & 100% .text inter-FDE gap closure audit for node #115.

Issue #3929 (Release Requirement #4: executable integration and honest .text
function-denominator accounting). Verifies 278/278 .plt -> .got.plt indirect
jump bindings and partitions 100.00% of all 83,719,936 .text bytes into
non-overlapping .eh_frame FDEs, pure alignment padding, and the exact 4
non-padding FDE-less .text regions.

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

MULTIBYTE_NOPS = (
    b'\x66\x66\x66\x66\x66\x66\x2e\x0f\x1f\x84\x00\x00\x00\x00\x00',
    b'\x66\x66\x66\x66\x66\x2e\x0f\x1f\x84\x00\x00\x00\x00\x00',
    b'\x66\x66\x66\x66\x2e\x0f\x1f\x84\x00\x00\x00\x00\x00',
    b'\x66\x66\x66\x2e\x0f\x1f\x84\x00\x00\x00\x00\x00',
    b'\x66\x66\x2e\x0f\x1f\x84\x00\x00\x00\x00\x00',
    b'\x66\x2e\x0f\x1f\x84\x00\x00\x00\x00\x00',
    b'\x66\x0f\x1f\x84\x00\x00\x00\x00\x00',
    b'\x0f\x1f\x84\x00\x00\x00\x00\x00',
    b'\x0f\x1f\x80\x00\x00\x00\x00',
    b'\x66\x0f\x1f\x44\x00\x00',
    b'\x0f\x1f\x44\x00\x00',
    b'\x0f\x1f\x40\x00',
    b'\x0f\x1f\x00',
    b'\x66\x90',
)


def _uleb(buf: bytes, pos: int):
    v = s = 0
    while True:
        b = buf[pos]
        pos += 1
        v |= (b & 0x7F) << s
        if not (b & 0x80):
            return v, pos
        s += 7


def _sleb(buf: bytes, pos: int):
    v = s = 0
    while True:
        b = buf[pos]
        pos += 1
        v |= (b & 0x7F) << s
        s += 7
        if not (b & 0x80):
            if b & 0x40:
                v |= -(1 << s)
            return v, pos


def _read_enc(buf: bytes, pos: int, va_of_pos: int, enc: int):
    fmt = enc & 0x0F
    rel = enc & 0x70
    if fmt == 0x03:
        (v,) = struct.unpack_from('<I', buf, pos)
        sz = 4
    elif fmt == 0x0B:
        (v,) = struct.unpack_from('<i', buf, pos)
        sz = 4
    elif fmt in (0x00, 0x04):
        (v,) = struct.unpack_from('<Q', buf, pos)
        sz = 8
    else:
        raise ValueError(f'Unsupported DWARF enc: 0x{enc:x}')
    if rel == 0x10:
        v = (va_of_pos + v) & 0xFFFFFFFFFFFFFFFF
    elif rel != 0x00:
        raise ValueError(f'Unsupported DWARF rel enc: 0x{enc:x}')
    return v, pos + sz


def _classify_gap(blob: bytes) -> str:
    if all(b == 0xCC for b in blob):
        return 'int3_only'
    if all(b == 0x90 for b in blob):
        return 'nop_only'
    if all(b in (0xCC, 0x90, 0x00) for b in blob):
        return 'pad_mixed'
    i = 0
    n = len(blob)
    while i < n:
        if blob[i] in (0xCC, 0x90):
            i += 1
            continue
        matched = False
        for pat in MULTIBYTE_NOPS:
            if blob.startswith(pat, i):
                i += len(pat)
                matched = True
                break
        if not matched:
            return 'non_padding_code_or_data'
    return 'multibyte_nop'


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'Duplicate JSON key: {key}')
        result[key] = value
    return result


def load_json(path: Path):
    return json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=_unique_object)


def analyze_plt_and_text_gaps(target_path: Path) -> dict:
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

    # 1. Verify .plt (16B PLT0 + 278 * 16B entries) -> .rela.plt .got.plt slots
    plt_va, plt_off, plt_sz = secs['.plt']
    _, rp_off, rp_sz = secs['.rela.plt']
    _, dynsym_off, _ = secs['.dynsym']
    _, dynstr_off, _ = secs['.dynstr']
    _, versym_off, _ = secs['.gnu.version']
    _, verneed_off, _ = secs['.gnu.version_r']
    init_va, init_off, init_sz = secs['.init']
    fini_va, fini_off, fini_sz = secs['.fini']

    ver_idx_to_lib = {}
    pos = verneed_off
    while True:
        _, vn_cnt, vn_file, vn_aux, vn_next = struct.unpack_from('<HHIII', data, pos)
        lib = cstr(dynstr_off + vn_file)
        apos = pos + vn_aux
        for _ in range(vn_cnt):
            _, _, vna_other, _, vna_next = struct.unpack_from('<IHHII', data, apos)
            ver_idx_to_lib[vna_other] = lib
            if vna_next == 0:
                break
            apos += vna_next
        if vn_next == 0:
            break
        pos += vn_next

    n_rp = rp_sz // 24
    matched_plt = 0
    plt_by_lib = {}
    for i in range(n_rp):
        r_off, r_info, _ = struct.unpack_from('<QQq', data, rp_off + i * 24)
        sym_idx = r_info >> 32
        (vs,) = struct.unpack_from('<H', data, versym_off + sym_idx * 2)
        lib = ver_idx_to_lib.get(vs & 0x7FFF, 'unversioned')
        plt_by_lib[lib] = plt_by_lib.get(lib, 0) + 1
        entry_va = plt_va + 16 + i * 16
        entry_off = plt_off + 16 + i * 16
        if data[entry_off : entry_off + 2] == b'\xff\x25':
            (disp,) = struct.unpack_from('<i', data, entry_off + 2)
            if entry_va + 6 + disp == r_off:
                matched_plt += 1

    # 2. Complete .text FDE vs inter-FDE gap partition
    eh_va, eh_off, eh_sz = secs['.eh_frame']
    text_va, text_off, text_sz = secs['.text']
    pos = eh_off
    end = eh_off + eh_sz
    cies = {}
    fdes = []
    while pos < end:
        rec_start = pos
        (length,) = struct.unpack_from('<I', data, pos)
        pos += 4
        if length == 0:
            break
        rec_end = pos + length
        (cie_id,) = struct.unpack_from('<I', data, pos)
        if cie_id == 0:
            p = pos + 5
            aug = cstr(p)
            p += len(aug) + 1
            _, p = _uleb(data, p)
            _, p = _sleb(data, p)
            p += 1
            fde_enc = 0xFF
            if aug.startswith('z'):
                _, p = _uleb(data, p)
                for ch in aug[1:]:
                    if ch == 'R':
                        fde_enc = data[p]
                        p += 1
                    elif ch == 'L':
                        p += 1
                    elif ch == 'P':
                        pe = data[p]
                        p += 1
                        _, p = _read_enc(data, p, eh_va + (p - eh_off), pe & 0x7F)
            cies[rec_start - eh_off] = fde_enc
        else:
            cie_rel = (pos - eh_off) - cie_id
            fde_enc = cies[cie_rel]
            p = pos + 4
            pc_begin, p = _read_enc(data, p, eh_va + (p - eh_off), fde_enc)
            pc_range, p = _read_enc(data, p, 0, fde_enc & 0x0F)
            fdes.append((pc_begin, pc_begin + pc_range))
        pos = rec_end

    fdes.sort()
    fde_outside_text = [
        [f'0x{s:x}', f'0x{e:x}'] for s, e in fdes if not (text_va <= s and e <= text_va + text_sz)
    ]
    overlaps = 0
    gap_counts = {}
    gap_bytes = {}
    non_padding_regions = []
    cur = text_va
    for s, e in fdes:
        if s < cur:
            overlaps += 1
            cur = max(cur, e)
            continue
        if s > cur:
            blob = data[text_off + (cur - text_va) : text_off + (s - text_va)]
            cls = _classify_gap(blob)
            gap_counts[cls] = gap_counts.get(cls, 0) + 1
            gap_bytes[cls] = gap_bytes.get(cls, 0) + len(blob)
            if cls == 'non_padding_code_or_data':
                non_padding_regions.append({
                    'start': f'0x{cur:x}',
                    'end': f'0x{s:x}',
                    'bytes': len(blob),
                    'sha256': hashlib.sha256(blob).hexdigest(),
                })
        cur = e
    if cur < text_va + text_sz:
        blob = data[text_off + (cur - text_va) : text_off + text_sz]
        cls = _classify_gap(blob)
        gap_counts[cls] = gap_counts.get(cls, 0) + 1
        gap_bytes[cls] = gap_bytes.get(cls, 0) + len(blob)
        if cls == 'non_padding_code_or_data':
            non_padding_regions.append({
                'start': f'0x{cur:x}',
                'end': f'0x{text_va + text_sz:x}',
                'bytes': len(blob),
                'sha256': hashlib.sha256(blob).hexdigest(),
            })

    fde_total_bytes = sum(e - s for s, e in fdes)
    padding_total_bytes = sum(
        v for k, v in gap_bytes.items() if k != 'non_padding_code_or_data'
    )
    non_padding_total_bytes = gap_bytes.get('non_padding_code_or_data', 0)

    return {
        'schema_version': 1,
        'issue': 3929,
        'target': {'path': TARGET_REL, 'sha256': digest, 'size': len(data)},
        'plt_and_crt': {
            'plt_vaddr': f'0x{plt_va:x}',
            'plt_bytes': plt_sz,
            'plt0_bytes': 16,
            'rela_plt_entries': n_rp,
            'plt_exact_got_plt_matches': matched_plt,
            'plt_stubs_by_library': dict(sorted(plt_by_lib.items())),
            'init_vaddr': f'0x{init_va:x}',
            'init_bytes': init_sz,
            'init_sha256': hashlib.sha256(data[init_off : init_off + init_sz]).hexdigest(),
            'fini_vaddr': f'0x{fini_va:x}',
            'fini_bytes': fini_sz,
            'fini_sha256': hashlib.sha256(data[fini_off : fini_off + fini_sz]).hexdigest(),
        },
        'text_partition': {
            'text_bytes': text_sz,
            'fde_count': len(fdes),
            'fde_outside_text': fde_outside_text,
            'fde_overlaps': overlaps,
            'fde_bytes': fde_total_bytes,
            'fde_pct': round(100.0 * fde_total_bytes / text_sz, 4),
            'padding_gap_count': sum(
                v for k, v in gap_counts.items() if k != 'non_padding_code_or_data'
            ),
            'padding_bytes': padding_total_bytes,
            'padding_pct': round(100.0 * padding_total_bytes / text_sz, 4),
            'non_padding_region_count': len(non_padding_regions),
            'non_padding_bytes': non_padding_total_bytes,
            'non_padding_pct': round(100.0 * non_padding_total_bytes / text_sz, 4),
            'unaccounted_text_bytes': text_sz - (fde_total_bytes + padding_total_bytes + non_padding_total_bytes),
            'gap_counts_by_class': dict(sorted(gap_counts.items())),
            'gap_bytes_by_class': dict(sorted(gap_bytes.items())),
            'non_padding_regions': non_padding_regions,
        },
    }


def assert_invariants(doc: dict) -> None:
    if doc['target']['sha256'] != TARGET_SHA256:
        raise ValueError('Target #115 SHA-256 mismatch')
    plt = doc['plt_and_crt']
    if plt['plt_bytes'] != plt['plt0_bytes'] + 16 * plt['rela_plt_entries']:
        raise ValueError('.plt size formula mismatch')
    if plt['plt_exact_got_plt_matches'] != plt['rela_plt_entries'] or plt['rela_plt_entries'] != 278:
        raise ValueError('.plt stub -> .got.plt binding incomplete')
    tp = doc['text_partition']
    if tp['fde_outside_text'] or tp['fde_overlaps'] != 0:
        raise ValueError('FDE overlap or out-of-.text FDE detected')
    if tp['unaccounted_text_bytes'] != 0:
        raise ValueError('.text partition does not sum to 100%')
    if tp['non_padding_region_count'] != 4 or tp['non_padding_bytes'] != 63886:
        raise ValueError('Non-padding FDE-less .text region summary mismatch')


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

    expect_fail('mismatched_plt_stub', lambda d: d['plt_and_crt'].__setitem__('plt_exact_got_plt_matches', 277))
    expect_fail('altered_plt_bytes', lambda d: d['plt_and_crt'].__setitem__('plt_bytes', 4480))
    expect_fail('fde_overlap', lambda d: d['text_partition'].__setitem__('fde_overlaps', 1))
    expect_fail('fde_outside_text', lambda d: d['text_partition']['fde_outside_text'].append(['0x0', '0x10']))
    expect_fail('unaccounted_text_byte', lambda d: d['text_partition'].__setitem__('unaccounted_text_bytes', 1))
    expect_fail('altered_nonpad_count', lambda d: d['text_partition'].__setitem__('non_padding_region_count', 5))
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

    live = analyze_plt_and_text_gaps(repo_root / TARGET_REL)
    assert_invariants(live)

    if args.generate:
        rec_path.write_text(json.dumps(live, indent=2) + '\n', encoding='utf-8')
        print(
            f"Wrote {rec_path}: .plt {live['plt_and_crt']['plt_exact_got_plt_matches']}/278 exact stubs, "
            f".text 100% partitioned ({live['text_partition']['fde_bytes']:,} FDE + "
            f"{live['text_partition']['padding_bytes']:,} pad + "
            f"{live['text_partition']['non_padding_bytes']:,} non-pad across 4 regions)."
        )
        return 0

    if args.verify or args.self_test:
        committed = load_json(rec_path)
        if committed != live:
            raise ValueError('Live .plt/.text gap parse drifted from committed records.json')
        print(
            f"Verified .plt (278/278 exact .got.plt jumps, 4,464 B) and 100.00% .text partition "
            f"(83,719,936 B = 82,661,417 B FDE + 994,633 B padding + 63,886 B across 4 non-pad regions)."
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
        print(f'plt_text_gap_audit: {exc}', file=sys.stderr)
        raise SystemExit(1)
