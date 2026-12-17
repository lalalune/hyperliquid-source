#!/usr/bin/env python3
"""Pure-Python DWARF .gcc_except_table LSDA & .tdata initialization audit for node #115.

Issue #3929 (Release Requirement #4: Data and executable integration — exception/unwind
LSDA call-site/action tables and static TLS initialization slots). Parses all 52,682
LSDAs (400,843 call-site records) in artifacts/node/115/hl-node and extracts all 34
non-zero 8-byte .tdata initialization slots without executing the target binary.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

TARGET_REL = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGET_TDATA_SHA256 = '3a3c3472fbb12b91dc0f2b0ea7e01917a9d6879f53fe59cbd79c17a5a6cb137c'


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
    if enc == 0xFF:
        return None, pos
    fmt = enc & 0x0F
    rel = enc & 0x70
    if fmt == 0x01:
        v, pos = _uleb(buf, pos)
    elif fmt == 0x09:
        v, pos = _sleb(buf, pos)
    elif fmt in (0x00, 0x04):
        (v,) = struct.unpack_from('<Q', buf, pos)
        pos += 8
    elif fmt == 0x02:
        (v,) = struct.unpack_from('<H', buf, pos)
        pos += 2
    elif fmt == 0x03:
        (v,) = struct.unpack_from('<I', buf, pos)
        pos += 4
    elif fmt == 0x0A:
        (v,) = struct.unpack_from('<h', buf, pos)
        pos += 2
    elif fmt == 0x0B:
        (v,) = struct.unpack_from('<i', buf, pos)
        pos += 4
    elif fmt == 0x0C:
        (v,) = struct.unpack_from('<q', buf, pos)
        pos += 8
    else:
        raise ValueError(f'Unsupported DWARF encoding: 0x{enc:x}')
    if rel == 0x10:
        v = (va_of_pos + v) & 0xFFFFFFFFFFFFFFFF
    elif rel != 0x00:
        raise ValueError(f'Unsupported DWARF relative encoding: 0x{enc:x}')
    return v, pos


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'Duplicate JSON key: {key}')
        result[key] = value
    return result


def load_json(path: Path):
    return json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=_unique_object)


def analyze_elf_lsda_tdata(path: Path) -> dict:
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

    eh_va, eh_off, eh_sz = secs['.eh_frame']
    gcc_va, gcc_off, gcc_sz = secs['.gcc_except_table']
    td_va, td_off, td_sz = secs['.tdata']
    tb_va, _, tb_sz = secs['.tbss']

    # Parse all LSDAs referenced by .eh_frame FDEs
    pos = eh_off
    end = eh_off + eh_sz
    cies = {}
    by_cie = {}
    cs_outside_fde = 0
    lp_outside_fde = 0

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
            fde_enc = lsda_enc = 0xFF
            if aug.startswith('z'):
                _, p = _uleb(data, p)
                for ch in aug[1:]:
                    if ch == 'R':
                        fde_enc = data[p]
                        p += 1
                    elif ch == 'L':
                        lsda_enc = data[p]
                        p += 1
                    elif ch == 'P':
                        pe = data[p]
                        p += 1
                        _, p = _read_enc(data, p, eh_va + (p - eh_off), pe & 0x7F)
            cies[rec_start - eh_off] = (aug, fde_enc, lsda_enc)
        else:
            cie_rel = (pos - eh_off) - cie_id
            aug, fde_enc, lsda_enc = cies[cie_rel]
            p = pos + 4
            pc_begin, p = _read_enc(data, p, eh_va + (p - eh_off), fde_enc)
            pc_range, p = _read_enc(data, p, 0, fde_enc & 0x0F)
            if aug.startswith('z'):
                alen, p = _uleb(data, p)
                if lsda_enc != 0xFF and alen > 0:
                    lva = eh_va + (p - eh_off)
                    lsda, _ = _read_enc(data, p, lva, lsda_enc)
                    if lsda and lsda != lva:
                        k = f'0x{cie_rel:x}'
                        st = by_cie.setdefault(
                            k,
                            {
                                'lsda_count': 0,
                                'with_ttype': 0,
                                'cs_entries': 0,
                                'cs_no_lp': 0,
                                'cs_cleanup_only': 0,
                                'cs_with_action': 0,
                                'cs_table_bytes': 0,
                                'lpstart_custom': 0,
                            },
                        )
                        st['lsda_count'] += 1
                        lp = gcc_off + (lsda - gcc_va)
                        lpstart_enc = data[lp]
                        lp += 1
                        lp_base = pc_begin
                        if lpstart_enc != 0xFF:
                            st['lpstart_custom'] += 1
                            lp_base, lp = _read_enc(data, lp, gcc_va + (lp - gcc_off), lpstart_enc)
                        ttype_enc = data[lp]
                        lp += 1
                        if ttype_enc != 0xFF:
                            st['with_ttype'] += 1
                            _, lp = _uleb(data, lp)
                        cs_enc = data[lp]
                        lp += 1
                        cs_len, lp = _uleb(data, lp)
                        st['cs_table_bytes'] += cs_len
                        cs_end = lp + cs_len
                        while lp < cs_end:
                            cs_start, lp = _read_enc(data, lp, 0, cs_enc)
                            cs_length, lp = _read_enc(data, lp, 0, cs_enc)
                            cs_lp, lp = _read_enc(data, lp, 0, cs_enc)
                            cs_act, lp = _uleb(data, lp)
                            st['cs_entries'] += 1
                            if cs_start + cs_length > pc_range:
                                cs_outside_fde += 1
                            if cs_lp == 0:
                                st['cs_no_lp'] += 1
                            else:
                                if not (pc_begin <= lp_base + cs_lp < pc_begin + pc_range):
                                    lp_outside_fde += 1
                                if cs_act == 0:
                                    st['cs_cleanup_only'] += 1
                                else:
                                    st['cs_with_action'] += 1
        pos = rec_end

    # Parse .tdata non-zero 8-byte slots
    td_bytes = data[td_off : td_off + td_sz]
    td_sha256 = hashlib.sha256(td_bytes).hexdigest()
    td_nz_bytes = sum(1 for b in td_bytes if b != 0)
    td_nz_qwords = [
        [off, f'0x{struct.unpack_from("<Q", td_bytes, off)[0]:x}']
        for off in range(0, td_sz, 8)
        if struct.unpack_from('<Q', td_bytes, off)[0] != 0
    ]

    totals = {
        'lsda_count': sum(s['lsda_count'] for s in by_cie.values()),
        'with_ttype': sum(s['with_ttype'] for s in by_cie.values()),
        'cs_entries': sum(s['cs_entries'] for s in by_cie.values()),
        'cs_no_lp': sum(s['cs_no_lp'] for s in by_cie.values()),
        'cs_cleanup_only': sum(s['cs_cleanup_only'] for s in by_cie.values()),
        'cs_with_action': sum(s['cs_with_action'] for s in by_cie.values()),
        'cs_table_bytes': sum(s['cs_table_bytes'] for s in by_cie.values()),
        'lpstart_custom': sum(s['lpstart_custom'] for s in by_cie.values()),
    }

    return {
        'sha256': digest,
        'file_size': len(data),
        'gcc_except_table': {
            'bytes': gcc_sz,
            'cs_outside_fde': cs_outside_fde,
            'lp_outside_fde': lp_outside_fde,
            'totals': totals,
            'by_cie': dict(sorted(by_cie.items())),
        },
        'tdata': {
            'vaddr': f'0x{td_va:x}',
            'bytes': td_sz,
            'tbss_bytes': tb_sz,
            'sha256': td_sha256,
            'nonzero_bytes': td_nz_bytes,
            'total_qwords': td_sz // 8,
            'nonzero_qwords_count': len(td_nz_qwords),
            'nonzero_qwords': td_nz_qwords,
        },
    }


def assert_target_invariants(target: dict) -> None:
    if target['sha256'] != TARGET_SHA256:
        raise ValueError('Target #115 SHA-256 mismatch')
    ge = target['gcc_except_table']
    if ge['bytes'] != 2900276:
        raise ValueError('.gcc_except_table size mismatch')
    if ge['cs_outside_fde'] != 0 or ge['lp_outside_fde'] != 0:
        raise ValueError('Call-site or landing-pad escaped owning FDE')
    if ge['totals']['lsda_count'] != 52682 or ge['totals']['cs_entries'] != 400843:
        raise ValueError('LSDA or call-site entry total mismatch')
    if ge['totals']['lpstart_custom'] != 0:
        raise ValueError('Unexpected custom LPStart encoding')
    td = target['tdata']
    if td['sha256'] != TARGET_TDATA_SHA256 or td['bytes'] != 2848 or td['tbss_bytes'] != 1632:
        raise ValueError('.tdata/.tbss identity mismatch')
    if td['nonzero_bytes'] != 38 or td['nonzero_qwords_count'] != 34:
        raise ValueError('.tdata non-zero slot count mismatch')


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

    expect_fail('cs_outside_fde', lambda d: d['gcc_except_table'].__setitem__('cs_outside_fde', 1))
    expect_fail('lp_outside_fde', lambda d: d['gcc_except_table'].__setitem__('lp_outside_fde', 1))
    expect_fail('altered_lsda_count', lambda d: d['gcc_except_table']['totals'].__setitem__('lsda_count', 52681))
    expect_fail('altered_cs_entries', lambda d: d['gcc_except_table']['totals'].__setitem__('cs_entries', 400842))
    expect_fail('altered_tdata_sha256', lambda d: d['tdata'].__setitem__('sha256', '0' * 64))
    expect_fail('altered_tdata_nz_qwords', lambda d: d['tdata'].__setitem__('nonzero_qwords_count', 33))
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

    live_target = analyze_elf_lsda_tdata(repo_root / TARGET_REL)
    assert_target_invariants(live_target)

    if args.generate:
        rebuilt = analyze_elf_lsda_tdata(Path(args.generate).resolve())
        doc = {
            'schema_version': 1,
            'issue': 3929,
            'target_115': live_target,
            'rebuilt_hl_node_snapshot': rebuilt,
        }
        rec_path.write_text(json.dumps(doc, indent=2) + '\n', encoding='utf-8')
        print(
            f"Wrote {rec_path}: target #115 {live_target['gcc_except_table']['totals']['lsda_count']} LSDAs / "
            f"{live_target['gcc_except_table']['totals']['cs_entries']} call-sites (0 OOB), "
            f".tdata {live_target['tdata']['nonzero_qwords_count']}/{live_target['tdata']['total_qwords']} non-zero qwords."
        )
        return 0

    if args.verify or args.self_test:
        committed = load_json(rec_path)
        if committed['target_115'] != live_target:
            raise ValueError('Live target #115 LSDA/.tdata parse drifted from committed records.json')
        print(
            f"Verified target #115 .gcc_except_table (52,682 LSDAs, 400,843 call-sites, 0 OOB) "
            f"and .tdata (2,848 B, 38 non-zero B across 34/356 qwords)."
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
        print(f'lsda_tdata_audit: {exc}', file=sys.stderr)
        raise SystemExit(1)
