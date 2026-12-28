"""Re-derive the node #115 node/src Location -> .text FDE census (static analysis only).

Decodes R_X86_64_RELATIVE-backed core::panic::Location<'static> records whose file
string starts with node/src/, finds every RIP-relative REX lea in .text that names
one of them, confirms each site with a capstone sweep of its innermost containing
FDE, and records the FDEs. Never executes the captured binary.
"""
import argparse, bisect, collections, copy, hashlib, json, re, struct, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

TARGET = ROOT / 'artifacts' / 'node' / '115' / 'hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PACKET = Path(__file__).resolve().parent
RECORDS = PACKET / 'records.json'
PREFIX = 'node/src/'
CONSENSUS = 'node/src/consensus/'
R_X86_64_RELATIVE = 8
LEA_RIP = re.compile(rb'[\x48\x4c]\x8d')
LIMITS = ('Lower bound only: FDEs of node crate code with no panic/track_caller site, and node code '
          'fully inlined without a Location reference, are not found. A referencing FDE may be a '
          'caller in another crate that inlined node code; FDE extents are unwind ranges, not '
          'validated function boundaries. No byte identity is claimed by this census.')


def derive(data):
    if hashlib.sha256(data).hexdigest() != TARGET_SHA256:
        raise ValueError('target SHA-256 mismatch')
    secs = {s['name']: s for s in sections(data)}
    ro, drr, tx, rela = secs['.rodata'], secs['.data.rel.ro'], secs['.text'], secs['.rela.dyn']

    def off(sec, va):
        return va - sec['address'] + sec['offset']

    locs = {}
    for i in range(0, rela['size'], 24):
        where, info, addend = struct.unpack_from('<QQq', data, rela['offset'] + i)
        if info & 0xffffffff != R_X86_64_RELATIVE or not ro['address'] <= addend < ro['address'] + ro['size']:
            continue
        if not drr['address'] <= where <= drr['address'] + drr['size'] - 24:
            continue
        length, line, col = struct.unpack_from('<QII', data, off(drr, where) + 8)
        if not 0 < length < 300 or line == 0:
            continue
        raw = data[off(ro, addend):off(ro, addend) + length]
        if raw.startswith(PREFIX.encode()) and raw.endswith(b'.rs'):
            locs[where] = (raw.decode(), line, col)

    _, fdes, _ = fde_extents(data)
    fdes = [(f['start'], f['end']) for f in fdes if f['section'] == '.text']
    starts = [s for s, _ in fdes]
    text = data[tx['offset']:tx['offset'] + tx['size']]
    sites = []
    for m in LEA_RIP.finditer(text):
        i = m.start()
        if i + 7 > len(text) or text[i + 2] & 0xc7 != 5:
            continue
        target = tx['address'] + i + 7 + struct.unpack_from('<i', text, i + 3)[0]
        if target in locs:
            sites.append((tx['address'] + i, target))

    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    swept, owners, rejected = {}, collections.defaultdict(list), 0
    for site, loc in sites:
        j = bisect.bisect_right(starts, site) - 1
        cands = [f for f in fdes[max(0, j - 8):j + 1] if f[0] <= site < f[1]]
        if not cands:
            rejected += 1
            continue
        fde = min(cands, key=lambda f: f[1] - f[0])
        if fde not in swept:
            swept[fde] = {ins.address: ins.mnemonic for ins in md.disasm(data[off(tx, fde[0]):off(tx, fde[1])], fde[0])}
        if swept[fde].get(site) != 'lea':
            rejected += 1
            continue
        owners[fde].append((site, loc))

    rows = []
    for (start, end), refs in sorted(owners.items()):
        files = sorted({locs[loc][0] for _, loc in refs})
        cons = [f.startswith(CONSENSUS) for f in files]
        rows.append({
            'start': hex(start), 'end': hex(end), 'bytes': end - start,
            'body_sha256': hashlib.sha256(data[off(tx, start):off(tx, end)]).hexdigest(),
            'class': 'consensus' if all(cons) else 'runtime' if not any(cons) else 'mixed',
            'files': files,
            'sites': [[hex(s), hex(l), *locs[l]] for s, l in sorted(refs)],
        })
    referenced = {loc for _, loc in sites}
    per_file = collections.defaultdict(lambda: {'locations': 0, 'referenced_locations': 0, 'fdes': 0, 'max_line': 0})
    for loc, (path, line, _) in locs.items():
        per_file[path]['locations'] += 1
        per_file[path]['referenced_locations'] += loc in referenced
        per_file[path]['max_line'] = max(per_file[path]['max_line'], line)
    for row in rows:
        for path in row['files']:
            per_file[path]['fdes'] += 1

    def total(pred):
        sel = [r for r in rows if pred(r)]
        return {'fdes': len(sel), 'bytes': sum(r['bytes'] for r in sel)}

    return {
        'schema_version': 1,
        'work_item': 'RE-012-node115-node-src-location-fde-census',
        'component': 'node-runtime',
        'target': {'path': 'artifacts/node/115/hl-node', 'sha256': TARGET_SHA256, 'size': len(data)},
        'method': {'location_records': 'R_X86_64_RELATIVE in .data.rel.ro -> .rodata file str, 24-byte Location',
                   'xref': 'REX.W/REX.WR lea reg,[rip+disp32] in .text, confirmed by capstone sweep of the innermost FDE',
                   'capstone': capstone.__version__},
        'totals': {
            'node_src_locations': len(locs),
            'node_src_files': len(per_file),
            'runtime_files': sum(not p.startswith(CONSENSUS) for p in per_file),
            'referenced_locations': len(referenced),
            'lea_sites': len(sites), 'rejected_sites': rejected,
            'all_fdes': total(lambda r: True),
            'runtime_or_mixed_fdes': total(lambda r: r['class'] != 'consensus'),
            'runtime_fdes': total(lambda r: r['class'] == 'runtime'),
            'mixed_fdes': total(lambda r: r['class'] == 'mixed'),
            'consensus_fdes': total(lambda r: r['class'] == 'consensus'),
        },
        'per_file': dict(sorted(per_file.items())),
        'fdes': rows,
        'limits': LIMITS,
    }


def matched_overlap(records):
    """Anchored FDEs whose exact extent is already a first-party window in research/byte-windows.json."""
    from byte_progress import load_registry
    windows = load_registry(ROOT)['windows']
    exact = {(w['start'], w['end']): w['id'] for w in windows if not w.get('dependency')}
    # Same whole-FDE extent registered as a library-generic dependency window (for example a
    # Vec::from_iter monomorphisation tagged rust-alloc by the function item rule): not a
    # first-party match and not a partial overlap.
    dependency_exact = {(w['start'], w['end']): w['id'] for w in windows if w.get('dependency')}
    partial = 0
    out = {'runtime_or_mixed': [], 'consensus': []}
    for r in records['fdes']:
        span = (int(r['start'], 16), int(r['end'], 16))
        key = 'consensus' if r['class'] == 'consensus' else 'runtime_or_mixed'
        if span in exact:
            out[key].append([r['start'], exact[span]])
        elif span in dependency_exact:
            out.setdefault('dependency_exact', []).append([r['start'], dependency_exact[span]])
        elif any(w['start'] < span[1] and w['end'] > span[0] for w in windows):
            partial += 1
    out['partial_overlaps'] = partial
    return out


def overlap_ok(recorded, current):
    """Recorded matches must persist; windows added later by others are reported, not rejected."""
    for key in ('runtime_or_mixed', 'consensus'):
        if not {tuple(x) for x in recorded[key]} <= {tuple(x) for x in current[key]}:
            return False
    return recorded['partial_overlaps'] == 0 and current['partial_overlaps'] == 0


def check(records, expected):
    if records != expected:
        raise ValueError('re-derived census differs from records.json')


def self_test(data, expected):
    check(derive(data), expected)
    failures = 0
    mutations = [
        ('fde count', lambda r: r['fdes'].pop()),
        ('runtime total', lambda r: r['totals']['runtime_fdes'].__setitem__('fdes', r['totals']['runtime_fdes']['fdes'] + 1)),
        ('body digest', lambda r: r['fdes'][0].__setitem__('body_sha256', '0' * 64)),
        ('class', lambda r: r['fdes'][0].__setitem__('class', 'runtime' if r['fdes'][0]['class'] != 'runtime' else 'consensus')),
        ('site', lambda r: r['fdes'][0]['sites'][0].__setitem__(0, hex(int(r['fdes'][0]['sites'][0][0], 16) + 1))),
        ('per-file', lambda r: r['per_file'][PREFIX + 'node.rs'].__setitem__('fdes', 0)),
    ]
    for name, mutate in mutations:
        bad = copy.deepcopy(expected)
        mutate(bad)
        try:
            check(derive(data), bad)
        except ValueError:
            failures += 1
            print(f'control rejected: {name}')
    corrupt = bytearray(data)
    corrupt[0x1000] ^= 1
    try:
        derive(bytes(corrupt))
    except ValueError:
        failures += 1
        print('control rejected: target digest')
    if failures != len(mutations) + 1:
        raise SystemExit('a corruption control was accepted')
    print(f'self-test: {failures}/{failures} controls fail closed')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--write', action='store_true', help='rewrite records.json from the target')
    ap.add_argument('--self-test', action='store_true')
    args = ap.parse_args()
    data = TARGET.read_bytes()
    if args.write:
        rec = derive(data)
        rec['matched_window_overlap'] = matched_overlap(rec)
        RECORDS.write_text(json.dumps(rec, indent=1) + '\n', encoding="utf-8")
    expected = json.loads(RECORDS.read_text(encoding="utf-8"))
    overlap = expected.pop('matched_window_overlap')
    if args.self_test:
        self_test(data, expected)
    else:
        check(derive(data), expected)
    current = matched_overlap(expected)
    if not overlap_ok(overlap, current):
        raise SystemExit('a recorded byte-windows.json match is gone or a partial overlap appeared')
    t = expected['totals']
    print(f"ok: {t['all_fdes']['fdes']} FDEs ({t['runtime_or_mixed_fdes']['fdes']} runtime/mixed, "
          f"{t['runtime_or_mixed_fdes']['bytes']} B); matched now {len(current['runtime_or_mixed'])} runtime/mixed, "
          f"{len(current['consensus'])} consensus (recorded {len(overlap['runtime_or_mixed'])}/{len(overlap['consensus'])})")


if __name__ == '__main__':
    main()
