"""Extent-mismatch comparisons of assets rebuilds with node #115.

  python3 census.py            verify the committed bodies against node #115 and print the instruction diff
  python3 census.py --rebuild  build the harnesses offline (rustc 1.95.0) and rewrite bodies.bin / records.json
"""
import difflib
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/byte_progress.py').is_file())
REL = HERE.relative_to(ROOT).as_posix()
TARGET = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from byte_progress import compare
from fde_extents import fde_extents

BUILDS = [
    {'dir': 'owner', 'bin': 'hl_i3908_p02t_bin', 'symbol': '6deploy11check_owner17h'},
    {'dir': 'ptoken', 'bin': 'hl_i3908_p02q_bin', 'symbol': '10pair_check5check17h'},
    {'dir': 'summarize', 'bin': 'hl_qa_bin', 'symbol': '9perp_meta9summarize17h'},
    {'dir': 'aname', 'bin': 'hl_i3908_p02w_bin', 'symbol': '16parse_asset_name17h'},
    {'dir': 'spot', 'bin': 'hl_qa_bin', 'symbol': '9spot_meta9summarize17h'},
    # three instances (JSON content, rmp content, rmp direct); the rmp content one is the largest
    {'dir': 'rareq', 'bin': 'hl_i3908_p02x_bin', 'symbol': '..RegisterAssetRequest2$GT$9serialize17h', 'pick': 'largest'},
    # one harness, two functions: builds with a key share the build directory
    {'dir': 'close', 'key': 'close-a', 'bin': 'hl_i3908_p02y_bin', 'symbol': '7removal13close_54ef2c017h'},
    {'dir': 'close', 'key': 'close-b', 'bin': 'hl_i3908_p02y_bin', 'symbol': '7removal13close_54ef7b017h'},
    {'dir': 'fee', 'key': 'fee-a', 'bin': 'hl_i3908_p02ab_bin', 'symbol': '3fee17fee_payer_54e46c017h'},
    {'dir': 'fee', 'key': 'fee-b', 'bin': 'hl_i3908_p02ab_bin', 'symbol': '3fee17fee_payer_54e50b017h'},
]
# Builds whose rebuilt extent equals the target extent: compared byte by byte with their relocation fields.
WITH_RELOCATIONS = ('close', 'ptoken')
MATCHED = ('ptoken',)
# Ordered call destinations of the matched function; all three are registered windows of the same library functions.
CALLEES = {'ptoken': [(0x47172c0, '4hash17h'), (0x3ec9fe0, '11insert_full17h'), (0x3902c90, '6remove17h')] * 2}
SPECS = json.loads((HERE / 'specs.json').read_text(encoding="utf-8"))


def sha(b):
    return hashlib.sha256(b).hexdigest()


def load_target():
    data = (ROOT / TARGET).read_bytes()
    if sha(data) != TARGET_SHA256:
        raise SystemExit('target SHA-256 mismatch')
    text = next(s for s in sections(data) if s['name'] == '.text')
    _, fdes, _ = fde_extents(data)
    ends = dict((f['start'], f['end']) for f in fdes if f['section'] == '.text')
    return data, text, ends


def norm(code, base):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.syntax = capstone.CS_OPT_SYNTAX_INTEL
    out = []
    for i in md.disasm(code, base):
        op = i.op_str
        if i.mnemonic.startswith('j') or i.mnemonic == 'call':
            op = re.sub(r'^0x[0-9a-f]+$', 'T', op)
        op = re.sub(r'rip \+ 0x[0-9a-f]+', 'rip+D', op)
        op = re.sub(r'0x[0-9a-f]{5,}', 'ADDR', op)
        out.append((i.mnemonic + ' ' + op).strip())
    return out


def symbol_body(binary, needle, pick=None):
    nm = subprocess.run(['nm', '-S', str(binary)], capture_output=True, text=True, check=True).stdout
    rows = [l.split() for l in nm.splitlines() if needle in l and len(l.split()) == 4]
    if pick == 'largest' and rows:
        rows = [max(rows, key=lambda r: int(r[1], 16))]
    if len(rows) != 1:
        raise SystemExit('symbol %s: %d matches' % (needle, len(rows)))
    addr, size = int(rows[0][0], 16), int(rows[0][1], 16)
    data = Path(binary).read_bytes()
    sec = next(s for s in sections(data) if s['name'] == '.text' and s['address'] <= addr < s['address'] + s['size'])
    at = sec['offset'] + addr - sec['address']
    return data[at:at + size], rows[0][3]


def relocations(binary, name, length):
    """Actual fields of one function from the .rela.text kept by the linker (--emit-relocs)."""
    from elftools.elf.elffile import ELFFile
    with open(binary, 'rb') as stream:
        elf = ELFFile(stream)
        syms = elf.get_section_by_name('.symtab')
        start = next(s['st_value'] for s in syms.iter_symbols() if s.name == name)
        rows = []
        for r in elf.get_section_by_name('.rela.text').iter_relocations():
            if start <= r['r_offset'] < start + length:
                ref = syms.get_symbol(r['r_info_sym'])
                rows.append({'offset': r['r_offset'] - start, 'kind': r['r_info_type'], 'addend': r['r_addend'],
                             'symbol': ref.name or elf.get_section(ref['st_shndx']).name})
    return sorted(rows, key=lambda r: r['offset'])


def std_remap():
    """A toolchain with rust-src writes its local library path into std panic Locations; map it to /rustc/<commit>."""
    root = subprocess.run(['rustc', '+1.95.0', '--print', 'sysroot'], capture_output=True, text=True, check=True).stdout.strip()
    vv = subprocess.run(['rustc', '+1.95.0', '-vV'], capture_output=True, text=True, check=True).stdout
    commit = next(l.split(': ', 1)[1] for l in vv.splitlines() if l.startswith('commit-hash'))
    return '--remap-path-prefix=%s/lib/rustlib/src/rust=/rustc/%s' % (root, commit)


def rebuild():
    work = Path(os.environ.get('TMPDIR') or tempfile.gettempdir()) / 'p02v-build'
    blobs, offset, records = {}, 0, []
    out = bytearray()

    def build(d):
        env = dict(os.environ, CARGO_TARGET_DIR=str(work / d), CARGO_INCREMENTAL='0')
        flags = [std_remap()]
        if d in WITH_RELOCATIONS:
            flags.append('-Clink-arg=-Wl,--emit-relocs')
        env['RUSTFLAGS'] = ' '.join(flags)
        subprocess.run(['cargo', '+1.95.0', 'build', '-j', '4', '--release', '--offline', '--locked'],
                       cwd=HERE / d, env=env, check=True)

    with ThreadPoolExecutor(4) as pool:
        list(pool.map(build, dict.fromkeys(b['dir'] for b in BUILDS)))
    for b in BUILDS:
        tgt = work / b['dir']
        body, name = symbol_body(tgt / 'release' / b['bin'], b['symbol'], b.get('pick'))
        print('built %s %s %d B sha256 %s' % (b['dir'], name, len(body), sha(body)))
        rel = relocations(tgt / 'release' / b['bin'], name, len(body)) if b['dir'] in WITH_RELOCATIONS else None
        blobs[b.get('key', b['dir'])] = (offset, body, name, rel)
        out += body
        offset += len(body)
    for s in SPECS['windows']:
        off, body, name, rel = blobs[s['build']]
        records.append({'start': s['start'], 'end': s['end'], 'build': s['build'], 'symbol': name,
                        'source_offset': off, 'source_length': len(body), 'source_body_sha256': sha(body)})
        if rel is not None:
            records[-1].update(start=int(s['start'], 16), end=int(s['end'], 16), relocations=rel)
    (HERE / 'bodies.bin').write_bytes(bytes(out))
    (HERE / 'records.json').write_text(json.dumps({'records': records}, indent=1) + '\n', encoding="utf-8")


def verify():
    data, text, ends = load_target()
    bodies = (HERE / 'bodies.bin').read_bytes()
    records = json.loads((HERE / 'records.json').read_text(encoding="utf-8"))['records']
    specs = dict((int(s['start'], 16), s) for s in SPECS['windows'])
    ok, matched = True, 0
    for r in records:
        same = 'relocations' in r
        start, end = (r['start'], r['end']) if same else (int(r['start'], 16), int(r['end'], 16))
        if ends.get(start) != end:
            print('FDE extent mismatch', hex(start)); ok = False
        at = text['offset'] + start - text['address']
        tgt = data[at:at + end - start]
        src = bodies[r['source_offset']:r['source_offset'] + r['source_length']]
        if sha(src) != r['source_body_sha256']:
            print('source digest mismatch', hex(start)); ok = False
        a, b = norm(tgt, start), norm(src, 0)
        diff = [l for l in difflib.unified_diff(a, b, n=0, lineterm='') if l[:1] in '+-' and l[:3] not in ('+++', '---')]
        print('%s %4d B target (%d insns) vs %4d B rebuild (%d insns): %d normalized diff lines, equal=%s  %s' % (
            hex(start), len(tgt), len(a), len(src), len(b), len(diff), tgt == src, specs[start]['label'][:70]))
        print('   target sha256 %s' % sha(tgt))
        if same:
            m = compare(src, tgt, r['relocations'])
            left = m['non_relocation_difference_offsets']
            print('   same extent, %s: %d/%d non-relocation bytes equal, differing offsets %s' % (
                'unmatched' if left else 'matched', m['equal_non_relocation_bytes'], m['non_relocation_bytes'], [hex(o) for o in left]))
            field = {o for x in r['relocations'] for o in range(x['offset'], x['offset'] + 4)}
            at = next(o for o in range(len(src)) if o not in field and o not in left)
            bad = bytearray(src); bad[at] ^= 1
            if at not in compare(bytes(bad), tgt, r['relocations'])['non_relocation_difference_offsets']:
                print('one-bit corruption not detected'); ok = False
            # Masked fields: each named symbol (or section symbol + addend) has one target address, and the reverse.
            dst = {}
            for x in r['relocations']:
                disp = int.from_bytes(tgt[x['offset']:x['offset'] + 4], 'little', signed=True)
                key = (x['symbol'], x['kind']) + ((x['addend'],) if x['symbol'].startswith('.') else ())
                dst.setdefault(key, set()).add(start + x['offset'] - x['addend'] + disp)
            flat = [d for v in dst.values() for d in v]
            if any(len(v) != 1 for v in dst.values()) or len(set(flat)) != len(flat):
                print('call/data destinations are not one-to-one'); ok = False
            if r['build'] in CALLEES:
                calls = [start + x['offset'] + 4 + int.from_bytes(tgt[x['offset']:x['offset'] + 4], 'little', signed=True)
                         for x in r['relocations']]
                expected = CALLEES[r['build']]
                if len(calls) != len(expected) or any(
                        c != a or n not in x['symbol'] for c, (a, n), x in zip(calls, expected, r['relocations'])):
                    print('callee identity differs'); ok = False
                print('   destinations: ' + ', '.join('%s %#x' % (n, a) for a, n in expected[:3]))
            if bool(left) == (r['build'] in MATCHED):
                print('match status differs from the registration'); ok = False
            matched += not left
        elif len(tgt) == len(src):
            print('equal extents registered as a mismatch'); ok = False
        if tgt == src:
            print('unexpected identity: register offset-aligned instead'); ok = False
    print('functions %d, %d extent-mismatch, %d same-extent unmatched, %d matched, checks passed: %s' % (
        len(records), sum('relocations' not in r for r in records), sum('relocations' in r for r in records) - matched, matched, ok))
    return 0 if ok else 1


if __name__ == '__main__':
    if '--rebuild' in sys.argv:
        rebuild()
    sys.exit(verify())
