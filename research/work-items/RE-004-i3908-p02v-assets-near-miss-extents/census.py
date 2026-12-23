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
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/byte_progress.py').is_file())
REL = HERE.relative_to(ROOT).as_posix()
TARGET = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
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
]
SPECS = json.loads((HERE / 'specs.json').read_text())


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


def rebuild():
    work = Path(os.environ.get('TMPDIR') or tempfile.gettempdir()) / 'p02v-build'
    blobs, offset, records = {}, 0, []
    out = bytearray()
    for b in BUILDS:
        tgt = work / b['dir']
        env = dict(os.environ, CARGO_TARGET_DIR=str(tgt), CARGO_INCREMENTAL='0')
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked'],
                       cwd=HERE / b['dir'], env=env, check=True)
        body, name = symbol_body(tgt / 'release' / b['bin'], b['symbol'], b.get('pick'))
        print('built %s %s %d B sha256 %s' % (b['dir'], name, len(body), sha(body)))
        blobs[b.get('key', b['dir'])] = (offset, body, name)
        out += body
        offset += len(body)
    for s in SPECS['windows']:
        off, body, name = blobs[s['build']]
        records.append({'start': s['start'], 'end': s['end'], 'build': s['build'], 'symbol': name,
                        'source_offset': off, 'source_length': len(body), 'source_body_sha256': sha(body)})
    (HERE / 'bodies.bin').write_bytes(bytes(out))
    (HERE / 'records.json').write_text(json.dumps({'records': records}, indent=1) + '\n')


def verify():
    data, text, ends = load_target()
    bodies = (HERE / 'bodies.bin').read_bytes()
    records = json.loads((HERE / 'records.json').read_text())['records']
    specs = dict((int(s['start'], 16), s) for s in SPECS['windows'])
    ok = True
    for r in records:
        start, end = int(r['start'], 16), int(r['end'], 16)
        if ends.get(start) != end:
            print('FDE extent mismatch', r['start']); ok = False
        at = text['offset'] + start - text['address']
        tgt = data[at:at + end - start]
        src = bodies[r['source_offset']:r['source_offset'] + r['source_length']]
        if sha(src) != r['source_body_sha256']:
            print('source digest mismatch', r['start']); ok = False
        a, b = norm(tgt, start), norm(src, 0)
        diff = [l for l in difflib.unified_diff(a, b, n=0, lineterm='') if l[:1] in '+-' and l[:3] not in ('+++', '---')]
        print('%s %4d B target (%d insns) vs %4d B rebuild (%d insns): %d normalized diff lines, equal=%s  %s' % (
            r['start'], len(tgt), len(a), len(src), len(b), len(diff), tgt == src, specs[start]['label'][:70]))
        print('   target sha256 %s' % sha(tgt))
        if tgt == src:
            print('unexpected identity: register offset-aligned instead'); ok = False
    print('functions %d, all extent-mismatch: %s' % (len(records), ok))
    return 0 if ok else 1


if __name__ == '__main__':
    if '--rebuild' in sys.argv:
        rebuild()
    sys.exit(verify())
