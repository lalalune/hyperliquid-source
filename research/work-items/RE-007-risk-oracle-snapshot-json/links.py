"""Verify existing #115 comparisons and follow the price rows and timestamp."""
import io
import json
from pathlib import Path
import runpy

import capstone
from elftools.elf.elffile import ELFFile

probe = runpy.run_path(str(Path(__file__).with_name('verify.py')))
tier, require, NODE, sha, decode = (probe[k] for k in ('tier', 'require', 'NODE', 'sha', 'decode'))
SHARDS = {
    'dep-vendored-crates-01': [0x1e3e040, 0x26f99a0],
    'dep-vendored-crates-06': [0x1e36a00],
    'dep-rust-alloc-01': [0x455d100],
    'alt-trading-state-json-w2': [0x2683370, 0x1e400d0],
    'fp-assets': [0x1eb9d50],
}
EDGES = [
    (0x1e2aa20, 0x1e3e040, [0x1e2ac88]),
    (0x1e3e040, 0x26f99a0, [0x1e3e113]),
    (0x1f41c00, 0x1e36a00, [0x1f41e4b, 0x1f41f2a]),
    (0x1e36a00, 0x2683370, [0x1e36ac1]),
    (0x2683370, 0x1e400d0, [0x2683444]),
    (0x1e400d0, 0x1eb9d50, [0x1e401b7, 0x1e4020b, 0x1e4025f]),
]


def check_calls(start, body, dest, sites):
    actual = [i.address for i in decode(body, start)
              if i.mnemonic == 'call' and i.operands[0].type == capstone.CS_OP_IMM
              and i.operands[0].imm == dest]
    require(actual == sites, 'edge')


def main():
    data = NODE.read_bytes()
    require(sha(data) == tier['SHA'], 'digest')
    print('RE-007 #3916 node #115', tier['SHA'])
    elf = ELFFile(io.BytesIO(data))
    ends = {r['start']: r['end'] for r in tier['eh_frame_records'](data)[1]}

    def body(start):
        n = ends[start]-start
        offset, = elf.address_offsets(start, n)
        return data[offset:offset+n]

    for shard, addresses in SHARDS.items():
        windows = json.loads(Path('research/byte-windows', shard+'.json').read_bytes())['windows']
        for addr in addresses:
            w, = (x for x in windows if x['start'] == addr and x['target'] == 'node115')
            target = body(addr)
            require(w['end'] == ends[addr] and sha(target) == w['target_body_sha256'], 'FDE')
            s = w['source']
            b = Path(s['path']).read_bytes()[s['offset']:s['offset']+s['length']]
            require(len(b) == len(target) and sha(b) == s['body_sha256'], 'compiled bytes')
            mask = set()
            if rel := w.get('relocations'):
                rows = json.loads(Path(rel['path']).read_bytes())
                for key in rel['pointer']:
                    rows = rows[key]
                for r in rows:
                    i = r['offset']
                    require(0 <= i <= len(b)-4 and r.get('width', 4) == 4 and
                            r.get('kind', r.get('type')) in (2, 4, 9) and r['addend'] == -4, 'field')
                    mask.update(range(i, i+4))
                require(len(mask) == 4*len(rows), 'overlap')
            diff = {i for i, (x, y) in enumerate(zip(b, target)) if x != y}
            require(diff <= mask, 'mismatch')
            print(hex(addr), w['id'], len(b), 'raw', len(b)-len(diff),
                  'unmasked', len(b)-len(mask), sha(b))
    for start, dest, sites in EDGES:
        b = body(start)
        check_calls(start, b, dest, sites)
        for site in sites:
            i = site-start
            require(b[i] == 0xe8, 'direct call')
            print(hex(start), hex(site), b[i:i+5].hex(), hex(dest))
            tier['reject']('edge', check_calls, start, tier['flip'](b, i+1), dest, sites)
    print('Rejected nine retargeted calls. No helper registrations.')


if __name__ == '__main__':
    main()
