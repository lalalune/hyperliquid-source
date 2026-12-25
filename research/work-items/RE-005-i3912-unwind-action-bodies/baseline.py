"""Optional audit against the original tree. The regular #115 replay needs no registry."""
from collections import defaultdict
import csv
import json
from pathlib import Path
import struct
import subprocess

from compare import BASE, HERE, NODE, digest, read, require, scope, switches, target, unpack, uw


def audit(root):
    def git(*args):
        return subprocess.check_output(['git', '-C', root, *args], text=True).strip()

    require(git('rev-parse', 'HEAD') == BASE, 'use a checkout at ' + BASE)
    # Compare every selected row and field below. Unrelated packet changes
    # at the base revision have no bearing on this bounded historical set.
    bulk = root / 'research/work-items/RE-002-node115-unwind-comparison/results.tsv'
    with bulk.open() as src:
        previous = {int(row['start'], 16): row['result'] for row in csv.DictReader(src, delimiter='\t')}
    plan = scope()
    registered = {a for a, r in plan.items() if not r['extra']}
    covered = set()
    pointers = defaultdict(list)
    index = json.loads((root / 'research/byte-windows.json').read_bytes())
    require(index['targets']['node115']['sha256'] == NODE, 'target')
    for path in [None, *index['shards']]:
        if path is None:
            rows = index['windows']
        else:
            data = (root / path).read_bytes()
            if b'action-wire' not in data:
                continue
            rows = json.loads(data)['windows']
        for r in rows:
            if r['component'] != 'action-wire' or r.get('dependency'):
                continue
            a = r['start']
            require(a not in covered and a in registered and r['target'] == 'node115', 'start')
            covered.add(a)
            frozen = plan[a]
            src = r['source']
            old = r.get('prior_candidate', {}).get('source', {}).get('body_sha256', '-')
            require(frozen['registry_id'] == r['id'] and frozen['n'] == r['end']-a and frozen['target_sha256'] == r['target_body_sha256']
                    and frozen['source_sha256'] == src['body_sha256'] and frozen['prior_sha256'] == old
                    and int(frozen['offset']) == src['offset']
                    and f"research/work-items/{frozen['packet']}/{frozen['file']}" == src['path']
                    and frozen['baseline'] == previous.get(a, '-'), f'baseline row at {a:x}')
            if r.get('relocations'):
                ref = r['relocations']
                pointers[ref['path']].append((a, ref['pointer']))
    require(covered == registered, 'missing registrations')
    fields = {}
    for path, pending in pointers.items():
        obj = json.loads((root / path).read_bytes())
        for a, pointer in pending:
            block = obj
            for k in pointer:
                block = block[k]
            if block:
                fields[f'{a:x}'] = sorted([v['offset'], v.get('kind', v.get('type'))] for v in block)
        del obj
    require(fields == unpack((HERE / 'fields.bin').read_bytes()), 'historical code RELAs')
    for a, row in plan.items():
        if not row['extra']:
            continue
        folder = root / 'research/work-items' / row['packet']
        evidence = json.loads((folder / 'records.json').read_bytes())
        record, = (r for r in evidence['records'] if r['start'] == a)
        off = record['source_offset']
        code = bytes.fromhex((folder / 'rebuilt.hex').read_text())[off:off+row['n']]
        require(evidence['target_sha256'] == NODE and record['end'] == a + row['n']
                and record['target_body_sha256'] == row['target_sha256']
                and digest(code) == row['source_sha256'] == record['source_body_sha256'],
                'extra dispatcher reference')
    print(len(covered), 'first-party starts,', sum(map(len, fields.values())), 'historical fields')


def tables():
    """Rediscover candidate switch bases from within those bodies, without the witness list."""
    from iced_x86 import Decoder, Mnemonic
    t, plan = uw.load_target(), scope()
    target(t, plan)
    const = t.secs['.rodata']
    start, length = const['address'], const['size']
    found = {}
    for a, row in plan.items():
        if row['extra']:
            continue
        code = list(Decoder(64, row['code'], ip=a))
        ips = {i.ip for i in code}
        for i in code:
            if i.mnemonic != Mnemonic.LEA or not i.is_ip_rel_memory_operand:
                continue
            p = i.ip_rel_memory_address
            if not start <= p <= start+length-368:
                continue
            words = struct.unpack('<92i', read(t, '.rodata', p, 368))
            if all(p+x in ips for x in words):
                # 114- and 243-entry tables share this prefix. Five consecutive
                # Action tables happen to decode word 93 into the previous FDE.
                # The actual 92-entry size is checked on the ELF object in compare.py.
                if p+376 <= start+length:
                    following = struct.unpack('<2i', read(t, '.rodata', p+368, 8))
                    if all(p+x in ips for x in following):
                        continue
                require(a not in found, 'duplicate 92-word table')
                found[a] = p, len(set(words))
    require(switches() == found, '92-entry tables')
    print(len(found), 'registered direct table references')


if __name__ == '__main__':
    import sys
    audit(Path(sys.argv[1]))
    tables()
