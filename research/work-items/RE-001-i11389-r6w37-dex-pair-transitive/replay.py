#!/usr/bin/env python3
"""Offline #115 pair-serializer call identity evidence. MIT. No target execution."""
import hashlib
import io
import json
import struct
import sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, unique_object
from fde_extents import fde_extents
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
STARTS = (0x4154e10, 0x41c02e0, 0x3d50f20, 0x41d4150)
EXPECTED = {0x4154e10: [(348, 0x41c02e0), (502, 0x41c02e0)],
            0x41c02e0: [(297, 0x3d50f20), (320, 0x41d4150)]}
sha = lambda b: hashlib.sha256(b).hexdigest()
def require(ok, msg):
    if not ok:
        raise ValueError(msg)
def reject(fn):
    try:
        fn()
    except (ValueError, AssertionError):
        return 1
    raise AssertionError('negative control accepted')
ARCHIVE = '2110fe4b3dfb07a90a209d6be9f29a012ac9910489cc042602a4cb0342440a56'
INDEX = 'research/byte-windows.json'
SEED = 'research/work-items/RE-007-node115-dex-registry-identity-batch-8/records.json'
# The original script reached write_sint's source directly and did not
# open this additional comparison because its relocation pointer is null.
LINK = 'research/work-items/RE-002-node115-rmp-encode-link/linked-comparison.json'
LINK_SHA = '3b38eac43e897ec8c3096c84a58072212ca80c09ce98cb1ea32447f920db4897'


def archived():
    raw = (HERE / 'observations.json').read_bytes()
    require(sha(raw) == ARCHIVE, 'frozen packet changed')
    saved = json.loads(raw, object_pairs_hook=unique_object)
    require((json.dumps(saved, indent=2) + '\n').encode() == raw, 'archive serialization')
    require(saved['target'] == TARGET and saved['snapshot'] == 'b659f4b9efc79b7f76fd80ae79360d08b696bdea',
            'wrong historical snapshot')
    return saved


def registry_file(path):
    return path == INDEX or path.startswith('research/byte-windows/')


def select(windows, frozen, pins, expected):
    chosen = []
    for row_pin in frozen:
        lo, hi = row_pin['start'], row_pin['end']
        hits = [row for row in windows if row.get('target') == 'node115'
                and row['start'] < hi and lo < row['end']]
        require(len(hits) == 1 and hits[0] == row_pin, 'missing, overlapping or changed dependency')
        row = hits[0]
        require(sum(w['id'] == row['id'] for w in windows) == 1, 'duplicate dependency id')
        chosen.append(row)
    paths = {SEED}
    for row in chosen:
        paths.update([row['source']['path'], row['evidence']])
        if row['relocations']:
            paths.add(row['relocations']['path'])
    require(all(p in pins and pins[p] == expected[p] for p in paths), 'source or evidence pin drift')
    return chosen


def registry_controls(frozen, pins, expected):
    count = 0
    for i, row in enumerate(frozen):
        def changed(replacement):
            return frozen[:i] + [replacement] + frozen[i+1:]
        def fail(rows, table=pins):
            return reject(lambda: select(rows, frozen, table, expected))
        count += fail(frozen[:i] + frozen[i+1:])
        count += fail(frozen + [dict(row, id='interior', start=row['start']+1)])
        count += fail(frozen + [dict(row, start=1, end=2)])
        count += fail(changed(dict(row, target_body_sha256='0'*64)))
        count += fail(changed(dict(row, source=dict(row['source'], offset=row['source']['offset']+1))))
        count += fail(changed(dict(row, relocations={'path':row['evidence'], 'pointer':['other']})))
        for path in (row['source']['path'], row['evidence']):
            count += fail(frozen, {**pins, path: '0'*64})
    count += reject(lambda: select(frozen, frozen, {**pins, SEED: '0'*64}, expected))
    require(count == 33, 'registry controls')
    return count



def main():
    require(sys.argv[1:] in ([], ['--write']), 'arguments')
    saved = archived()
    frozen = [r['registry'] for r in saved['records']]
    expected = {**saved['input_sha256'], LINK: LINK_SHA}
    inputs = {}
    def read(path):
        name = (ROOT / path).resolve()
        require(name.is_relative_to(ROOT) and name.is_file(), 'input outside repository')
        data = name.read_bytes()
        digest = sha(data)
        require(inputs.setdefault(path, digest) == digest, 'input changed during replay')
        if not registry_file(path):
            require(expected.get(path) == digest, 'dependency input changed: ' + path)
        return data
    def doc(path):
        return json.loads(read(path), object_pairs_hook=unique_object)
    def rels(row):
        rr = row.get('relocations') or []
        if isinstance(rr, dict):
            data = doc(rr['path'])
            for key in rr['pointer']:
                data = data[key]
            rr = data
        return [dict(offset=r['offset'], width=r.get('width', 4), kind=r.get('kind', r.get('type')), addend=r.get('addend', 0)) for r in rr]
    reg = doc(INDEX)
    require(reg['schema_version'] == 1 and reg['targets']['node115'] ==
            dict(path='artifacts/node/115/hl-node', sha256=TARGET), 'registry target')
    shards = reg.get('shards', [])
    require(len(shards) == len(set(shards)), 'duplicate shards')
    windows = list(reg.get('windows', []))
    for p in shards:
        require(p.startswith('research/byte-windows/') and '..' not in Path(p).parts, 'shard path')
        shard = doc(p)
        require(shard['schema_version'] == 1 and isinstance(shard['windows'], list), 'shard schema')
        windows.extend(shard['windows'])
    pins = reg['evidence_sha256']
    current = select(windows, frozen, pins, expected)
    reg_controls = registry_controls(frozen, pins, expected)
    # The raw-equal integer encoder has a separate evidence file but no
    # relocation pointer. Authenticate that evidence independently as well.
    linked = doc(LINK)
    signed, = [row for row in current if row['start'] == 0x3d50f20]
    selected, = [row for row in linked['records'] if row['id'] == signed['id']]
    source = signed['source']
    require(signed['evidence'] == LINK and linked['target_sha256'] == TARGET
            and (selected['sha256'], selected['offset'], selected['length']) ==
                (source['body_sha256'], source['offset'], source['length']), 'raw encoder owner')
    image = read('artifacts/node/115/hl-node')
    require(sha(image) == TARGET, 'wrong target digest')
    elf = ELFFile(io.BytesIO(image))
    text = elf.get_section_by_name('.text')
    base, size, offset = (text[k] for k in ('sh_addr', 'sh_size', 'sh_offset'))
    _, fdes, _ = fde_extents(image)
    bounds = {(f['start'], f['end']) for f in fdes if f['section'] == '.text'}
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    def compare_selection(windows):
        controls = 0
        records = []
        for va in STARTS:
            matches = [w for w in windows if w.get('target') == 'node115' and w['start'] == va]
            require(len(matches) == 1, 'ambiguous registry selection')
            row = matches[0]
            end = row['end']; length = end - va
            require((va, end) in bounds and base <= va < end <= base + size, 'invalid exact FDE')
            body = image[offset + va - base:offset + end - base]
            src = row['source']
            compiled = read(src['path'])[src['offset']:src['offset'] + length]
            require(len(compiled) == length == src['length'], 'source extent mismatch')
            require(sha(body) == row['target_body_sha256'], 'target body hash')
            require(sha(compiled) == src['body_sha256'], 'compiler body hash')
            rr = rels(row)
            result = compare(compiled, body, rr)
            require(result['relocation_qualified'], 'compiler comparison failed')
            insns = list(md.disasm(body, va))
            require(sum(i.size for i in insns) == length, 'incomplete disassembly')
            starts = {i.address: i for i in insns}
            def check_edges(data):
                require(len(data) == length, 'truncated body')
                for field, dest in EXPECTED.get(va, []):
                    require(data[field - 1] == 0xe8, 'call opcode changed')
                    require(va + field + 4 + struct.unpack_from('<i', data, field)[0] == dest, 'call target changed')
            check_edges(body)
            for field, dest in EXPECTED.get(va, []):
                instruction = starts.get(va + field - 1)
                require(instruction is not None and instruction.mnemonic == 'call' and instruction.size == 5, 'not an instruction-aligned direct call')
                require(any(r['offset'] == field and r['width'] == 4 and r['kind'] == 4 and r['addend'] == -4 for r in rr), 'not an original PLT32 mask')
                bad = bytearray(body); bad[field] ^= 1
                require(compare(compiled, bytes(bad), rr)['relocation_qualified'], 'mask should hide call corruption')
                controls += reject(lambda: check_edges(bad))
                bad = bytearray(body); bad[field - 1] ^= 1
                controls += reject(lambda: check_edges(bad))
            controls += reject(lambda: require((va + 1, end) in bounds, 'shifted start'))
            controls += reject(lambda: require((va, end - 1) in bounds, 'shortened end'))
            for pos in (0, length - 1):
                bad = bytearray(body); bad[pos] ^= 1
                # The final byte may be a masked relocation; authenticate full raw body too.
                controls += reject(lambda: require(sha(bad) == row['target_body_sha256'], 'raw body corruption'))
            bad = bytearray(body); bad[0] ^= 1
            controls += reject(lambda: require(compare(compiled, bytes(bad), rr)['relocation_qualified'], 'opcode corruption'))
            controls += reject(lambda: check_edges(body[:-1]))
            records.append(dict(registry=row, source_hex=compiled.hex(), target_hex=body.hex(),
                                file_offset=offset + va - base, comparison=result,
                                checked_edges=[dict(offset=f, destination=d) for f,d in EXPECTED.get(va, [])],
                                disassembly=[dict(va=i.address, bytes=i.bytes.hex(), mnemonic=i.mnemonic, operands=i.op_str) for i in insns]))
        seeds = doc('research/work-items/RE-007-node115-dex-registry-identity-batch-8/records.json')
        seed = next(r for r in (seeds['records'] if isinstance(seeds, dict) else seeds) if r['start'] == 0x5316400)
        require(seed['source_body_sha256'] == records[1]['registry']['source']['body_sha256'], 'pair compiler provenance mismatch')
        for field, _ in EXPECTED[0x41c02e0]:
            require(any(r['offset'] == field and r['type'] == 4 for r in seed['relocations']), 'seed field mismatch')
        return dict(seed=seed, records=records, controls_rejected=controls)

    historical = compare_selection(frozen)
    live = compare_selection(current)
    for result in (historical, live):
        require(result == {key: saved[key] for key in result}, 'registry replay result drift')
    for p in ('tools/byte_progress.py', 'tools/fde_extents.py', 'tools/elf_index.py'):
        read(p)
    require({p: v for p, v in inputs.items() if not registry_file(p)} ==
            {p: v for p, v in expected.items() if not registry_file(p)}, 'changed dependency set')
    changes = sorted(p for p in set(inputs) | set(expected) if inputs.get(p) != expected.get(p))
    require(all(registry_file(p) for p in changes), 'non-registry drift')
    summary = dict(target=TARGET, complete_bodies=len(live['records']), checked_call_edges=4,
                   controls_rejected=live['controls_rejected'],
                   raw_equal=[r['comparison']['raw_equal'] for r in live['records']])
    require(json.dumps(summary)+'\n' == (HERE / 'replay.log').read_text(encoding="utf-8"), 'original summary')
    if '--write' in sys.argv:
        out = ROOT / 'work' / 'dex-pair-transitive'
        out.mkdir(parents=True, exist_ok=True)
        fresh = dict(target=TARGET, previous_report=ARCHIVE, input_sha256=inputs,
                     changed_registry_files=changes, registry_controls=reg_controls, **live)
        (out / 'observations.json').write_text(json.dumps(fresh, indent=2)+'\n', encoding="utf-8")
    print(json.dumps(summary))
    print(f'Historical and current rows agree. Rejected {reg_controls} registry changes. '
          f'Observed {len(changes)} registry container changes.')
if __name__ == '__main__':
    main()
