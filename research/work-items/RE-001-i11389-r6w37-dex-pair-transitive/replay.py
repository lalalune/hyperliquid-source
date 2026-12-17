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
from byte_progress import compare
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
def main():
    inputs = {}
    def read(path):
        data = (ROOT / path).read_bytes()
        inputs[path] = sha(data)
        return data
    def doc(path):
        return json.loads(read(path))
    def rels(row):
        rr = row.get('relocations') or []
        if isinstance(rr, dict):
            data = doc(rr['path'])
            for key in rr['pointer']:
                data = data[key]
            rr = data
        return [dict(offset=r['offset'], width=r.get('width', 4), kind=r.get('kind', r.get('type')), addend=r.get('addend', 0)) for r in rr]
    reg = doc('research/byte-windows.json')
    windows = list(reg.get('windows', []))
    for p in reg.get('shards', []):
        windows.extend(doc(p)['windows'])
    image = read('artifacts/node/115/hl-node')
    require(sha(image) == TARGET, 'wrong target digest')
    elf = ELFFile(io.BytesIO(image))
    text = elf.get_section_by_name('.text')
    base, size, offset = (text[k] for k in ('sh_addr', 'sh_size', 'sh_offset'))
    _, fdes, _ = fde_extents(image)
    bounds = {(f['start'], f['end']) for f in fdes if f['section'] == '.text'}
    md = Cs(CS_ARCH_X86, CS_MODE_64)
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
    for p in ('tools/byte_progress.py', 'tools/fde_extents.py', 'tools/elf_index.py'):
        read(p)
    output = dict(target=TARGET, snapshot='b659f4b9efc79b7f76fd80ae79360d08b696bdea',
                  input_sha256=inputs, seed=seed, records=records, controls_rejected=controls)
    rendered = json.dumps(output, indent=2) + '\n'
    if '--write' in sys.argv:
        (HERE / 'observations.json').write_text(rendered)
    else:
        require((HERE / 'observations.json').read_text() == rendered, 'evidence or input drift')
    print(json.dumps(dict(target=TARGET, complete_bodies=len(records), checked_call_edges=4,
                         controls_rejected=controls, raw_equal=[r['comparison']['raw_equal'] for r in records])))
if __name__ == '__main__':
    main()
