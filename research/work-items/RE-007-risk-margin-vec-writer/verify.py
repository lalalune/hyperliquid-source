"""Node #115, risk: compare one Vec writer, including its two displaced calls."""
import io
import os
import tempfile
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PRIOR = Path('research/work-items/RE-007-i3916-risk-table-writer-cfg')
cfg = runpy.run_path(str(PRIOR / 'verify.py'))
from byte_progress import compare

tier = cfg['tier']
require, decode, sha = cfg['require'], cfg['decode'], cfg['sha']
START, SIZE = 0x38b60e0, 1263
# Targets differing from the lower copy. Keyed by the object RELA offset.
CHANGE = {111: 0x3921d90, 153: 0x458a390, 516: 0x41c6610,
          629: 0x4143450, 743: 0x3d51450, 1030: 0x646f278, 1221: 0x38fbf20,
          **{i: 0x43bd910 for i in (386, 936, 970, 1008, 1062, 1100, 1139, 1177)}}
MOVED = {827: 803, 858: 834}


def inputs():
    raw = Path('artifacts/node/115/hl-node').read_bytes()
    require(sha(raw) == tier['SHA'], 'node digest')
    elf = ELFFile(io.BytesIO(raw))
    records = tier['eh_frame_records'](raw)[1]
    fdes = {r['start']: r['end'] for r in records}
    lsda = {r['start']: r['lsda'] for r in records}

    def read(va, size):
        pos, = elf.address_offsets(va, size)
        return raw[pos:pos+size]

    def calls(va, size, dest):
        require(fdes[va] == va + size and dest in fdes, 'FDE')
        return [i.address for i in decode(read(va, size), va)
                if i.mnemonic == 'call' and i.operands[0].type == capstone.CS_OP_IMM
                and i.operands[0].imm == dest]

    for va, size, dest, sites in [
        (0x41c4830, 320, START, [0x41c4901]),
        (START, SIZE, 0x4143450, [0x38b6354]),
        (0x4143450, 844, 0x38b66d0, [0x4143518, 0x4143549, 0x414364d, 0x414367b]),
    ]:
        require(calls(va, size, dest) == sites, 'call edge')
        print(hex(va), size, '->', hex(dest), [(hex(s), read(s, 5).hex()) for s in sites])
    require(fdes[0x38b66d0] == 0x38b6982, 'tier extent')
    require(all(a in fdes for a in set(CHANGE.values()) - {0x646f278}), 'callee')
    reloc, = (r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
              if r['r_offset'] == 0x646f278)
    require((reloc['r_info_type'], reloc['r_info_sym'], reloc['r_addend']) ==
            (8, 0, 0x4449e9), 'Location pointer')
    require(read(0x4449e9, 90) == cfg['PATH'] and
            read(0x646f278, 24) == struct.pack('<QQII', 0, 90, 306, 46), 'Location')
    require((lsda[START], lsda[cfg['START']]) == (0x2cfe10, 0x233098), 'LSDA addresses')
    table = read(lsda[START], 44)
    require(table[:4].hex() == 'ffff0128' and table == read(0x233098, 44), 'LSDA range')
    return read(START, SIZE), table


def inspect(upper, lower, body, rels):
    require(len(body) == len(upper) == SIZE, 'length')
    # Reuse the verified lower CFG, never rewrite either input or mask a branch.
    cfg['compare'](body, rels, lower)
    insns = {i.address: i for i in decode(upper, 0)}
    fields, bindings, outside = [], [], set(range(SIZE))
    for pos, kind, add, symbol in rels:
        q = MOVED.get(pos, pos)
        dest = CHANGE.get(pos, cfg['FIELDS'][pos][0])
        shift = {2: 3, 4: 1, 9: 2}[kind]
        i = insns[q-shift]
        require(i.size == shift + 4 and i.bytes[:shift] == lower[q-shift:q], 'opcode')
        require(START + q + 4 + struct.unpack_from('<i', upper, q)[0] == dest, 'binding')
        outside.difference_update(range(q, q+4))
        bindings.append(dict(source=pos, target=q, destination=hex(dest),
                             symbol=symbol, kind=kind, addend=add))
        if pos == q:
            fields.append(dict(offset=pos, width=4, kind=kind, addend=add, symbol=symbol))
    require(all(upper[j] == lower[j] for j in outside), 'twin difference')
    result = compare(body, upper, fields)
    require(len(fields) == 24 and not result['relocation_qualified'], 'aligned mask')
    return dict(target_sha256=tier['SHA'], start=START, end=START+SIZE,
                target_body_sha256=sha(upper), source_body_sha256=sha(body),
                relocations=fields, bindings=bindings, comparison=result)



def cfi(path, start):
    # Read only the selected interval. Reject an ambiguous object range.
    text = subprocess.check_output(['readelf', '-wF', path], text=True)
    key = f' pc={start:016x}..{start+SIZE:016x}'
    require(text.count(key) == 1, 'ambiguous CFI')
    lines = text.split(key)[1].strip().split('\n\n')[0].splitlines()
    rows = [[int(loc, 16)-start, *rest] for loc, *rest in map(str.split, lines[1:])]
    require(len(rows) == 16, 'row count')
    print('CFI', hex(start), lines[0].split(), rows)
    return rows


def unwind(symbol, body, target_lsda):
    # An additional build retains the object long enough to inspect EH sections.
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        out = Path(tmp).resolve()
        env = dict(os.environ, CARGO_HOME=str(out/'home'), CARGO_TARGET_DIR=str(out/'target'),
                   CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='2', RUSTFLAGS=cfg['FLAGS'])
        env.pop('CARGO_ENCODED_RUSTFLAGS', None)
        result = subprocess.run(cfg['CMD'], cwd=tier['CRATE'], env=env, capture_output=True)
        require(result.returncode == 0, result.stderr)
        matches = []
        for path in (out/'target/release/deps').glob('risk_margin_table_serde-*.rcgu.o'):
            data = path.read_bytes()
            if not data.startswith(b'\x7fELF'):
                continue
            elf = ELFFile(io.BytesIO(data))
            section = elf.get_section_by_name('.text.' + symbol)
            if section is not None:
                require(section.data() == body, 'EH object body')
                table = elf.get_section_by_name('.gcc_except_table.' + symbol)
                matches.append((path, table.data()))
        (path, table), = matches
        require(table == target_lsda, 'LSDA')
        print('identical object and target LSDA', table.hex())
        source = cfi(path, 0)
    target = cfi('artifacts/node/115/hl-node', START)
    require([r[1:] for r in source] == [r[1:] for r in target], 'CFI rules')
    print('CFI PC differences', [s[0]-t[0] for s, t in zip(source, target)])


def main():
    print('RE-007 risk', hex(START), tier['SHA'], capstone.__version__, elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    print(cfg['FLAGS'], *cfg['CMD'])
    (upper, table), lower = inputs(), cfg['target']()
    built = cfg['build']()
    require(built == cfg['build'](), 'two clean builds')
    symbol, body, rels = built
    print('repeated build identical', symbol)
    unwind(symbol, body, table)
    record = inspect(upper, lower, body, rels)
    print('target', sha(upper), upper.hex())
    print('object', sha(body))
    print(record['comparison'])
    for row in record['bindings']:
        print(row['source'], row['target'], row['destination'])
        tier['reject']('binding', inspect, tier['flip'](upper, row['target']), lower, body, rels)
    for pos in (653, 792, 863, 882):
        tier['reject']('twin difference', inspect, tier['flip'](upper, pos), lower, body, rels)
    tier['reject']('length', inspect, upper[:-1], lower, body, rels)
    print('Rejected 26 destination flips, three branch flips, changed error copy and truncation')
    for name, data in [('writer.bin', body), ('records.json', (json.dumps(record, indent=2, sort_keys=True)+'\n').encode())]:
        path = HERE / name
        if sys.argv[1:] == ['--write']:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
        print(name, sha(data))


if __name__ == '__main__':
    main()
