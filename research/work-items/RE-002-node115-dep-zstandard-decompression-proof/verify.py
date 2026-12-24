"""RE-002 #3929. Predict legacy HUF dispatch from archive sections and a compressor peer."""
import csv
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
from collections import Counter

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ARCHIVE = 'f6cd47bcac27b3d0833ce7e07ad65aad29ce7a274d8ab8d94f9f1aee91736b29'
REPORT = 'e4914876a7f3f917cfc95a298152b49f6d18ab8d0fac8705fe90f535921eb435'
HERE = Path(__file__).resolve().parent
RELA = struct.Struct('<QQq')


def require(ok, what):
    if not ok:
        raise ValueError(what)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def one(xs):
    x, = xs
    return x


def section(elf, name):
    return elf.get_section_by_name(name)


def fixups(obj, name):
    rel = section(obj, '.rela' + name)
    symbols = obj.get_section(rel['sh_link'])
    for r in rel.iter_relocations():
        sym = symbols.get_symbol(r['r_info_sym'])
        label = sym.name or obj.get_section(sym['st_shndx']).name
        yield r['r_offset'], r['r_info_type'], label, r['r_addend']


def choices(data, count):
    # One representative per (Q, D256), with 2 <= src < dst.
    totals = Counter()
    transitions = []
    ties = 0
    for q, row in enumerate(struct.iter_unpack('<6I', data)):
        last = None
        for d in range(513):
            dst = max(256*d, 128)
            src = max(2, (q*dst+15)//16)
            require(src < dst and 16*src//dst == q, 'ratio')
            costs = [row[2*i] + row[2*i+1]*d for i in range(count)]
            costs[1] += costs[1] >> 4
            if count == 3:
                costs[2] += costs[2] >> 3
            require(max(costs) < 2**32, 'u32')
            best = costs.index(min(costs))
            ties += costs.count(costs[best]) > 1
            totals[best] += 1
            if best != last:
                transitions.append(f'{q}/{d}={best}')
                last = best
    print('Q/D256=slot', *transitions)
    print('cells', sorted(totals.items()), 'minimum ties', ties)


def check_vector(data, expected):
    require(list(RELA.iter_unpack(data)) == expected, 'decoder vector')


def main(archive):
    require(sha(archive.read_bytes()) == ARCHIVE, 'archive')
    print('RE-002 #3929 node #115', TARGET, 'archive', ARCHIVE)
    members = subprocess.check_output(['ar', 't', archive], text=True).splitlines()
    report = (HERE.parent/'RE-002-node115-zstd-source-link/linked-comparison.json').read_bytes()
    require(sha(report) == REPORT, 'source link')
    records = json.loads(report)['records']
    catalogue = {x['start']: x for x in json.loads(
        Path('research/catalogue/byte-coverage.json').read_bytes())['windows']
        if x['raw_equal'] and x['target'] == 'node115'}
    with open('work/index/node-115-fde.tsv') as f:
        frames = {int(r['start_va'], 16): int(r['fde_va'], 16)
                  for r in csv.DictReader(f, delimiter='\t')}
    node = Path('artifacts/node/115/hl-node').read_bytes()
    require(sha(node) == TARGET, 'ELF')
    elf = ELFFile(io.BytesIO(node))

    def read(name, va, size):
        s = section(elf, name)
        pos = va - s['sh_addr']
        require(0 <= pos <= s['sh_size'] - size, name)
        off = s['sh_offset'] + pos
        return node[off:off+size]

    dyn = section(elf, '.rela.dyn')
    rels = list(RELA.iter_unpack(dyn.data()))
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    expected = []
    for v in [0, 2, 3, 4, 5, 6]:
        unit = f'zstd_v0{v}.o' if v else 'zstd_opt.o'
        member = one(m for m in members if m.endswith('-'+unit))
        obj = ELFFile(io.BytesIO(subprocess.check_output(['ar', 'p', archive, member])))

        def bind(symbol):
            rec = one(r for r in records if any(
                b['unit'] == unit and b['symbol'] == symbol for b in r['builds']))
            start, end = rec['start'], rec['end']
            raw = section(obj, '.text.' + symbol).data()
            linked = read('.text', start, end-start)
            cat = catalogue[start]
            require(len(raw) == len(linked) and sha(raw) == rec['unlinked_sha256']
                    and sha(linked) == rec['sha256'] == cat['target_body_sha256']
                    and cat['end'] == end, symbol)
            fde = frames[start]
            delta, size = struct.unpack('<iI', read('.eh_frame', fde+8, 8))
            require(fde == rec['fde'] and fde+8+delta == start and size == len(raw), 'FDE')
            return start, raw, linked

        prefix = '.data.rel.ro.local.' + ('decompress.' if v else 'getAllMatchesFns.')
        table = one(s for s in obj.iter_sections() if s.name.startswith(prefix))
        fixes = list(fixups(obj, table.name))
        slots = []
        for offset, kind, label, addend in fixes:
            require((offset, kind, addend) == (8*len(slots), 1, 0), 'R_X86_64_64')
            addr, _, _ = bind(label.removeprefix('.text.'))
            slots.append(addr)
        if not v:
            require(len(slots) == 12 and table.data() == bytes(96), 'compressor')
            i = one(i for i, (a, _, _) in enumerate(rels)
                    if rels[i:i+12] == [(a+j*8, 8, x) for j, x in enumerate(slots)])
            cursor = rels[i][0] + 96
            first = i + 12
            print('peer', table.name, hex(rels[i][0]), '12 entries')
            continue

        cursor = (cursor + table['sh_addralign']-1) & -table['sh_addralign']
        require(len(slots) == (3 if v == 2 else 2) and
                table.data() == bytes(24) == read('.data.rel.ro', cursor, 24), 'table')
        expected.extend((cursor+j*8, 8, x) for j, x in enumerate(slots))
        print(unit, table.name, hex(cursor), 'R_X86_64_64 +0',
              *[f'{f[0]}:{f[2]}={a:#x}' for f, a in zip(fixes, slots)])
        caller = one(s.name for s in obj.iter_sections() if s.name.startswith('.rela.text.')
                     and any(f[2] == table.name for f in fixups(obj, s.name[5:])))
        name = caller[5:]
        start, raw, linked = bind(name[6:])
        instructions = list(md.disasm(linked, start))
        require(sum(x.size for x in instructions) == len(raw), 'decode')
        print(name, hex(start), 'bytes', len(raw), 'object differences',
              sum(a != b for a, b in zip(raw, linked)), 'FDE', hex(frames[start]))
        timing = section(obj, '.rodata.algoTime').data()
        require(len(timing) == 384, 'timing')
        fields = list(fixups(obj, name))
        covered = {i for off, kind, _, _ in fields if kind in (2, 4)
                   for i in range(off, off+4)}
        require(all(a == b or i in covered for i, (a, b) in
                    enumerate(zip(raw, linked))), 'unexplained caller difference')
        targets = {table.name: cursor}
        if v == 2:
            targets[fixes[2][2]] = slots[2]
        for off, kind, label, add in fields:
            if label not in targets and label != '.rodata.algoTime':
                continue
            require((kind, add) == (2, -4), 'PC32')
            ins = one(x for x in instructions if x.address+x.disp_offset == start+off
                      and x.mnemonic == 'lea' and x.disp_size == 4)
            va = ins.address + ins.size + ins.disp
            if label == table.name:
                table_lea = ins.address
            if label in targets:
                require(va == targets.pop(label), 'peer prediction')
            else:
                require(read('.rodata', va, 384) == timing, 'algoTime')
                begin = ins.address
            print(hex(ins.address), raw[ins.address-start:off+4].hex(),
                  'PC32', label, add, '=>', hex(va), ins.bytes.hex())
        require(not targets, 'missing reference')
        path = [x for x in instructions if x.address >= begin]
        stop = next(j for j, x in enumerate(path) if x.mnemonic in ('call', 'jmp'))
        path = path[:stop+1]
        require(any(x.mnemonic == 'setb' for x in path) and
                path[-1].mnemonic == ('call' if v == 4 else 'jmp'), 'dispatch')
        # v02 preloads 4X6. Its below branch bypasses both table instructions.
        # v04 clears eax before SETB and calls directly through memory.
        ops = [(x.mnemonic, x.op_str) for x in path]
        select = one(i for i, x in enumerate(path) if x.mnemonic == 'setb')
        if v == 2:
            j = one(i for i, x in enumerate(path) if x.address == table_lea)
            require(path[j-1].mnemonic == 'jb' and
                    path[j-1].operands[0].imm == path[j+2].address and
                    ops[j+1] == ('mov', 'r9, qword ptr [rdx + rax*8]') and
                    ops[-1] == ('jmp', 'r9') and ('movzx', 'eax, al') in ops,
                    '4X6 bypass')
            print('4X6 bypass', hex(path[j-1].address), path[j-1].op_str)
        elif v == 4:
            require(('xor', 'eax, eax') in ops[:select] and
                    ops[select:] == [('setb', 'al'), ('call', 'qword ptr [r9 + rax*8]')],
                    'inline selector')
        else:
            require(ops[select:select+3] == [('setb', 'dl'), ('movzx', 'edx, dl'),
                    ('mov', 'rax, qword ptr [rax + rdx*8]')] and
                    ops[-1] == ('jmp', 'rax'), 'tail selector')
        print('dispatch', hex(path[-1].address), path[-1].op_str,
              'object', raw[begin-start:path[-1].address-start+path[-1].size].hex())
        choices(timing, len(slots))
        cursor += 24

    pos = dyn['sh_addr'] + first*24
    predicted = b''.join(RELA.pack(*r) for r in expected)
    observed = read('.rela.dyn', pos, len(predicted))
    check_vector(observed, expected)
    require([r for r in rels if expected[0][0] <= r[0] < cursor] == expected, 'RELA span')
    print('.rela.dyn', hex(pos), len(predicted), sha(predicted), predicted.hex())
    bad = bytearray(observed)
    bad[16:24], bad[40:48] = bad[40:48], bad[16:24]
    try:
        check_vector(bad, expected)
    except ValueError as err:
        require(str(err) == 'decoder vector', 'wrong control failure')
    else:
        raise ValueError('swapped dispatch accepted')
    print('REJECT swapped v02 decoder addends, changed bytes',
          sum(a != b for a, b in zip(bad, predicted)))


if __name__ == '__main__':
    main(Path(sys.argv[1]))
