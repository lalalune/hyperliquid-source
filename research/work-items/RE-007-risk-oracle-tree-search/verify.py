"""RE-007 #3916. Compare the complete #115 reference-oracle tree search."""
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
seq = runpy.run_path('research/work-items/RE-007-risk-clearinghouse-seq-read/verify.py')
tier, require, sha, decode, NODE = (seq[k] for k in ('tier', 'require', 'sha', 'decode', 'NODE'))
START, END = 0x35bf030, 0x35bf182
SIZE = END - START
CALLS = {
    0x366ea2c: (0x366e7a0, 0x366ebd1),
    0x366f9cf: (0x366f900, 0x366fbe4),
    0x3cc626a: (0x3cc6240, 0x3cc62e9),
    0x3cd340a: (0x3cd31a0, 0x3cd354c),
}
CMD = ('rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes '
       '-Csymbol-mangling-version=v0 -Ccodegen-units=256 -Csave-temps '
       '-Clinker=true -Clto=thin search.rs')


def build(source):
    with tempfile.TemporaryDirectory(dir='work') as d:
        tmp = Path(d)
        (tmp/'search.rs').write_text(source)
        subprocess.run(CMD.split(), cwd=tmp, check=True)
        results = {}
        for obj in tmp.glob('search.*.rcgu.o'):
            data = obj.read_bytes()
            if b'search_tree' not in data:
                continue
            elf = ELFFile(io.BytesIO(data))
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if not sym['st_size'] or not all(x in sym.name for x in
                        ('5alloc11collections5btree6search', '18ReferenceOracleKey', '11search_tree')):
                    continue
                sec = elf.get_section(sym['st_shndx'])
                require(sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0 and
                        sym['st_size'] == sec.data_size, 'complete symbol')
                require(not any(s['sh_type'] in ('SHT_REL', 'SHT_RELA') and
                                s['sh_info'] == sym['st_shndx'] for s in elf.iter_sections()), 'RELA')
                require(elf.get_section_by_name('.gcc_except_table.'+sym.name) is None, 'LSDA')
                mode, = (m for m in ('3Mut', '5Immut') if m in sym.name)
                require(mode not in results, 'ambiguous')
                rules = seq['object_frames'](elf, obj, sym, sec.data_size)
                results[mode] = (sym.name, sec.data(), rules)
        require(set(results) == {'3Mut', '5Immut'}, 'mutability')
        return results


def compare(target, candidate):
    require(len(target) == len(candidate) == SIZE, 'extent')
    require(target == candidate, 'raw')


def main():
    data = NODE.read_bytes()
    require(sha(data) == tier['SHA'], 'digest')
    print('RE-007 #3916 risk node #115', tier['SHA'], capstone.__version__, elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    print(subprocess.check_output(['readelf', '--version'], text=True).splitlines()[0])
    print(CMD)
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    fdes = {r['start']: r for r in tier['eh_frame_records'](data)[1]}
    require(text['sh_addr'] <= START < END <= text['sh_addr'] + text['sh_size'], '.text')
    require(fdes[START]['end'] == END and fdes[START]['lsda'] is None, 'FDE')
    print(fdes[START])

    def read(addr, size):
        off, = elf.address_offsets(addr, size)
        return data[off:off+size]

    target = read(START, SIZE)
    print(hex(START), hex(END), 'file', hex(next(elf.address_offsets(START))), target.hex())
    code = list(decode(target, START))
    require(sum(i.size for i in code) == SIZE, 'disassembly')
    for i in code:
        require(i.mnemonic != 'call' and 'rip' not in i.op_str, 'external reference')
        if i.group(capstone.CS_GRP_JUMP):
            require(i.operands[0].type == capstone.CS_OP_IMM and
                    i.operands[0].imm in {j.address for j in code}, 'branch')
    print(len(code), 'instructions')
    # Scan the text section for direct near calls and validate each hit at a decoded boundary.
    raw = text.data()
    hits = []
    k = raw.find(b'\xe8')
    while 0 <= k <= len(raw)-5:
        pc = text['sh_addr'] + k
        if pc + 5 + struct.unpack_from('<i', raw, k+1)[0] == START:
            hits.append(pc)
        k = raw.find(b'\xe8', k+1)
    require(hits == sorted(CALLS), 'callers')
    for site, (start, end) in CALLS.items():
        require(fdes[start]['end'] == end, 'caller FDE')
        ins = {i.address: i for i in decode(read(start, end-start), start)}
        require(ins[site].mnemonic == 'call' and ins[site].operands[0].imm == START, 'xref')
        print(hex(start), hex(end), hex(site), ins[site].bytes.hex())
    for site, expected in {
            0x366eaa5: '486b8c24a800000038', 0x366eab1: '4805b8000000',
            0x366f9e4: '486b4c246838', 0x366f9ed: '4805b8000000',
            0x3cd31b1: '4989d7', 0x3cd33ea: '410f1007', 0x3cd33ee: '0f29442410',
            0x3cd3405: '488d4c2410', 0x3cd342a: '418b5701', 0x3cd342e: '458b4704',
            0x3cd343b: '488b542418'}.items():
        require(read(site, len(expected)//2).hex() == expected, 'value layout')
        print(hex(site), expected)
    rules = seq['frames'](subprocess.check_output(['readelf', '-wF', NODE], text=True), START, SIZE)
    source = (HERE/'search.rs').read_text()
    first = build(source)
    require(first == build(source), 'repeat')
    print('Two clean builds', sha(source.encode()))
    for name, body, cfi in first.values():
        compare(target, body)
        require(cfi == rules, 'CFI')
    for mode in sorted(first):
        print(first[mode][0], sha(first[mode][1]))
    body = first['5Immut'][1]
    print('raw', SIZE, 'of', SIZE, 'CFI rows', len(rules)-1, 'no masks')
    reject, flip = tier['reject'], tier['flip']
    for off in range(SIZE):
        reject('raw', compare, flip(target, off), body)
    reject('extent', compare, target[:-1], body)
    reject('extent', compare, target, body+b'\0')
    print('Rejected 338 single-byte changes, truncation and padding')
    smaller = build(source.replace('[u64; 7]', '[u64; 6]'))['5Immut'][1]
    diff = [n for n, (a, b) in enumerate(zip(target, smaller)) if a != b]
    print('48-byte value', len(smaller), sha(smaller), 'differences', diff)
    require(len(smaller) == SIZE and diff == [33, 34, 177, 178, 196, 197, 301, 302], 'negative layout')
    reject('raw', compare, target, smaller)
    result = dict(target_sha256=tier['SHA'], start=START, end=END,
                  source_sha256=sha(source.encode()), target_body_sha256=sha(target),
                  source_body_sha256=sha(body), symbols=sorted(v[0] for v in first.values()),
                  calls=CALLS, relocations=[], raw_equal_bytes=SIZE, cfi=rules,
                  control_48_byte_value=smaller.hex(), control_offsets=diff)
    for name, content in [('search.bin', body), ('records.json', (json.dumps(result, indent=2, sort_keys=True)+'\n').encode())]:
        if '--write' in sys.argv:
            (HERE/name).write_bytes(content)
        require((HERE/name).read_bytes() == content, name)
        print(name, sha(content))


if __name__ == '__main__':
    main()
