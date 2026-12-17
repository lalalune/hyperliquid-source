"""Follow both real compiler references, without guessing Rust symbol suffixes."""
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile
from check import CALLEE, SHA, frame, one, prior, require, sha, word

data = Path(prior.TARGET).read_bytes()
require(sha(data) == SHA, 'node digest')
sections, rows = prior.unwind_index(data)
secs = {s['name']: s for s in sections}


def read(addr, n):
    return prior.vread(data, secs, addr, n)


def function(deps, name):
    hits = []
    for path in Path(deps).glob('*.rcgu.o'):
        with path.open('rb') as stream:
            elf = ELFFile(stream)
            text = elf.get_section_by_name('.text.' + name)
            if not text:
                continue
            def refs(section):
                rs = elf.get_section_by_name('.rela' + section)
                syms = elf.get_section(rs['sh_link'])
                for r in rs.iter_relocations():
                    sym = syms.get_symbol(r['r_info_sym'])
                    label = sym.name or elf.get_section(sym['st_shndx']).name
                    yield r['r_offset'], (label, r['r_info_type'], r['r_addend'])
            eh = elf.get_section_by_name('.eh_frame').data()
            edges = dict(refs('.eh_frame'))
            pos = one(i for i,v in edges.items() if v == (text.name, 2, 0)) - 8
            ls = elf.get_section_by_name('.gcc_except_table.' + name)
            if ls:
                require(edges[pos+17] == (ls.name, 2, 0), 'LSDA reference')
            hits.append((text.data(), dict(refs(text.name)), frame(eh, pos),
                         ls.data() if ls else b''))
    return one(hits)


def compare(deps, name, start, length):
    body, refs, src, lsda = function(deps, name)
    a = one(e['fde'] for e in rows if e['start'] == start)
    fde = read(a, word(read(a,4),0)+4)
    require(a+8+word(fde,8) == start and word(fde,12) == len(body) == length, 'extent')
    require(src[16] == fde[16] == (4 if lsda else 0), 'FDE augmentation size')
    skip = 17 + fde[16]
    require(src[:4]+src[12:17]+src[skip:] == fde[:4]+fde[12:17]+fde[skip:], 'CFI')
    if lsda:
        dest = a+17+word(fde,17)
        require(read(dest, len(lsda)) == lsda and read(dest+1, len(lsda)) != lsda,
                'exception table and shift')
        print('exception table',hex(dest),sha(lsda))
    masked = set()
    for i, (_, kind, add) in refs.items():
        require(kind in (2,4,9) and 0 <= i <= length-4 and body[i:i+4] == bytes(4), 'field')
        masked.update(range(i, i+4))
    require(len(masked) == len(refs)*4, 'overlap')
    def equal(t):
        return len(t) == length and all(body[i] == v for i,v in enumerate(t) if i not in masked)
    target = read(start,length)
    require(equal(target), 'non-relocation mismatch')
    require(not equal(target[:-1]) and not equal(read(start+1,length)), 'boundary controls')
    require(not equal(bytes([target[0]^1])+target[1:]), 'opcode control')
    print(hex(start), 'bytes', length, 'raw', sum(a==b for a,b in zip(body,target)),
          'unmasked', length-len(masked), 'FDE', hex(a), 'LSDA',len(lsda))
    print('object',sha(body),'target',sha(target))
    print('fields', ' '.join(f'{i:x}/{kind}/{add}' for i,(_,kind,add) in sorted(refs.items())))
    return refs, target, body


def main(deps):
    print('RE-009 node #115', SHA)
    _, lookup, records = prior.object_body(deps)
    require(lookup == Path(prior.BIN).read_bytes(), 'Et lookup changed')
    call = one(r for r in records if r['offset']==0x1aa)
    require(call['type']==4 and call['addend']==-4 and call['symbol'].startswith(CALLEE),
            'visitor call')
    require(lookup[0x1a9] == 0xe8 and 0x2698760+0x1ae+word(read(0x269890a,4),0) == 0x1a17fb0, 'visitor destination')
    fields, visitor, obj = compare(deps,call['symbol'],0x1a17fb0,5436)
    child, kind, add = fields[0x158]
    require(child.startswith(CALLEE) and (kind,add)==(4,-4), 'skip call')
    require(obj[0x152:0x158] == visitor[0x152:0x158] == bytes.fromhex('ba01000000e8') and
            0x1a17fb0+0x15c+word(visitor,0x158) == 0x19ccaf0, 'skip destination')
    inner, skip, _ = compare(deps,child,0x19ccaf0,1553)
    recursive = [i for i,(sym,k,a) in inner.items()
                 if sym in (child,'.text.'+child) and (k,a)==(4,-4)]
    require(len(recursive)==3 and all(i+4+word(skip,i)==0 for i in recursive), 'recursive')
    print('self calls', [hex(i) for i in sorted(recursive)])
    print('PASS 0x2698760 -> 0x1a17fb0 -> 0x19ccaf0, truncation, shift and bit flips')


if __name__ == '__main__':
    main(sys.argv[1])
