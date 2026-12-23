"""Offline #115 signal unwind replay. Run from repository root."""
import csv
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
LINK = HERE.parent / 'RE-002-node115-signal-registration-link'
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CASES = [(0x5c67560, 'signal_hook_registry', '1', 9),
         (0x5cdbf20, 'tokio', '01', 4),
         (0x5cdf460, 'tokio', '02', 17),
         (0x5cdf630, 'tokio', '02', 29)]


def sha(b):
    return hashlib.sha256(b).hexdigest()


def word(b, i):
    return struct.unpack_from('<i', b, i)[0]


def extract(root, crate, unit, index):
    path, = root.glob(f'hookprobe-*.{crate}-*-cgu.{unit}.rcgu.o.rcgu.o')
    with path.open('rb') as stream:
        obj = ELFFile(stream)
        text = obj.get_section(index)
        ls = obj.get_section_by_name(text.name.replace('.text.', '.gcc_except_table.'))
        frame = obj.get_section_by_name('.eh_frame').data()

        def relocs(name):
            rela = obj.get_section_by_name('.rela' + name)
            syms = obj.get_section(rela['sh_link'])
            for r in rela.iter_relocations():
                s = syms.get_symbol(r['r_info_sym'])
                label = s.name or obj.get_section(s['st_shndx']).name
                yield [r['r_offset'], r['r_info_type'], label, r['r_addend']]

        rel = list(relocs('.eh_frame'))
        start, = [o-8 for o, t, s, a in rel if s == text.name]
        end = start + 4 + word(frame, start)
        if ls:
            assert obj.get_section_by_name('.rela' + ls.name) is None
        return dict(symbol=text.name, code=text.data().hex(), reloc=list(relocs(text.name)),
                    fde=frame[start:end].hex(), lsda=ls.data().hex() if ls else '',
                    frame_reloc=[[o-start, t, s, a] for o, t, s, a in rel if start <= o < end])


def ranges(b):
    # LLVM LPStart omitted, indirect PC-relative type table, ULEB call sites.
    assert b[:2] == b'\xff\x9b'
    pos = 2

    def leb():
        nonlocal pos
        n = 0
        for shift in range(0, 35, 7):
            c = b[pos]
            pos += 1
            n |= (c & 127) << shift
            if c < 128:
                return n
        raise ValueError('oversized ULEB')

    types = leb() + pos
    assert leb() == 1
    end = leb() + pos
    while pos < end:
        off, size, pad, action = (leb() for _ in range(4))
        assert action in (0, 1)
        yield off, off+size, pad, action
    assert pos == end and b[end:end+2] == b'\x7f\0'
    assert end+2 <= types and types <= len(b) and not any(b[end+2:])


def match(expected, actual, kind):
    if actual != expected:
        raise ValueError(kind)


def control(expected, actual, offset, kind):
    bad = bytearray(actual)
    bad[offset] ^= 1
    try:
        match(expected, bad, kind)
    except ValueError:
        print('rejected', kind, hex(offset))
        return
    raise AssertionError('corruption accepted')


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    if len(sys.argv) == 2:
        print(json.dumps([extract(Path(sys.argv[1]), *c[1:]) for c in CASES], indent=1))
        return
    objects = json.loads((HERE/'objects.json').read_bytes())
    report = (LINK/'linked-comparison.json').read_bytes()
    assert sha(report) == 'fe389c6af4c337e1d7fa801e934c608668ce54044dd7e0018f3d8282d713e78f'
    old = {x['start']: x for x in json.loads(report)['records']}
    catalogue = json.loads(Path('research/catalogue/byte-coverage.json').read_bytes())
    windows = {x['start']: x for x in catalogue['windows'] if x['target'] == 'node115'}
    with open('artifacts/node/115/hl-node', 'rb') as f:
        b = f.read()
        assert sha(b) == TARGET
        print('node115', sha(b))
        elf = ELFFile(f)
        hdr = elf.get_section_by_name('.eh_frame_hdr')['sh_addr']
        for section in ('.eh_frame_hdr', '.eh_frame', '.gcc_except_table'):
            s = elf.get_section_by_name(section)
            assert s['sh_addr'] == s['sh_offset']
        text = elf.get_section_by_name('.text')
        bias = text['sh_addr'] - text['sh_offset']
        plt = elf.get_section_by_name('.rela.plt')
        resume, = [r['r_offset'] for r in plt.iter_relocations()
                   if elf.get_section(plt['sh_link']).get_symbol(r['r_info_sym']).name == '_Unwind_Resume']
    assert b[hdr:hdr+4] == bytes.fromhex('011b033b')
    table = {hdr+k: hdr+v for k, v in struct.iter_unpack('<ii', b[hdr+12:hdr+12+8*word(b,hdr+8)])}
    with open('work/index/node-115-fde.tsv') as f:
        index = {int(r['start_va'],16): r for r in csv.DictReader(f, delimiter='\t')}
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    total = raw = 0
    spans = []
    for (pc, _, _, _), obj in zip(CASES, objects, strict=True):
        code, frame, ls = (bytes.fromhex(obj[k]) for k in ('code','fde','lsda'))
        body = b[pc-bias:pc-bias+len(code)]
        row = index[pc]
        assert int(row['size']) == len(code) == word(frame,12)
        assert sha(body) == windows[pc]['target_body_sha256']
        fields = {i for o,t,s,a in obj['reloc'] for i in range(o,o+4)}
        diff = [i for i,(x,y) in enumerate(zip(code,body)) if x != y]
        assert set(diff) <= fields
        print(hex(pc), 'text', len(body), 'relocs',len(obj['reloc']), 'raw_delta',len(diff))
        if ls:
            assert sha(code) == old[pc]['unlinked_sha256']
            assert len(code)-len(diff) == old[pc]['before_raw_equal_bytes']
        else:
            assert 'register_sigaction_impl' in obj['reloc'][0][2]
            assert obj['reloc'][0][:2] == [45,4] and obj['reloc'][0][3] == -4
            assert pc+49+word(body,45) == CASES[1][0]
        # Physical next record supplies shared CIE and next exception table.
        addr = table[pc]
        peer = min(v for v in table.values() if v > addr)
        assert peer-addr == len(frame)
        assert peer in table.values() and peer+8+word(b,peer+8) != pc
        cie = peer+4-word(b,peer+4)
        assert cie == int(row['cie_va'],16) and addr == int(row['fde_va'],16)
        assert b[cie+8:cie+12] == (b'\x01zPL' if ls else b'\x01zR\0')
        refs = [[8,2,obj['symbol'],0]]
        placed = bytearray(frame)
        struct.pack_into('<ii', placed, 4, addr+4-cie, pc-addr-8)
        if ls:
            assert b[peer+16] == 4
            where = peer+17+word(b,peer+17)-len(ls)
            assert where == int(row['lsda_va'],16)
            refs.append([17,2,obj['symbol'].replace('.text.', '.gcc_except_table.'),0])
            struct.pack_into('<i', placed,17,where-addr-17)
        assert refs == obj['frame_reloc']
        actual = b[addr:peer]
        match(placed, actual, 'FDE')
        delta = sum(x!=y for x,y in zip(frame,actual))
        total += len(frame)+len(ls)
        raw += delta
        print('FDE',hex(addr),len(frame),'peer',hex(peer),'CIE',hex(cie),'raw_delta',delta,'placed_delta 0')
        spans.append((addr,len(frame)))
        control(placed,actual,17 if ls else 8,'frame reference')
        ins = {i.address-pc:i for i in md.disasm(body,pc)}
        assert sum(i.size for i in ins.values()) == len(body)
        for i in ins.values():
            if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.x86.X86_OP_IMM:
                assert i.operands[0].imm-pc in ins
        if not ls:
            continue
        actual = b[where:where+len(ls)]
        match(ls,actual,'LSDA')
        spans.append((where,len(ls)))
        rows = list(ranges(ls))
        print('LSDA',hex(where),len(ls),'raw_delta 0 sites',len(rows))
        # Redirect the first protected interval to a different valid pad.
        bad = bytearray(actual)
        if pc == CASES[0][0]:
            bad[13] ^= 2
        else:
            bad[9] ^= 11
        changed = list(ranges(bad))
        assert changed != rows and {r[2] for r in changed} <= {r[2] for r in rows}
        try:
            match(ls, bad, 'LSDA')
        except ValueError:
            print('rejected valid-pad redirect',hex(pc+next(r[2] for r in changed if r[2])))
        else:
            raise AssertionError('redirect accepted')
        pads = set()
        for lo, hi, pad, action in rows:
            assert lo in ins and (hi in ins or hi == len(body)) and lo < hi
            if pad:
                assert pad in ins
                pads.add(pad)
                print(f'  {pc+lo:x}..{pc+hi:x} -> {pc+pad:x} action={action}')
        if pc == CASES[0][0]:
            callback, = [i for i in ins.values() if i.mnemonic == 'call'
                         and i.operands[0].type == cs.x86.X86_OP_MEM
                         and i.operands[0].mem.base == cs.x86.X86_REG_RAX
                         and i.operands[0].mem.disp == 40]
            entry, = [pad for lo,hi,pad,_ in rows if lo <= callback.address-pc < hi]
            print('callback',hex(callback.address),callback.op_str,'cleanup',hex(pc+entry))
        for pad in sorted(pads):
            seen, todo, calls = set(), [pad], set()
            drops = []
            while todo:
                off = todo.pop()
                if off in seen:
                    continue
                seen.add(off)
                i = ins[off]
                if i.mnemonic == 'call':
                    o,t,name,a = next(r for r in obj['reloc'] if off <= r[0] < off+i.size)
                    dest = pc+o+word(body,o)-a
                    calls.add(dest)
                    if 'WriteGuard' in name:
                        drops.append(dest)
                        assert 'WriteGuard' in windows[dest]['label']
                    if name == '_Unwind_Resume':
                        j = dest-bias
                        assert b[j:j+2] == b'\xff\x25' and dest+6+word(b,j+2) == resume
                        continue
                    if 'panic_cannot_unwind' in name or 'panic_in_cleanup' in name:
                        continue
                if i.group(cs.CS_GRP_JUMP):
                    todo.append(i.operands[0].imm-pc)
                    if i.mnemonic == 'jmp':
                        continue
                if i.mnemonic == 'ud2':
                    print(f'  trap {pc+off:x}')
                    continue
                assert i.mnemonic != 'ret'
                todo.append(off+i.size)
            if pc == CASES[0][0] and pad == entry:
                dec = [ins[k] for k in sorted(seen) if ins[k].mnemonic == 'lock dec']
                assert len(dec) == 2 and len(calls) == 1
                for i in dec:
                    print('  callback release',hex(i.address),i.mnemonic,i.op_str)
            if pc == CASES[1][0] and len(drops) == 2:
                print('  two guard drops',hex(pc+pad))
                for k in sorted(seen):
                    i = ins[k]
                    if i.mnemonic == 'lea' and i.operands[1].mem.base == cs.x86.X86_REG_RIP:
                        print('  guard',hex(i.address+i.size+i.operands[1].mem.disp))
            print(f'  pad {pc+pad:x} reachable calls/slots',*(hex(d) for d in sorted(calls)))
    for a,n in spans:
        assert not any(w['start'] < a+n and a < w['end'] for w in catalogue['data_windows']
                       if w['target']=='node115')
    print('unregistered unwind bytes',total,'raw_delta',raw,'placed_delta 0')


if __name__ == '__main__':
    main()
