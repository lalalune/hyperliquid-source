"""#3920. Run from repository root. Static target and unlinked object comparison."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

sys.path.insert(0, 'tools')
from byte_progress import compare, digest
from elf_index import sections
from fde_extents import eh_frame_records

HERE = Path('research/work-items/RE-007-node115-i3920-pair-a')
WORK = Path('work/i3920-pair-a')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# Constructor -> caller, call, copy, empty table, TLS init, index drop, side drop.
SITES = {
    0x38cca40: (0x3f10940, 0x3f10952, 0x3f1097f, 0x646f048, 0x3f11000, 0x38eea60, 0x38ed080),
    0x23e6390: (0x2c53850, 0x2c53c01, 0x2c53c3f, 0x642edb0, 0x26a0430, 0x242cc40, 0x242d670),
}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


class Elf:
    def __init__(self, path):
        self.data = path.read_bytes()
        self.rows = sections(self.data)
        self.by = {s['name']: s for s in self.rows}

    def part(self, name):
        s = self.by[name]
        return self.data[s['offset']:s['offset']+s['size']]

    def read(self, va, n, section='.text'):
        s = self.by[section]
        i = va - s['address']
        assert 0 <= i <= s['size'] - n
        return self.data[s['offset']+i:s['offset']+i+n]

    def symbols(self, dynamic=False):
        names = self.part('.dynstr' if dynamic else '.strtab')
        for i, info, _, ndx, v, n in struct.iter_unpack('<IBBHQQ', self.part('.dynsym' if dynamic else '.symtab')):
            name = names[i:names.index(b'\0', i)].decode()
            if info & 15 == 3:
                name = self.rows[ndx]['name']
            yield name, info & 15, ndx, v, n

    def function(self, name):
        (sym,) = [s for s in self.symbols() if s[0] == name and s[2]]
        _, kind, ndx, start, size = sym
        section = self.rows[ndx]['name']
        body = self.part(section)
        assert kind == 2 and start == 0 and section in ('.text.'+name, '.text.unlikely.'+name) and size == len(body)
        return body

    def relas(self, section):
        syms = list(self.symbols())
        for off, info, add in struct.iter_unpack('<QQq', self.part('.rela'+section)):
            name, _, _, value, _ = syms[info >> 32]
            assert value == 0
            yield dict(offset=off, kind=info & 0xffffffff, addend=add, symbol=name, width=4)


def build(name):
    objs = [Elf(p) for p in sorted((WORK/name).glob('probe.probe.*.rcgu.o'))]
    (obj,) = [o for o in objs if '.text.book' in o.by]
    code = obj.function('book')
    rel = list(obj.relas('.text.book'))
    assert [(r['offset'], r['kind'], r['addend']) for r in rel] == [
        (98,2,-4), (110,2,12), (122,22,-4), (272,2,-4), (283,2,12),
        (433,4,-4), (451,4,-4), (459,4,-4), (467,4,-4), (473,9,-4)]
    rel[2]['relaxation'] = 'gottpoff-ie-le'
    names = [r['symbol'] for r in rel]
    table = names[0]
    assert table.startswith('.data.rel.ro.') and all(names[i] == table for i in (1,3,4))
    assert obj.part(table) == bytes(32) and obj.part('.rodata.cst16') == b'\xff'*16
    (ptr,) = obj.relas(table)
    assert (ptr['kind'], ptr['symbol'], ptr['offset'], ptr['addend']) == (1,'.rodata.cst16',0,0)
    assert 'RandomState3new4KEYS' in names[2] and '16get_or_init_slow' in names[5]
    assert 'drop_in_place' in names[6] and 'IndexMap' in names[6]
    assert 'drop_in_place' in names[7] and 'Half$u3b$$u20$2' in names[7]
    assert names[8] == '_Unwind_Resume' and 'panic_in_cleanup' in names[9]
    (slow,) = [o for o in objs if '.text.unlikely.'+names[5] in o.by]
    init = slow.function(names[5])
    (call,) = slow.relas('.text.unlikely.'+names[5])
    assert (call['offset'],call['kind'],call['addend']) == (59,4,-4) and 'linux9getrandom' in call['symbol']
    return code, init, rel, call, obj.part('.gcc_except_table.book'), ptr, [
        len(obj.function(n.removeprefix('.text.'))) for n in names[6:8]]


def instructions(body, va):
    decoded = {i.address: i for i in MD.disasm(body, va)}
    assert sum(i.size for i in decoded.values()) == len(body)
    return decoded


def direct(i):
    assert i.mnemonic == 'call' and i.bytes[0] == 0xe8
    return i.operands[0].imm


def rip(i):
    assert i.operands[-1].mem.base == capstone.x86.X86_REG_RIP
    return i.address + i.size + i.disp


def check(code, target, va, fields, destinations):
    metrics = compare(code, target, fields)
    assert metrics['relocation_qualified'] and len(fields) == len(destinations)
    # No masked field is free to vary, including zero bytes in the unlinked object.
    for r, dest in zip(fields, destinations):
        p = r['offset']
        assert code[p:p+4] == bytes(4)
        if r['kind'] == 22:
            assert code[p-3:p] == bytes.fromhex('4c8b25') and target[p-3:p] == bytes.fromhex('49c7c4')
            expected = dest
        else:
            expected = dest + r['addend'] - (va+p)
        assert struct.unpack_from('<i',target,p)[0] == expected
    return metrics


def measure(code, target, va, fields, destinations):
    metrics = check(code,target,va,fields,destinations)
    left, right = instructions(code,0), instructions(target,va)
    assert list(left) == [k-va for k in right]
    for r, dest in zip(fields,destinations):
        p = r['offset']
        i = next(i for i in left.values() if i.address+i.size == p+4)
        j = right[va+i.address]
        if r['kind'] == 22:
            assert i.disp_offset == j.imm_offset == 3 and i.reg_name(i.operands[0].reg) == 'r12'
        elif r['kind'] == 4:
            assert direct(i) == p+4 and direct(j) == dest
        else:
            assert rip(i) == p+4 and rip(j) == dest+r['addend']+4
    # Flip one bit at each position on both sides, without a digest shortcut.
    for side in range(2):
        for pos in range(len(code)):
            args = [code,target]
            mutant = bytearray(args[side])
            mutant[pos] ^= 1
            args[side] = bytes(mutant)
            try:
                check(*args,va,fields,destinations)
            except (AssertionError,ValueError):
                continue
            raise ValueError(f'accepted mutation {va:#x} side {side} +{pos}')
    return dict(start=va,end=va+len(code),source_body_sha256=digest(code),
                target_body_sha256=digest(target),target_hex=target.hex(),relocations=fields,
                symbol_bases=destinations,metrics=metrics,rejected_bit_flips=2*len(code))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--save',action='store_true')
    ap.add_argument('builds',nargs=2)
    ap.add_argument('control')
    args = ap.parse_args()
    assert len({(WORK/n).resolve() for n in args.builds+[args.control]}) == 3
    result = build(args.builds[0])
    assert result == build(args.builds[1])
    code, init, rel, call, lsda, ptr, sizes = result
    mutant, _, alt_rel, *_ = build(args.control)
    assert len(mutant) == len(code)
    assert (len(code),len(init),len(lsda)) == (477,83,28)
    elf = Elf(Path('artifacts/node/115/hl-node'))
    assert digest(elf.data) == SHA
    print(HERE.name, 'Linux x86-64 node #115', SHA)
    print('Both builds agree:', digest(code), 'TLS helper', digest(init))
    wanted = {0x1680cab,0x5c9fdb0,0x54cf1b0,0x2bf2a60}
    for va,(parent,_,_,_,slow,idx,pair) in SITES.items():
        wanted.update([va,parent,slow,idx,pair])
    fdes = [r for r in eh_frame_records(elf.data)[1] if r['start'] in wanted]
    bounds = {f['start']:f for f in fdes}
    assert len(fdes) == len(bounds) and bounds.keys() == wanted
    def body(v):
        return elf.read(v,bounds[v]['end']-v)
    seen = []
    for row in json.loads(Path('research/byte-windows/fp-dex-registry.json').read_bytes())['windows']:
        v = row['start']
        if v not in (0x54cf1b0,0x2bf2a60):
            continue
        seen.append(v)
        src,ref = row['source'],row['relocations']
        fields = json.loads(Path(ref['path']).read_bytes())
        for key in ref['pointer']:
            fields = fields[key]
        buf = Path(src['path']).read_bytes()[src['offset']:][:len(body(v))]
        assert digest(buf) == src['body_sha256'] and digest(body(v)) == row['target_body_sha256']
        assert compare(buf,body(v),fields)['relocation_qualified']
        print(hex(v),'existing setter qualified')
    assert sorted(seen) == [0x2bf2a60,0x54cf1b0]
    prior = HERE.parent/'RE-007-node115-m-dex-registry-a'
    old = json.loads((prior/'candidate.json').read_bytes())['windows'][0]
    assert old['comparison_mode'] == 'extent-mismatch' and old['target_body_sha256'] == digest(body(0x38cca40))
    assert len((prior/'book.bin').read_bytes()) == old['source']['length'] == 476
    assert digest((prior/'book.bin').read_bytes()) == old['source']['body_sha256']
    print('Previous PerpDex candidate 476 vs 477, unaligned')
    dyn = list(elf.symbols(True))
    slots = {a:(i & 0xffffffff,dyn[i>>32][0],b) for name in ('.rela.dyn','.rela.plt')
             for a,i,b in struct.iter_unpack('<QQq',elf.part(name))}
    assert slots[0x64df4c0] == (8,'',0x1680cab) and slots[0x64df508][:2] == (6,'memcpy')
    plt = next(MD.disasm(elf.read(0x63f0a50,16,'.plt'),0x63f0a50))
    assert plt.mnemonic == 'jmp' and slots[rip(plt)][:2] == (7,'_Unwind_Resume')
    rows, helpers = [], []
    for va,(parent,site,copy,table,slow,idx,pair) in SITES.items():
        caller = instructions(body(parent),parent)
        assert direct(caller[site]) == va and rip(caller[copy]) == 0x64df508
        assert caller[copy-5].bytes.hex() == 'ba20010000'
        assert elf.read(table,32,'.data.rel.ro') == bytes(32) and slots[table] == (8,'',0x450150)
        assert not any(table < a < table+32 for a in slots)
        assert elf.read(0x450150,16,'.rodata') == b'\xff'*16
        assert elf.read(bounds[va]['lsda'],28,'.gcc_except_table') == lsda
        bases = [table,table,-1104,table,table,slow,idx,pair,0x63f0a50,0x64df4c0]
        row = measure(code,body(va),va,rel,bases)
        # A second legitimate TLS helper would survive a mask-only comparison.
        alt = 0x26a0430 if slow == 0x3f11000 else 0x3f11000
        other = bytearray(body(va))
        struct.pack_into('<i',other,433,alt-va-437)
        assert compare(code,other,rel)['relocation_qualified']
        try:
            check(code,other,va,rel,bases)
        except AssertionError:
            pass
        else:
            raise ValueError('accepted retargeted cold call')
        row.update(caller=parent,call_va=site,copy_va=copy,call_through_copy=elf.read(site,copy+6-site).hex(),
                   rejected_callee=alt,target_drop_lengths=[len(body(idx)),len(body(pair))])
        negative = compare(mutant,body(va),alt_rel)
        assert not negative['relocation_qualified']
        row['aggregate_default_control'] = negative
        print(hex(va),'aggregate default rejected, differences outside fields',
              len(negative['non_relocation_difference_offsets']))
        rows.append(row)
        helpers.append(measure(init,body(slow),slow,[call],[0x5c9fdb0]))
        for r in (row,helpers[-1]):
            m = r['metrics']
            print(f"{r['start']:#x} raw {m['raw_equal_bytes']}/{m['bytes']}, outside fields "
                  f"{m['equal_non_relocation_bytes']}/{m['non_relocation_bytes']}, rejected {r['rejected_bit_flips']} flips")
        print('rejected valid alternate init',hex(alt),'drop extents object/target',sizes,row['target_drop_lengths'])
    records = dict(target_sha256=SHA,records=rows,tls_helpers=helpers,helper_source_hex=init.hex(),
                   aggregate_default_hex=mutant.hex(),aggregate_default_relocations=alt_rel,
                   drop_source_lengths=sizes,fdes=fdes,lsda_hex=lsda.hex(),table_pointer=ptr,
                   dynamic_slots={hex(a):slots[a] for a in (0x646f048,0x642edb0,0x64df4c0,0x64df508,rip(plt))})
    for name, data in [('book.bin',code),('records.json',(json.dumps(records,indent=2, sort_keys=True)+'\n').encode())]:
        if args.save:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data
    print('Verified two constructors and their two TLS initializers. No gate change.')


if __name__ == '__main__':
    if not __debug__:
        sys.exit('Assertions required')
    main()
