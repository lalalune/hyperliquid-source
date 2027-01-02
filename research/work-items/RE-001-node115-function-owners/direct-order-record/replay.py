"""Static RE-001 #11362 comparison. Run from repository root."""
import importlib.util
import re
import struct
import sys
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    'amount', Path(__file__).resolve().parents[1] / 'direct-amount/replay.py')
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)

P = 0x25ddf30
target = a.body(P, 1401)
a.trace(target)
keys = 'coin side limitPx sz oid triggerCondition isTrigger triggerPx isPositionTpsl reduceOnly orderType origSz tif cloid'.split()
offsets = [8,16,144,96,104,112,120,32,40,145,128,48,146,147,80,88,136,165,148]


def layout(ins):
    result = []
    for i in ins:
        if '[r14 +' in i.op_str:
            result.append(i.disp)
        elif i.mnemonic == 'add' and i.op_str.startswith('r14,'):
            result.append(i.operands[1].imm)
    return result


def calls(ins):
    return [i for i in ins if i.mnemonic == 'call']


def data(ins):
    values = []
    for i in ins:
        if i.mnemonic == 'lea' and 'rip' in i.op_str:
            va = a.ref(i)
            n = len(keys[len(values)+4])
            values.append(a.image[va:va+n].decode())
            print('data', hex(va), values[-1])
    return values


if not (layout(target) == offsets):
    raise AssertionError()
if not (data(target) == keys[4:]):
    raise AssertionError()
by_va = {i.address: i for i in target}
for key, mark, stores in zip(keys[:4], [0x25ddfac,0x25de009,0x25de064,0x25de0ea],
                             [[0x25ddfcb],[0x25de028],[0x25de083,0x25de08b],[0x25de109]], strict=True):
    if not (by_va[mark].operands[1].imm == 0xa0 + len(key)):
        raise AssertionError()
    out = bytearray(len(key))
    for site in stores:
        i = by_va[site]
        if not (i.mnemonic == 'mov' and i.disp >= 0):
            raise AssertionError()
        out[i.disp:i.disp+i.imm_size] = i.bytes[i.imm_offset:]
    if not (out == key.encode()):
        raise AssertionError()
    print('inline', hex(mark), key, out.hex())

# The first four source key calls correspond to fixed-string stores in the target.
string, fmt, free = 0x25e8bf0, 0x64e5bd8, 0x64df4a0
plan = [0x25e7540,0x25e7c10,None,string,None,0x26a6d60,None,fmt,string,free,
        None,fmt,string,free,string,0x25e9f10,0x260f980,string,string,0x260fb40,
        0x260e470,0x260fa80,0x260fb40,0x260fb40,string,string,0x260e470,
        0x260eef0,0x260ee30,free,0x63f0a50]
names = {0x25e7540:'write_map_len',0x25e7c10:'write_array_len',string:'write_str',
         0x26a6d60:'..Side$',fmt:'format_amount',free:'_rjem_sdallocx',
         0x25e9f10:'write_uint',0x63f0a50:'_Unwind_Resume'}
width = {0x260f980:113,0x260fb40:109,0x260e470:153,0x260fa80:866,0x260eef0:138,0x260ee30:185}


def dest(i):
    return i.address+i.size+i.disp if 'rip' in i.op_str else i.operands[0].imm


actual = [dest(i) for i in calls(target)]
expected = [v for v in plan if v]
if not (actual == expected[:-2] + [0x231e050]*8 + expected[-2:]):
    raise AssertionError()
for start in sorted(set(actual) - {fmt,free,0x63f0a50}):
    a.body(start)
for site in [0x22522b3,0x22522e9,0x22523ed,0x225241b]:
    a.call(a.body(0x22521f0,844), site, P)


def closure(o, fields):
    bindings = {0x260e470:[string,fmt,string,free,free,0x63f0a50],
                0x260eef0:[string,0x25da5c0,0x231e050],
                0x260ee30:[string,0x64e4d08,string,0x231e050]}
    labels = dict(names)
    labels.update({0x25da5c0:'..Tif$',0x231e050:'do_reserve_and_handle',0x64e4d08:'to_hex_raw'})
    for va, key in [(0x260f980,b'timestamp'),(0x260fa80,b'children')]:
        sec = o.get_section_by_name(fields[va])
        (sym,) = [s for _,t,d,s in a.relocations(o,sec) if t == 2 and d == -4]
        if not (o.get_section(sym['st_shndx']).data()[sym['st_value']:][:len(key)] == key):
            raise AssertionError()
        ins = a.body(va)
        if not (key in b''.join(i.bytes[i.imm_offset:] for i in ins if i.mnemonic.startswith('mov') and i.imm_size)):
            raise AssertionError()
        print('nested key',key,hex(va))
    got = {fmt:0x44a61d0,free:0x635de30,0x64e4d08:0x2eabb50}
    dyn = a.elf.get_section_by_name('.rela.dyn')
    if not ([(r['r_offset'],r['r_addend']) for r in dyn.iter_relocations()
            if r['r_offset'] in got and r['r_info_type']==8] == sorted(got.items())):
        raise AssertionError()
    for va, edges in bindings.items():
        sec = o.get_section_by_name(fields[va])
        raw = sec.data()
        placed = bytearray(raw)
        expected = a.image[va-4096:va-4096+len(raw)]
        a.body(va,len(raw))
        print('adapter',hex(va),a.sha(raw),raw.hex(),expected.hex())
        for (off,t,d,s),edge in zip(a.relocations(o,sec),edges,strict=True):
            sym = s.name or o.get_section(s['st_shndx']).name
            if not (labels[edge] in sym and (t,d)==(9 if edge in got else 4,-4)):
                raise AssertionError()
            if not (raw[off:off+4] == bytes(4)):
                raise AssertionError()
            struct.pack_into('<i',placed,off,edge-va-off-4)
            print(off,t,sym,hex(edge))
        if not (placed == expected):
            raise AssertionError()
        for i in range(len(raw)):
            bad = placed.copy()
            bad[i] ^= 1
            if not (bad != expected):
                raise AssertionError()
        print('raw',sum(x==y for x,y in zip(raw,expected)),'placed and rejected',len(raw))


def compare(negative):
    o, sec, name = a.function('..Record$')
    raw = sec.data()
    print('source', name, len(raw), a.sha(raw))
    ins = list(a.md.disasm(raw, 0))
    if not (ins[-1].address+ins[-1].size == len(raw) == 982):
        raise AssertionError()
    if not negative:
        a.trace(ins)
    if not ([i.op_str for i in ins if i.mnemonic == 'mov' and i.op_str == 'edx, 0x10'][:2] == ['edx, 0x10']*2):
        raise AssertionError()
    refs = {i.address+i.size-4:i for i in calls(ins)}
    sites, strings, fields = [], [], {}
    for off, typ, add, sym in a.relocations(o, sec):
        if not (add == -4 and raw[off:off+4] == bytes(4)):
            raise AssertionError()
        if typ == 2:
            blob = o.get_section(sym['st_shndx']).data()
            k = keys[len(strings)]
            strings.append(blob[sym['st_value']:sym['st_value']+len(k)].decode())
            if not (any(i.mnemonic == 'lea' and i.address+i.disp_offset == off for i in ins)):
                raise AssertionError()
            continue
        i = refs.pop(off)
        v = plan[len(sites)]
        sites.append(v)
        if not (typ == (9 if v in (fmt,free) else 4)):
            raise AssertionError()
        label = sym.name or o.get_section(sym['st_shndx']).name
        if v in width:
            if not ('5field17' in label and o.get_section(sym['st_shndx']).data_size == width[v]):
                raise AssertionError()
            if not (fields.setdefault(v,label) == label):
                raise AssertionError()
        else:
            if not (names[v or string] in label):
                raise AssertionError()
        if not negative:
            print('source call',hex(i.address),label,hex(v) if v else 'inline key')
    if not (not refs and sites == plan and len(set(fields.values())) == 6):
        raise AssertionError()
    if not negative:
        closure(o, fields)
    print('offsets',layout(ins),'keys',strings)
    return layout(ins), strings


if not (compare(False) == (offsets, keys)):
    raise AssertionError()
a.objects = [a.ELFFile(a.io.BytesIO(p.read_bytes())) for p in
             Path(sys.argv[2]).glob('target/x86_64-unknown-linux-gnu/release/deps/alt*.alt*rcgu.o')]
bad, altered = compare(True)
if not (bad == offsets[:3]+[104,96]+offsets[5:]):
    raise AssertionError()
if not (altered == keys[:7]+['triggerPy']+keys[8:]):
    raise AssertionError()
print('rejected swapped price and size and changed trigger key')
print('target',1401,'source',982,'aligned credit',0)
