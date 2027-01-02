"""RE-001 #11362. Static ELF comparison of borrowed record and children."""
import importlib.util
import re
import struct
import sys
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    'amount', Path(__file__).resolve().parents[1] / 'direct-amount/replay.py')
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)

record, seq = 0x25ddab0, 0x21f6dd0
sites = {seq:[0x21f6e93,0x21f6ec9,0x21f6fcd],0x2295cb0:[0x2295d76],
         0x22b8700:[0x22b871a],0x23f73d0:[0x23f7471]}
hits = {record:[],seq:[]}
for m in re.compile(b'(?=[\xe8\xe9]|\x0f[\x80-\x8f])').finditer(a.image,0x1418300,0x63efa00):
    p = m.start()
    end = p + (6 if a.image[p]==15 else 5)
    dest = end+4096+struct.unpack_from('<i',a.image,end-4)[0]
    if dest in hits:
        hits[dest].append(p+4096)
if not (hits == {record:sorted(sum(sites.values(),[])),seq:[0x260f924,0x260f964]}):
    raise AssertionError()
print('rel32', {hex(k):list(map(hex,v)) for k,v in hits.items()})
idx = {}
for va, refs in sites.items():
    code = a.body(va)
    if va != seq:
        a.trace(code)
    for ref in refs:
        a.call(code,ref,record)
    if va == 0x22b8700:
        a.call(code,0x22b87b9,0x2295cb0)
    idx.update({i.address:i for i in code})
for va, arg in [(0x22b870e,'dword ptr [rsi], 1'),(0x22b8713,'rsi, 8'),
                (0x22b87aa,'rdx, r15'),(0x22b87ad,'rdx, 0x20'),
                (0x2295cd8,'qword ptr [rsp + 0x20], rdx'),
                (0x2295d68,'rdx, qword ptr [rsp + 0x20]'),(0x2295d70,'rsi, rdx'),
                (0x23f73e0,'r15, rsi'),(0x23f746b,'rsi, r15'),
                (0x23f74a3,'dword ptr [r15 + 0xa8], 1'),
                (0x23f74ad,'edx, dword ptr [r15 + 0xac]')]:
    if not (idx[va].op_str == arg):
        raise AssertionError()
for va in [0x260f880,0x260f920,0x24a5a00]:
    code = a.body(va)
    a.trace(code)
    idx.update({i.address:i for i in code})
for site in hits[seq]:
    if not ((idx[site].mnemonic,idx[site].op_str)==('je',hex(seq))):
        raise AssertionError()
if not (idx[0x260f920].op_str=='byte ptr [rsi + 0xb], 0'):
    raise AssertionError()
if not (idx[0x260f95b].op_str=='rax, 2'):
    raise AssertionError()
if not (idx[0x260f958].op_str=='rdx, rbx'):
    raise AssertionError()
if not (idx[0x260f936].op_str=='rbx, rdx'):
    raise AssertionError()

def literal(i, expected):
    va = a.ref(i)
    data = a.image[va:va+len(expected)]
    print('literal',hex(i.address),hex(va),data.hex(),data)
    if not (data == expected.encode()):
        raise AssertionError()

for va,key in [(0x23f744c,'dbOrder'),(0x23f7489,'priorityRate'),
               (0x260f89e,'timestamp'),(0x260f92f,'children')]:
    literal(idx[va],key)

keys = 'coin side limitPx sz oid triggerCondition isTrigger triggerPx isPositionTpsl reduceOnly orderType origSz tif cloid'.split()
target = a.body(record,1142)
a.trace(target)
idx.update({i.address:i for i in target})
if not (idx[0x25ddd65].op_str == 'rdx, [r14 + 0x30]'):
    raise AssertionError()
if not (idx[0x25ddb8d].op_str == 'byte ptr [r14 + 0x90], 1'):
    raise AssertionError()
if not (idx[0x25ddb95].mnemonic == 'jne' and idx[0x25ddb95].op_str == '0x25ddba0'):
    raise AssertionError()
if not (idx[0x25ddba7].op_str == 'edx, 1'):
    raise AssertionError()
refs = [i for i in target if i.mnemonic=='lea' and 'rip' in i.op_str]
for i,key in zip(refs,keys[:2]+['A','B']+keys[2:],strict=True):
    literal(i,key)


def layout(ins):
    if not (any(i.op_str=='byte ptr [rdx + 0xb], 0' for i in ins)):
        raise AssertionError()
    return [i.disp if '[r14 +' in i.op_str else i.operands[1].imm for i in ins
            if '[r14 +' in i.op_str or (i.mnemonic=='add' and i.op_str.startswith('r14,'))]


def calls(ins):
    return [i.address+i.size+i.disp if 'rip' in i.op_str else i.operands[0].imm
            for i in ins if i.mnemonic=='call']


offsets = layout(target)
if not (offsets == [8,16,144,96,104,112,120,32,40,145,128,48,146,147,80,88,136,165,148]):
    raise AssertionError()
string, fmt, free = 0x25e8750,0x64e5bd8,0x64df4a0
amount = [fmt,string,free]
if not (calls(a.body(0x24a5a00)) == amount+[free,0x63f0a50]):
    raise AssertionError()
if not (calls(target) == [0x25e7670,0x25e7940]+[string]*5+amount+[
    string,0x24a5a00,string,0x25e9c70,0x260f880,0x260e1b0,0x260f110,
    0x260f230,0x260f920,0x260f110,0x260f110,0x260e1b0,0x260f230,
    0x260f420,0x260e230,free,0x63f0a50]):
    raise AssertionError()
for v in sorted(set(calls(target))-{fmt,free,0x63f0a50}):
    a.body(v)
slots = {fmt:0x44a61d0,free:0x635de30}
if not (sorted((r['r_offset'],r['r_addend']) for r in
              a.elf.get_section_by_name('.rela.dyn').iter_relocations()
              if r['r_info_type']==8 and r['r_offset'] in slots)==sorted(slots.items())):
    raise AssertionError()
print('target calls',list(map(hex,calls(target))),slots)

# Distinguish the two Record instantiations in the same recursive build.
def compare(objects, verbose):
    found = []
    (entry_obj,entry), = [(o,o.get_section_by_name('.text.record')) for o in objects
                           if o.get_section_by_name('.text.record') is not None]
    (off,kind,add,symbol), = a.relocations(entry_obj,entry)
    if not ((off,kind,add)==(5,4,-4) and entry.data()[4:9]==bytes.fromhex('e800000000')):
        raise AssertionError()
    print('entry',entry.data().hex(),entry_obj.get_section(symbol['st_shndx']).name)
    for o in objects:
        for s in o.get_section_by_name('.symtab').iter_symbols():
            if '..Record$' not in s.name or not s['st_size']:
                continue
            sec = o.get_section(s['st_shndx'])
            rels = list(a.relocations(o,sec))
            if o is entry_obj and s['st_shndx']==symbol['st_shndx']:
                found.append((o,sec,rels,s.name))
            else:
                if not (sec.data()[0x21:0x25]==bytes.fromhex('807a1b00')):
                    raise AssertionError()
                print('excluded sibling',s.name,sec.data_size,sec.data()[0x21:0x25].hex())
    (o,sec,rels,name), = found
    raw = sec.data()
    print('source',name,len(raw),a.sha(raw))
    ins = list(a.md.disasm(raw,0))
    if not (ins[-1].address+ins[-1].size == len(raw)):
        raise AssertionError()
    ix = {i.address:i for i in ins}
    if not (ix[0x25].op_str=='0x71' and ix[0x25].mnemonic=='je'):
        raise AssertionError()
    if not (ix[0x3e].bytes[-1:]+ix[0x60].bytes[-2:]==bytes.fromhex('de0010')):
        raise AssertionError()
    if not (ix[0x77].op_str=='edx, 0x10'):
        raise AssertionError()
    if not (idx[0x25ddad4].op_str==idx[0x25ddb14].op_str=='edx, 0x10'):
        raise AssertionError()
    if verbose:
        a.trace(ins)
    refs = {i.address+i.size-4:i for i in ins if i.mnemonic=='call'}
    strings, labels, fields = [], [], {}
    for off,t,add,sym in rels:
        if not (add == -4 and raw[off:off+4]==bytes(4)):
            raise AssertionError()
        if t==2:
            if not (any(i.mnemonic=='lea' and i.address+i.disp_offset==off for i in ins)):
                raise AssertionError()
            data = o.get_section(sym['st_shndx']).data()
            k = keys[len(strings)]
            strings.append(data[sym['st_value']:][:len(k)].decode())
            continue
        site = refs.pop(off)
        label = sym.name or o.get_section(sym['st_shndx']).name
        if verbose:
            print('source call',hex(site.address),t,label)
        if '5field17' in label:
            sub = o.get_section(sym['st_shndx'])
            labels.append(fields.setdefault(label,'field'+str(len(fields))))
            if labels[-1] in ('field0','field3'):
                key = 'timestamp' if labels[-1]=='field0' else 'children'
                sym2, = [r for _,kind,ad,r in a.relocations(o,sub) if kind==2 and ad==-4]
                blob = o.get_section(sym2['st_shndx']).data()
                if not (blob[sym2['st_value']:][:len(key)]==key.encode()):
                    raise AssertionError()
                print('nested key',key)
        else:
            role, = [n for n in ['write_map_len','write_array_len','write_str','..Side$',
                                'format_amount','_rjem_sdallocx','u64$','serialize_field','do_reserve_and_handle','_Unwind_Resume'] if n in label]
            labels.append(role)
        if not (t==(9 if labels[-1] in ('format_amount','_rjem_sdallocx') else 4)):
            raise AssertionError()
    if not (not refs):
        raise AssertionError()
    part = ['write_str','format_amount','write_str','_rjem_sdallocx']
    if not (labels == ['write_array_len']+['write_str']*3+['..Side$']+part*2+[
        'write_str','u64$','field0','write_str','write_str','field1','field2',
        'field3','field1','field1','serialize_field','field2','field4','field5',
        'do_reserve_and_handle','do_reserve_and_handle',
        '_rjem_sdallocx','_Unwind_Resume']):
        raise AssertionError()
    print('source calls',len(labels),labels)
    print('projection',layout(ins),strings)
    return layout(ins),strings,a.sha(raw)


def objects(path):
    return [a.ELFFile(a.io.BytesIO(p.read_bytes())) for p in
            Path(path).glob('target/x86_64-unknown-linux-gnu/release/deps/alt*.alt*rcgu.o')]


result = compare(a.objects,True)
if not (result[:2] == (offsets,keys)):
    raise AssertionError()
if not (compare(objects(sys.argv[2]),False)==result):
    raise AssertionError()
bad,altered,_ = compare(objects(sys.argv[3]),False)
if not (bad == offsets[:3]+[104,96]+offsets[5:]):
    raise AssertionError()
if not (altered == keys[:7]+['triggerPy']+keys[8:]):
    raise AssertionError()
print('swapped price/size and changed trigger key rejected, aligned credit 0')
