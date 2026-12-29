from pathlib import Path
from runpy import run_path
from contextlib import redirect_stdout
from io import StringIO, BytesIO
from collections import defaultdict, Counter
from subprocess import check_output
from elftools.elf.elffile import ELFFile
from struct import iter_unpack

base = Path('research/work-items/RE-002-node115-i11390-a/sysroot-raw-body-frames')
with redirect_stdout(StringIO()) as log:
    ctx = run_path(str(base/'compare.py'))
require, digest, record, word, delta, compare = (ctx[k] for k in ('require','digest','record','word','delta','compare'))
require(log.getvalue() == (base/'offline.log').read_text(encoding="utf-8"))
elf, node, lib, by_code, bias = (ctx[k] for k in ('elf','node','lib','by_code','bias'))
print('RE-002 #11390 Linux x86-64 #115', digest(node), 'baseline', digest(log.getvalue().encode()))
print(check_output(['rustc','-Vv']).decode().strip())
dyn = elf.get_section_by_name('.dynsym')
slots = defaultdict(list)
for addr, info, add in iter_unpack('<QQq',elf.get_section_by_name('.rela.dyn').data()):
    if info & 0xffffffff == 6 and add == 0:
        sym = dyn.get_symbol(info >> 32)
        if sym['st_shndx'] == 'SHN_UNDEF':
            slots[sym.name].append(addr)
sizes = defaultdict(list)
for group in by_code.values():
    for f in group:
        sizes[f['end']-f['start']].append(f)
stats = Counter()
accepted = defaultdict(list)
for crate in ('core','alloc','std'):
    archive, = lib.glob('lib'+crate+'-*.rlib')
    obj, = [x for x in check_output(['ar','t',archive]).decode().splitlines() if x.endswith('.o')]
    data = check_output(['ar','p',archive,obj])
    require(digest(data) in log.getvalue())
    print(crate, obj, digest(data))
    src = ELFFile(BytesIO(data))
    sections = list(src.iter_sections())
    rel = {s['sh_info']:s for s in sections if s['sh_type']=='SHT_RELA'}
    syms = src.get_section_by_name('.symtab')
    buf = src.get_section_by_name('.eh_frame').data()
    refs = {r['r_offset']:r for r in src.get_section_by_name('.rela.eh_frame').iter_relocations()}
    for pos,r in refs.items():
        sym = syms.get_symbol(r['r_info_sym'])
        idx = sym['st_shndx']
        if idx not in rel or not sections[idx].name.startswith('.text') or buf[pos+8]!=0:
            continue
        stats['tested'] += 1
        code = sections[idx].data()
        fields = []
        for x in rel[idx].iter_relocations():
            name = syms.get_symbol(x['r_info_sym']).name
            if x['r_info_type'] != 9 or x['r_addend'] != -4 or len(slots[name]) != 1:
                break
            fields.append((x['r_offset'],name,slots[name][0]))
        else:
            hits = []
            for f in sizes[len(code)]:
                pc = f['start']
                pred = bytearray(code)
                for k,name,addr in fields:
                    require(pred[k:k+4]==bytes(4))
                    pred[k:k+4] = delta(addr-pc-k-4)
                if pred == node[pc-bias:f['end']-bias]:
                    hits.append(pc)
            stats[len(hits)] += 1
            if len(hits) != 1:
                print('SKIP', crate, hex(pos-8), [hex(i) for i in hits])
                continue
            require(sym['st_value'] == r['r_addend'] == 0 and r['r_info_type'] == 2)
            s = record(buf, pos-8)
            require(s[8:12] == bytes(4) and word(s,12) == len(code))
            cie = record(buf, pos-4-word(s,4))
            accepted[hits[0]].append((crate, pos-8, sections[idx].name, code, fields, s, cie))

frames = {f['start']:f for group in sizes.values() for f in group}
for pc, rows in sorted(accepted.items()):
    if len(rows) != 1:
        print('ALIAS', hex(pc), [(x[0],hex(x[1])) for x in rows])
        stats['alias'] += len(rows)
        continue
    (crate, offset, section, code, fields, s, cie), = rows
    f = frames[pc]
    a,b = f['fde'], f['cie']
    require(not f['lsda'])
    actual = node[pc-bias:f['end']-bias]
    placed = bytearray(code)
    print('BODY',crate,hex(offset),hex(pc),hex(f['end']),section,code.hex(),actual.hex(),digest(actual))
    for k,name,slot in fields:
        placed[k:k+4] = delta(slot-pc-k-4)
        print('GOT',hex(pc+k),name,hex(slot),actual[k-2:k+4].hex())
        require(delta(slot+8-pc-k-4) != actual[k:k+4])
    compare(actual,placed,[0]+[x[0] for x in fields])
    compare(record(node,b),cie,[16])
    t = record(node,a)
    pred = s[:4]+delta(a+4-b)+delta(pc-a-8)+s[12:]
    compare(t,pred,[0,4,8,12,16,17])
    print('FDE',hex(a),hex(b),s.hex(),t.hex(),digest(t))
    stats[crate] += 1
    stats['fields'] += len(fields)
    stats['code'] += len(code)
    stats['code_raw'] += sum(x==y for x,y in zip(code,actual))
    stats['frames'] += len(t)
    stats['frame_raw'] += sum(x==y for x,y in zip(s,t))
print(dict(stats))
require(stats['tested'] == 1417 and stats['fields'] == 43)
require(stats['code'] == 2680 and stats['frames'] == 840)
require(len(accepted[0x5c72e30]) == 1 and slots['close'] == [0x64dfe78])
print('PASS 23 bodies and FDEs, wrong adjacent GOT slot and field mutations rejected')
