"""Place the combined archive range probe before reading any comparison operands."""
from pathlib import Path
from io import BytesIO
import json
import struct
import sys
from capstone.x86 import X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = '636f5ad4768ce4760ec783a4c3c56e9799c9eb8f'
# Reuse digest validation, ELF and LSDA readers from the point poll probe.
sys.path.insert(0, str(HERE.parent/'RE-011-node115-i3922-step2-a'))
from verify import (SHA, MD, digest, check, only, frame, lsda_sites, raw, ro, rova,
                    relocs, i32, index, region, dyn, got, imports)

POLL, DROP, TASK, JOIN, FORMAT = 0x2a0acc0, 0x29e7380, 0x29ec150, 0x29b0880, 0x2a02770
SYMBOLS = {
    POLL: '5mybin8complete28_',
    DROP: '94drop_in_place$LT$mybin..reader..Reader..range_query_inclusive',
    TASK: '217drop_in_place$LT$mybin..lu..background',
    JOIN: '5mybin2lu10join_error',
    FORMAT: '5mybin2lu10diagnostic',
}
COUNTS = {POLL: 44, DROP: 7, TASK: 2, JOIN: 10, FORMAT: 3}
ROLES = {
    '_rjem_malloc': 0x6355830, '_rjem_sdallocx': 0x635de30,
    '12handle_error': 0x141e264, 'panic_in_cleanup': 0x1680cab,
    '34panic_const_async_fn_resumed_panic': 0x1681e80,
    '28panic_const_async_fn_resumed': 0x1681e60, '9drop_slow': 0x1697b60,
    'format_inner': 0x141e3a0, '44_$LT$$RF$T$u20$as$u20$core..fmt..Display': 0x24a7c50,
    '14spawn_blocking': 0x2b3daa0, 'JoinHandle$LT$T$GT$': 0x2e4a980,
    '42drop_in_place$LT$mybin..reader..Reader$GT$': 0x29f5570,
    'mybin..Row$u20$as$u20$core..ops..drop': 0x230e6e0,
    'JoinError$u20$as$u20$core..fmt..Display': 0x5ce1860,
    '59drop_in_place$LT$tokio..runtime..task..error..JoinError': 0x29e25b0,
}
W = {int(k, 16): v for k, v in json.loads((HERE/'witnesses.json').read_text(encoding="utf-8")).items()}


def extract(folder):
    found, sizes = {}, {}
    objects = {}
    for path in sorted(folder.glob('mybin.mybin.*.rcgu.o')):
        blob = path.read_bytes()
        objects[path.name] = digest(blob)
        obj = ELFFile(BytesIO(blob))
        check(obj['e_type'] == 'ET_REL' and obj['e_machine'] == 'EM_X86_64', 'object type')
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type'] != 'STT_FUNC' or not isinstance(sym['st_shndx'], int):
                continue
            name = sym.name
            if 'anyhow..Error$GT$3msg' in name:
                sizes[name] = sym['st_size']
            for va, marker in SYMBOLS.items():
                if marker in name:
                    sec = obj.get_section(sym['st_shndx'])
                    check(va not in found and sym['st_value'] == 0 and
                          sym['st_size'] == sec.data_size and sec.name.endswith(name), 'whole STT_FUNC')
                    found[va] = obj, sec, name, path.name
    check(set(found) == set(SYMBOLS) and len(objects) == 16, 'consumer objects')
    return found, sizes, objects


def witness(va):
    row = W[va]
    check(va not in SYMBOLS, 'comparison body used as donor')
    blob = raw(va, row['end'] - va)
    check(digest(blob) == row['target_body_sha256'], 'donor digest')
    ops = list(MD.disasm(blob, va))
    check(sum(i.size for i in ops) == len(blob), 'partial donor')
    return ops


def references():
    # Adjacent poll bounds the three arrays. Point poll disambiguates shared
    # source locations. A different JoinError adapter selects the colon literal.
    out = {}
    for va, sites in [(0x2a0b330, [0x2a0b35d]), (0x2a90e10, [0x2a90e3d]),
                      (0x2a191e0, [0x2a19342, 0x2a19500, 0x2a1950f])]:
        ops = witness(va)
        for pc in sites:
            i = only(i for i in ops if i.address == pc)
            check(i.mnemonic == 'lea' and i.operands[1].mem.base == X86_REG_RIP, 'donor lea')
            if va == 0x2a0b330:
                j = ops.index(i)
                check([x.mnemonic for x in ops[j+1:j+4]] == ['movsxd','add','jmp'], 'dispatch')
            out[pc] = dict(owner=va, instruction=i.bytes.hex(), base=pc+i.size+i.disp)
    return out


def descriptor(obj, sec, donors):
    off, kind, add, sym, val, literal = only(relocs(obj, sec))
    data = sec.data()
    check((off, kind) == (0, 1) and data[:8] == bytes(8) and len(data) in (16,24), 'descriptor')
    n = struct.unpack_from('<Q', data, 8)[0]
    text = literal.data()[val+add:val+add+n]
    check(len(text) == n and n and literal.name.startswith('.rodata'), 'descriptor length')
    hits = [a for a, b in dyn.items() if a in region('.data.rel.ro') and b >= rova
            and ro.startswith(text, b-rova) and raw(a+8, len(data)-8) == data[8:]]
    choices = hits
    if len(hits) != 1:
        check(len(hits) == 4 and text == b'base/src/lu.rs', 'duplicate descriptor')
        choices = [a for a in hits if any(d['owner'] == 0x2a191e0 and d['base'] == a
                                       for d in donors.values())]
    base = only(choices)
    return dict(base=base, raw=data.hex(), pointer_relocation=[off, kind, add, sym, val],
                literal=text.decode(), relative_addend=dyn[base], choices=hits)


def place(blob, va, fields):
    # PC32/PLT32/GOTPCREL use S+A-P. FDE backlink is P-CIE.
    result = bytearray(blob)
    end = 0
    for f in fields:
        p = f['offset']
        check(end <= p <= len(blob)-4, 'overlapping fields')
        if f['kind'] == 'backlink':
            check(i32(blob,p) == f['input'], 'bad CIE backlink')
            value = va+p-f['base']
        else:
            check(blob[p:p+4] == bytes(4) and f['kind'] in (2,4,9), 'RELA field')
            value = f['base'] + f['addend'] - (va+p)
        struct.pack_into('<i', result, p, value)
        end = p+4
    return bytes(result)


def contribution(owner, kind, va, blob, fields, **metadata):
    return dict(owner=owner, kind=kind, address=va, length=len(blob), raw=blob.hex(),
                placed=place(blob, va, fields).hex(), fields=fields, **metadata)


def table(obj, ref, code, donors, ops):
    blob = ref.data()
    check(blob == bytes(48), 'three four-cell tables')
    base = donors[0x2a0b35d]['base'] - len(blob)
    fields, arms = [], []
    for off, k, a, name, val, sec in relocs(obj, ref):
        check((off,k,val,sec.name) == (4*len(fields),2,0,code.name), 'table field')
        dest = POLL + a - off%16
        check(dest in ops, 'dispatch boundary')
        fields.append(dict(offset=off, kind=k, name=name, base=POLL, addend=a))
        arms.append(hex(dest))
    check(len(arms) == 12 and len(set(arms)) == 12, 'dispatch targets')
    return contribution(POLL, 'table', base, blob, fields, arms=arms)


def code_rows(found, sizes, donors):
    linked = {name: va for va, (_, sec, sym, _) in found.items() for name in (sym,sec.name)}
    for va in SYMBOLS:
        obj, sec, name, path = found[va]
        blob = sec.data()
        ops = {i.address:i for i in MD.disasm(blob, va)}
        check(len(blob) == W[va]['end']-va and sum(i.size for i in ops.values()) == len(blob),
              'compiler extent')
        fields, data = [], {}
        for off, k, a, sym, val, ref in relocs(obj, sec):
            ins = only(i for i in ops.values() if i.address+i.size == va+off+4)
            if k == 4:
                check(ins.mnemonic in ('call','jmp') and ins.imm_size == 4, 'branch')
            else:
                check(k in (2,9) and ins.disp_size == 4 and ins.disp_offset+4 == ins.size and
                      any(x.type == X86_OP_MEM and x.mem.base == X86_REG_RIP for x in ins.operands),
                      'RIP-relative operand')
            check(a == {0xe5:12,0x121:28}.get(off,-4) if va == POLL else a == -4, 'addend')
            if ref and ref.name.startswith('.rodata._ZN'):
                check(va == POLL and val == 0, 'table reference')
                if sym not in data:
                    row = table(obj, ref, sec, donors, ops)
                    yield row
                    data[sym] = dict(base=row['address'])
                base = data[sym]['base']
            elif ref and ref.name.startswith('.data.rel.ro.'):
                check(val == 0, 'descriptor offset')
                if sym not in data:
                    data[sym] = descriptor(obj, ref, donors)
                base = data[sym]['base']
            elif ref and ref.name == '.rodata.str1.1':
                label = only(obj.get_section_by_name('.symtab').get_symbol_by_name(sym))
                text = ref.data()[val:val+label['st_size']]
                count = ro.count(text)
                check(text.endswith(b'\0') and (va,count) in [(POLL,1),(JOIN,38)], 'format bytes')
                base = rova+ro.index(text) if va == POLL else donors[0x2a90e3d]['base']
                check(ro.startswith(text,base-rova), 'format reference')
                data[sym] = dict(base=base, raw=text.hex(), copies=count)
            elif sym in imports:
                base = imports[sym]
            elif sym in linked:
                check(k == 4 and not val, 'internal edge')
                base = linked[sym]
            elif sym in sizes:
                base = only(addr for addr in (0x2a02000,0x2a02070) if W[addr]['end']-addr == sizes[sym])
            else:
                role = only(addr for key,addr in ROLES.items() if key in sym)
                check(not val and role in W, 'role')
                base = only(got[role]) if k == 9 else role
            fields.append(dict(offset=off, kind=k, name=sym, base=base, addend=a,
                               pc=hex(ins.address), effective=hex(base+a+4), relative=dyn.get(base)))
        check(len(fields) == COUNTS[va], 'field count')
        yield contribution(va, 'text', va, blob, fields, symbol=name, object=path, data=data)


def frames(found):
    ordered = sorted(index.values())
    for va, (obj, sec, name, _) in found.items():
        eh = obj.get_section_by_name('.eh_frame')
        refs = [(o,k,a,s,v) for o,k,a,s,v,_ in relocs(obj,eh)]
        off = only(o for o,k,a,s,v in refs if (k,a,s,v) == (2,0,sec.name,0))-8
        blob = eh.data()[off:off+4+i32(eh.data(),off)]
        addr = index[va]
        n = ordered.index(addr)
        prev, nxt = ordered[n-1], ordered[n+1]
        check(len(blob) == nxt-addr and i32(blob,12) == sec.data_size, 'FDE extent')
        cie = prev+4-i32(raw(prev,8),4)
        check(prev+4+i32(raw(prev,4),0)==addr and cie==nxt+4-i32(raw(nxt,8),4), 'CIE donors')
        obj_cie = off+4-i32(blob,4)
        check(0 <= obj_cie < off and eh.data()[obj_cie+4:obj_cie+12] == raw(cie+4,8),
              'input CIE header')
        fields = [dict(offset=4,kind='backlink',base=cie,input=i32(blob,4)),
                  dict(offset=8,kind=2,addend=0,name=sec.name,base=va)]
        if blob[16] == 4:
            ls = obj.get_section_by_name('.gcc_except_table.'+name)
            check((off+17,2,0,ls.name,0) in refs and not list(relocs(obj,ls)), 'LSDA fields')
            # Hypothesis: the following FDE's LSDA immediately follows this contribution.
            check(raw(nxt+16,1) == b'\4' and raw(cie+8,6)==b'\1zPLR\0', 'FDE augmentation')
            upper = nxt+17+i32(raw(nxt,21),17)
            start = upper-ls.data_size
            yield contribution(va,'lsda',start,ls.data(),[],following=upper)
            fields.append(dict(offset=17,kind=2,addend=0,name=ls.name,base=start))
        else:
            check(blob[16] == 0 and raw(cie+8,4)==b'\1zR\0', 'zR')
        yield contribution(va,'fde',addr,blob,fields,neighbors=[prev,nxt])


def delta(a,b):
    return [i for i,(x,y) in enumerate(zip(a,b,strict=True)) if x!=y]


def compare(rows):
    code = {}
    for row in rows:
        va, size = row['address'],row['length']
        blob, placed = map(bytes.fromhex,(row['raw'],row['placed']))
        target = raw(va,size)
        row['target_sha256'] = digest(target)
        row['raw_sha256'] = digest(blob)
        row['placed_sha256'] = digest(placed)
        row['raw_differences'] = delta(blob,target)
        row['placed_differences'] = delta(placed,target)
        check(placed == target, f"{va:#x} residual {row['placed_differences']}")
        if row['kind']=='text':
            code[va] = placed
            prev = W[va]['prior_candidate']['source']
            path = ROOT/prev['path']
            buf = bytes.fromhex(path.read_text(encoding="utf-8")) if prev['encoding']=='hex' else path.read_bytes()
            old = buf[prev['offset']:prev['offset']+size]
            check(digest(old)==prev['body_sha256'], 'historic compiler input')
            row['prior_differences'] = delta(old,target)
            check(all(any(f['offset']<=i<f['offset']+4 for f in row['fields'])
                      for i in row['raw_differences']+row['prior_differences']), 'non-field delta')
            print(f"{va:#x} unplaced {size-len(row['raw_differences'])}, prior {size-len(row['prior_differences'])}, placed {size}/{size}, fields {len(row['fields'])}")
        elif row['kind']=='lsda':
            print(f'LSDA {va:#x} unplaced {size}, placed {size}/{size}')
            row['sites'] = lsda_sites(blob,row['owner'],code[row['owner']])
        else:
            print(f"{row['kind']} {va:#x} unplaced {size-len(row['raw_differences'])}, placed {size}/{size}")
    return code


def controls(rows):
    # Historical copies are intentionally plausible but wrong for these sites.
    alternatives = {0x2b3daa0:0x2b3ddb0, 0x2e4a980:0x2e4b3d0, JOIN:0x2a90e10,
                    DROP:0x29e6c90, TASK:0x29ec2f0, 0x29f5570:0x3d545e0,
                    FORMAT:0x2b41590, 0x29e25b0:0x2a98c30,
                    0x2a02000:0x2a02070, 0x2a02070:0x2a02000}
    flips, fields, redirects = 0, 0, []
    for row in rows:
        addr = row['address']
        blob = bytes.fromhex(row['raw'])
        expected = raw(addr,len(blob))
        fs = row['fields']
        def accepts(b, fields):
            try:
                return place(b,addr,fields) == expected
            except ValueError:
                return False
        check(not accepts(blob[:-1],fs) and not accepts(blob+b'\0',fs),'length control')
        if fs:
            check(place(blob,addr+1,fs) != expected,'wrong placement')
        for j,f in enumerate(fs):
            fields += 1
            check(not accepts(blob,fs[:j]+fs[j+1:]),'omission')
            def change(base):
                return fs[:j]+[dict(f,base=base)]+fs[j+1:]
            check(not accepts(blob,change(f['base']+1)), 'shift')
            if row['kind'] != 'text':
                continue
            base = f['base']
            others = [alternatives[base]] if base in alternatives else []
            item = row['data'].get(f['name'],{})
            others.extend(x for x in item.get('choices',[]) if x!=base)
            if item.get('copies')==38:
                literal = bytes.fromhex(item['raw'])
                pos = ro.find(literal)
                while pos>=0:
                    if rova+pos != base:
                        others.append(rova+pos)
                    pos = ro.find(literal,pos+1)
            if f['addend'] != -4:
                others.append(base-f['addend']-4)
            for other in others:
                alt = place(blob,addr,change(other))
                changes = delta(alt,expected)
                check(changes and all(f['offset']<=i<f['offset']+4 for i in changes),'wrong binding')
                redirects.append(dict(pc=f['pc'],alternative=hex(other),differences=changes))
        # Change every byte after placement, including those computed by RELA.
        placed = bytes.fromhex(row['placed'])
        for j,v in enumerate(placed):
            bad = placed[:j]+bytes([v^1])+placed[j+1:]
            check(place(blob,addr,fs)!=bad,'changed target')
            changed = blob[:j]+bytes([blob[j]^1])+blob[j+1:]
            check(not accepts(changed,fs),'changed compiler input')
            flips += 1
    print(f'PASS {flips} input and {flips} target byte flips, {fields} omissions and +1 shifts, {len(redirects)} alternate destinations, {2*len(rows)} extent controls')
    return dict(flips=flips,fields=fields,alternate_bindings=redirects,changed_extents=2*len(rows))


def withheld(found, sizes, rows):
    # Poison the comparison inputs to the placer, including the table in rodata.
    # The external reader also hashes the authenticated ELF at import time.
    from unittest.mock import patch
    spans = [(r['address'], r['address']+r['length']) for r in rows]
    check(len(spans)==14 and sum(b-a for a,b in spans)==2774, 'span coverage')
    check(all(b<=c for (_,b),(c,_) in zip(sorted(spans),sorted(spans)[1:])), 'overlap')
    original = raw
    for byte in [0, 204]:
        def read(va, n):
            data = original(va,n)
            for start,stop in spans:
                a,b = max(va,start)-va, min(va+n,stop)-va
                if a<b:
                    data = data[:a]+bytes([byte])*(b-a)+data[b:]
            return data
        with patch.dict(globals(),raw=read,ro=read(rova,len(ro))):
            check(all(raw(a,b-a)==bytes([byte])*(b-a) for a,b in spans), 'incomplete withholding')
            again = [*code_rows(found,sizes,references()), *frames(found)]
            check(rows == again, 'placement depended on compared bytes')
    print('PASS identical placements with all 14 spans withheld under both fills')


def negative(folder,variant):
    found, _, objects = extract(folder)
    if variant == 'single':
        obj,sec,name,path = found[JOIN]
        fields = [dict(offset=o,kind=k,addend=a,symbol=s) for o,k,a,s,_,_ in relocs(obj,sec)]
        check(sec.data_size==220 and len(fields)==9 and
              not any(x['symbol'].startswith('.Lanon.') for x in fields), 'single diagnostic')
        print('REJECT single diagnostic caller 220 vs 227, missing format reference')
        return dict(kind=variant,object_sha256=objects[path],symbol=name,
                    body=sec.data().hex(),fields=fields,extent=[220,227])
    obj,sec,name,path = found[POLL]
    eh=obj.get_section_by_name('.eh_frame')
    pos=only(o-8 for o,k,a,s,_,_ in relocs(obj,eh) if (k,a,s)==(2,0,sec.name))
    data=eh.data()[pos:pos+4+i32(eh.data(),pos)]
    target=bytes.fromhex(frame(POLL,1639)['data'])
    check(len(data)==88 and len(target)==84 and data[21:]==target[21:]+bytes(4),
          'terminal FDE control')
    print('REJECT terminal poll FDE 88 vs 84, four more trailing nop bytes')
    return dict(kind=variant,object_sha256=objects[path],symbol=name,
                object_fde=data.hex(),target_fde=target.hex(),extent=[88,84])


def run(folder):
    found, sizes, objects = extract(folder)
    donors = references()
    rows = [*code_rows(found,sizes,donors), *frames(found)]
    withheld(found,sizes,rows)
    for va,w in W.items():
        check(digest(raw(va,w['end']-va))==w['target_body_sha256'], 'witness')
    for va in SYMBOLS:
        frame(va,W[va]['end']-va)
    code = compare(rows)
    from paths import audit
    sites = only(r['sites'] for r in rows if r['kind']=='lsda' and r['owner']==POLL)
    behavior = audit(raw(POLL,len(code[POLL])),POLL,sites,MD,dyn,folder/'trace.tsv',check)
    tests = controls(rows)
    return dict(behavior=behavior, controls=tests, base=BASE, target_sha256=SHA, objects=objects, donors=donors, imports=imports,
                message_sizes=sizes, rows=rows)
