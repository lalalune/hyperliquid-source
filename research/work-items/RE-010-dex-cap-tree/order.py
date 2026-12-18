"""RE-010 #3920. Nested Order and Outcome via the two DEX cap callers and their Debug vtable."""
import os
import re
import subprocess
import sys

import display
from tree import literal
from display import HERE, Path, digest, e, json, require, struct

ORDER = 0x41c9b70
TABLE = 0x7c63cc
ADAPTER = 0x41c6920
PRICE = 0x44dbe80
STRING = 0x44dbf70
OUTCOME = 0x41cad80
OUTCOME_REF = 0x41c6910
TABLES = {TABLE: (ORDER,35,27), 0x7c6450: (OUTCOME,6,10)}
TIME_GATE = HERE.parent/'RE-007-node115-dex-registry-time-gate/probe'
STAMP = 0x3d526f0
TABLES.update({0x7d0160:(0x44e5f40,9,6), 0x7c639c:(0x41c8ab0,6,12)})
TABLES.update({0x46d76c:(0x167e9d0,893,4), 0x46d78c:(0x167fa70,852,4)})
TABLES.update({0x46d690:(0x167bc20,152,5), 0x46d6a4:(0x167c040,149,5),
               0x46d77c:(0x167eed0,365,4)})
SLOTS = {
    0x64e1eb0: (0x167dae0, '8Big32x4010mul_digits'),
    0x64e1f30: (0x5c826c0, '17rust_begin_unwind'),
    0x64e1810: (0x1680d35, '19assert_failed_inner'),
    0x64e0b10: (0x1688780, '9ArgumentsNtB5_7Display'),
    0x64df570: (0x16817e0, '16slice_index_fail'),
    0x64df6b8: (0x1680e80, '9panic_fmt'),
    0x64df878: (0x1681d60, 'panic_const_div_by_zero'),
    0x64e1e68: (0x167bbeb, '13assert_failedyy'),
    0x64e1eb8: (0x167de30, '8Big32x408mul_pow2'),
    0x64e1f50: (0x1685bd0, '6dragon9mul_pow10'),
    0x64df620: (0x1680cbf, 'panic_bounds_check'),
    0x64e02e0: (0x1688c00, '3num3implNtB9_7Display3fmt'),
    0x64df730: (0x1680e60, 'panicking5panic'),
    0x64e1e70: (0x1682ee0, 'grisu16format_exact'),
    0x64e1e80: (0x1683960, 'dragon12format_exact'),
    0x64e1e88: (0x16832f0, 'grisu19format_shortest'),
    0x64e1e90: (0x16848f0, 'dragon15format_shortest'),
    0x64e1e78: (0x1680eb0, 'digits_to_dec_str'),
    0x64e1ee0: (0x1681020, '14do_count_chars'),
    0x64e00a0: (0x1686bd0, '9write_str'),
    0x64e2288: (0x5bd7df0, 'support..Eth$u20'),
    0x64dfa40: (0x167e150, '9DebugList5entry'),
    0x64dfad0: (0x167d950, 'DebugStruct5field'),
    0x64eaaf0: (0x44e5f40, 'support..Event$u20'),
    0x64ea670: (0x41c8ab0, 'support..BorrowLendError$u20'),
    0x64e5a68: (0x44e5c20, 'support..Usd$u20'),
    0x64e0270: (0x1688a20, '3num'),
    0x64e0a98: (0x1689420, '3num'),
    0x64e0ae0: (0x150d0c0, 'support..Account$u20'),
    0x64e0b78: (0x5bb78a0, 'primitive_types..H160'),
    0x64ec1a8: (0x5bb7fe0, 'primitive_types..H160'),
    0x64e1158: (0x1628bc0, 'NaiveDate$u20$as$u20$core..fmt..Debug'),
    0x64e1160: (0x162a760, 'NaiveTime$u20$as$u20$core..fmt..Debug'),
    0x64ea678: (OUTCOME, 'support..Outcome$u20'),
    0x64e80f0: (ORDER, 'support..S$u20'),
    0x64df6f0: (0x1680500, '4core3fmt5write'),
    0x64e0a78: (0x1688740, '5floatd'),
    0x64df720: (0x167fa70, '9Formatter3pad'),
    0x64dfa00: (0x167e9d0, 'pad_integral'),
}


def chrono_deps(cache, remap=False):
    target = cache/('remap-time' if remap else 'time-target')
    env = dict(os.environ,CARGO_BUILD_JOBS='5',CARGO_TARGET_DIR=str(target))
    if remap:
        vendor = e.ROOT/'src/node115-base/vendor/chrono-0.4.38'
        env['CARGO_ENCODED_RUSTFLAGS'] = (
            f'--remap-path-prefix={vendor}=/home/ubuntu/hl/code_Mainnet/z_vendor/chrono'
        )
    subprocess.run(['cargo','+1.95.0','build','--release','--offline','--locked','--quiet'],
                   cwd=TIME_GATE,check=True,
                   env=env)
    for name in ('Cargo.toml','Cargo.lock'):
        print(name, digest((TIME_GATE/name).read_bytes()))
    return target/'release/deps'


def outcome(src):
    # Reuse action-wire's ten observed literals with exhaustive enum dispatch.
    block = src.split('fn outcome(')[1].split('_ => None')[0]
    literals = re.findall(r'(\d+) => Some\((".*")\)', block)
    require([int(i) for i,_ in literals]==list(range(10)), 'outcome arms')
    variants = ','.join('V'+i for i,_ in literals)
    arms = ','.join('Self::V'+i+'=>f.write_str('+t+')' for i,t in literals)
    item = ('pub enum Outcome{'+variants+'} impl Display for Outcome{ '
            'fn fmt(&self,f:&mut fmt::Formatter)->fmt::Result{match self{'+arms+'}}}')
    return src.replace('nested!(Outcome, outcome);',item)


def source(src, paired):
    src = outcome(src).replace('pub struct Timestamp([u32; 3]);',
                               'pub type Timestamp=chrono::NaiveDateTime;')
    src = src.replace('opaque!(Timestamp);','')
    order = (HERE/'order.rs').read_text()
    if not paired:
        order = order.replace('V6(bid, ask)', 'V6(x, y)').replace('let (x, y) = (bid, ask);', '')
    # Use the same formatter for numeric payloads in both enums. Keep scalar constants.
    start = src.index('pub enum L1Error')
    end = src.index('impl Display for L1Error')
    src = src[:start] + re.sub(r'\bf64\b', 'Price', src[start:end]) + src[end:]
    return src.replace('pub enum S { U0, U1, A(String), U3 }', order).replace('opaque!(S);', '')


def negative(img, funcs, inputs):
    (obj, sec), = [v[0] for k,v in funcs.items() if 'support..S$u20' in k]
    body = sec.data()
    raw = img.read(ORDER,1003)
    mask = {i for r in obj.get_section_by_name('.rela'+sec.name).iter_relocations()
            for i in range(r['r_offset'],r['r_offset']+4)}
    diff = [i for i in range(len(raw)) if i not in mask and raw[i]!=body[i]]
    require(len(body)==1003 and diff==list(range(720,727)), 'direct bindings')
    print('unpaired', len(body), 'unmasked differences', diff)
    return dict(inputs=inputs,source=digest(body),diff=diff,bytes=body[719:728].hex())


def table(obj, section, text, node, base):
    va, _, count = TABLES[base]
    links = e.relas(obj,section)
    require(len(links)==count and section.data()==bytes(count*4), 'jump table')
    entries = []
    for i,(off,kind,add,_,target) in enumerate(links):
        require((off,kind,target.name)==(4*i,2,text.name), 'jump table RELA')
        addr = va + add - off
        require(va<=addr<va+text.data_size, 'arm outside function')
        entries.append(addr-base)
    packed = struct.pack(f'<{count}i',*entries)
    raw = e.read(node,base,count*4,'.rodata')
    unique = 3 if base in (0x46d76c,0x46d77c,0x46d78c) else count
    require(packed==raw and len(set(entries))==unique, 'jump cases')
    for i in range(count):
        changed = bytearray(packed)
        changed[4*i] ^= 1
        require(changed!=raw, 'case mutation')
    return entries


def digit_pairs(out):
    # ThinLTO imports an external reference into the u8 formatter.
    definitions = []
    for path in out.glob('caps.*.rcgu.o'):
        with path.open('rb') as file:
            obj = e.ELFFile(file)
            for sym in obj.get_section_by_name('.symtab').iter_symbols():
                if sym['st_size'] not in (1,2,16,32,48,200) or not sym.name.startswith('anon.'):
                    continue
                offset = sym['st_value']
                data = obj.get_section(sym['st_shndx']).data()[offset:offset+sym["st_size"]]
                if sym['st_size'] in (32,48):
                    sec = obj.get_section(sym['st_shndx'])
                    if sec.name=='.data.rel.ro.'+sym.name and offset==0 and sec.data_size==sym['st_size']:
                        definitions.append((sym.name,(data,[r[:4] for r in e.relas(obj,sec)])))
                elif sym['st_size'] in (1,2,16) or data==''.join(f'{i:02}' for i in range(100)).encode():
                    definitions.append((sym.name,data))
    return dict(definitions)


def compare(node, frames, relative, funcs, parent, digits, extra=None):
    names = {}
    for field in parent:
        va = field['referent']
        if va in (ADAPTER, OUTCOME_REF, STAMP, PRICE, STRING, 0x46dd820, 0x46dd7f0):
            name = field['symbol'].removeprefix('.text.')
            require(names.setdefault(va,name)==name, 'ambiguous parent edge')
    require(len(names)==7, 'seven reference adapters')
    for adapter,slot in ((ADAPTER,0x64e80f0),(OUTCOME_REF,0x64ea678)):
        (unit,text), = funcs[names[adapter]]
        edge, = e.relas(unit,text)
        target = SLOTS[slot][0]
        names[target] = edge[3]
        require(edge[:3]==(5,9,-4) and relative[slot]==target, 'enum reference')
    if extra:
        extra(names, funcs, parent)
        vec, = funcs[names[0x3d81950]]
        tab, = [s for off,k,a,s,_ in e.relas(*vec) if (off,k,a)==(78,2,-4)]
        data, methods = digits[tab]
        (off,kind,add,sym), = methods
        require((off,kind,add)==(24,1,0) and 'Debug' in sym, 'byte Debug reference')
        names[0x46dca60] = sym.removeprefix('.text.')
        # Follow the actual imported vtable definition, including its write_fmt cycle.
        perp, = funcs[names[0x38db4d0]]
        pad, = [s for off,k,a,s,_ in e.relas(*perp) if (off,k,a)==(206,2,-4)]
        for va,method in zip((0x1686bd0,0x1686b70,0x168aa10), digits[pad][1], strict=True):
            names[va] = method[3].removeprefix('.text.')
        for entry,selector in ((0x167e150,'9DebugList5entry'),(0x167d950,'11DebugStruct5field'),
                               (0x167fa70,'9Formatter3pad'),(0x167e9d0,'9Formatter12pad_integral'),
                               (0x1686260,'pad_integral12write_prefix'),(0x1681020,'14do_count_chars')):
            names[entry], = [s for s in funcs if s.endswith(selector)]
        for slot in (0x64e1158,0x64e1160,0x64e02e0,0x64e1e78):
            entry,selector = SLOTS[slot]
            names[entry], = [s for s in funcs if selector in s]
        for entry,selector in ((0x167bc20,'float_to_decimal_common_exactdE'),
                               (0x167c040,'float_to_decimal_common_shortestdE'),
                               (0x167eed0,'19pad_formatted_parts'),(0x167f130,'21write_formatted_parts')):
            names[entry], = [s for s in funcs if selector in s]
        for entry,selector in ((0x1682ee0,'grisu16format_exact_opt'),
                               (0x16832f0,'grisu19format_shortest_opt'),
                               (0x1683960,'dragon12format_exact'),(0x16848f0,'dragon15format_shortest'),
                               (0x1686300,'14possibly_round'),(0x1680e60,'panicking5panic'),
                               (0x1680cbf,'panicking18panic_bounds_check')):
            names[entry], = [s for s in funcs if s.endswith(selector)]
        for slot in (0x64e1eb0,0x64e1eb8,0x64e1f50,0x64df6b8,0x64df878,
                     0x64df570,0x64e1e68,0x64e1810,0x64e0b10):
            entry,selector = SLOTS[slot]
            names[entry], = [s for s in funcs if selector in s]
        for va,selector in ((0x16873d0,'3fmtRyNtB6_5Debug3fmtB8_'),
                            (0x1687590,'3fmtReNtB6_7Display3fmtB8_'),
                            (0x1687260,'3fmtRDNtB6_5DebugEL_Bx_3fmtB8_')):
            names[va], = [s for s in funcs if s.endswith(selector)]
        imports = {0x64df508:'memcpy',0x64df750:'memset'}
        dyn = node.get_section_by_name('.dynsym')
        found = [(r['r_offset'],r['r_info_type'],r['r_addend'],
                  dyn.get_symbol(r['r_info_sym']).name)
                 for r in node.get_section_by_name('.rela.dyn').iter_relocations()
                 if r['r_offset'] in imports]
        require(sorted(found)==[(addr,6,0,imports[addr]) for addr in sorted(imports)],
                'memory imports')
        require(len(set(names.values()))==len(names),'unique formatter names')
    matches = {}
    for va,name in names.items():
        (obj,sec), = funcs[name]
        frame = frames[va]
        body = sec.data()
        raw = e.read(node,va,frame['end']-va,'.text')
        require(len(body)==len(raw), ('size', hex(va),len(body),len(raw)))
        tab = obj.get_section_by_name('.rela'+sec.name)
        symtab = obj.get_section_by_name('.symtab')
        fields = []
        placed = bytearray(body)
        record = dict(frame=frame,symbol=name,body=body.hex(),target=digest(raw),fields=fields)
        for r in (tab.iter_relocations() if tab else ()):
            sym = symtab.get_symbol(r['r_info_sym'])
            ndx = sym['st_shndx']
            ref = obj.get_section(ndx) if isinstance(ndx,int) else None
            label = sym.name or ref.name
            off,kind = r['r_offset'],r['r_info_type']
            dst = e.destination(raw,va,off)
            require(r['r_addend']==-4 and body[off:off+4]==bytes(4), 'RELA')
            field = dict(offset=off,kind=kind,width=4,addend=-4,symbol=label,destination=dst)
            if extra and dst in imports:
                require(kind==9 and ndx=='SHN_UNDEF' and label==imports[dst], 'memory helper')
                field['glob_dat'] = imports[dst]
            elif dst==0x64e1f48:
                require(va in (0x1682ee0,0x16832f0) and kind==9 and
                        label.endswith('grisu12CACHED_POW10') and relative[dst]==0x478770 and
                        sym['st_value']==0 and sym['st_size']==1296 and
                        ref.data()==e.read(node,0x478770,1296,'.rodata'), 'cached powers')
                field.update(data=ref.data().hex(),data_va=relative[dst])
            elif dst in SLOTS:
                require(sym['st_value']==0, 'GOT symbol offset')
                entry,fragment = SLOTS[dst]
                if entry in names:
                    require(label==names[entry], 'adapter target')
                require(kind==9 and fragment in label and relative[dst]==entry and
                        entry in frames, ('slot',hex(dst),label))
                field['referent'] = entry
            elif dst in (0x167c040,0x167bc20):
                suffix = 'shortest' if dst==0x167c040 else 'exact'
                require(va in (0x46dd7b0,0x1688740) and kind==4 and dst in frames and
                        (not extra or label.removeprefix('.text.')==names[dst]) and
                        'float_to_decimal_common_'+suffix in label, 'float tail call')
            elif dst==0x479368:
                require((va,off,kind,sym['st_value'])==(0x1680d35,37,2,0) and
                        ref.data()==bytes(12), 'assertion selector')
                offsets = struct.unpack('<3i',e.read(node,dst,12,'.rodata'))
                labels = []
                for i,((o,k,a,s,t),delta,expected) in enumerate(zip(
                        e.relas(obj,ref),offsets,(b'==',b'!=',b'matches'),strict=True)):
                    require((o,k,a)==(4*i,2,4*i) and t.data()==expected and
                            not e.relas(obj,t), 'assertion case')
                    addr = 0x46e9e1 + 2*i
                    require(delta==addr+a-(dst+o), 'PC32 assertion displacement')
                    require(e.read(node,addr,len(expected),'.rodata')==expected,
                            'assertion label')
                    wrong = dst + offsets[(i+1)%3]
                    require(e.read(node,wrong,len(expected),'.rodata')!=expected,
                            'swapped label control')
                    labels.append((o,k,a,s,addr,expected.hex()))
                field.update(labels=labels,offsets=offsets)
            elif dst in (0x64078f8,0x64788c0,0x64821e0,0x6407720):
                require(kind==2 and sym['st_value']==0,'Debug vtable field')
                if dst==0x6407720:
                    require((va,off)==(0x167bbeb,34), 'assertion vtable edge')
                    data,methods = ref.data(),[r[:4] for r in e.relas(obj,ref)]
                    require(struct.unpack('<4Q',data)==(0,8,8,0), 'u64 reference')
                    slots = [(0x16873d0,names[0x16873d0])]
                elif dst==0x64821e0:
                    require(va==0x3d81950 and off==78, 'byte vtable edge')
                    data,methods = digits[label]
                    slots = [(0x46dca60,names[0x46dca60])]
                elif dst==0x64078f8:
                    require((va,off) in ((0x38db4d0,206),(0x167e150,199),
                                         (0x167d950,284),(0x168aa10,9)) and label==pad,
                            'PadAdapter edge')
                    data,methods = digits[label]
                    slots = [(0x1686bd0,'write_str'),(0x1686b70,'write_char'),(0x168aa10,'write_fmt')]
                    require(all('PadAdapter' in m[3] for m in methods),'PadAdapter type')
                else:
                    require(va==0x3c4cda0 and off==74,'asset vtable edge')
                    data,methods = ref.data(),[r[:4] for r in e.relas(obj,ref)]
                    slots = [(0x38db4d0,names[0x38db4d0])]
                    require(methods[0][3].removeprefix('.text.')==names[0x38db4d0],'asset method')
                require(len(data)==24+8*len(slots) and
                        data==e.read(node,dst,len(data),'.data.rel.ro'),'vtable layout')
                require(not any(dst+i in relative for i in (0,8,16)), 'vtable header')
                for i,((entry,frag),(o,k,a,target)) in enumerate(zip(slots,methods,strict=True)):
                    require((o,k,a)==(24+8*i,1,0) and frag in target and
                            relative[dst+o]==entry and entry in frames and
                            target.removeprefix('.text.')==names[entry], 'method placement')
                field.update(vtable=data.hex(),methods=methods,slots=slots)
            elif dst in (0x46eadc,0x46e84e,0x46e7c4,0x46e7c5,0x46e7c2,0x46e84d,0x46e92e,0x46e84c,0x450b60):
                data=digits[label]
                size=16 if dst==0x450b60 else 2 if dst in (0x46e7c5,0x46e7c2,0x46e92e) else 1
                require(kind==2 and data==e.read(node,dst,size,'.rodata'), 'Debug constants')
                field['data']=data.hex()
            elif dst in (0x455d40,0x4790cd,0x46ea12):
                size = {0x455d40:16,0x4790cd:2,0x46ea12:200}[dst]
                require(kind==2 and label in digits and
                        digits[label]==e.read(node,dst,size,'.rodata'), ('digit data',label))
                field['data'] = digits[label].hex()
            elif dst in (0x455d90,0x455ff0,0x451220):
                start = sym['st_value']
                data = ref.data()[start:start+16]
                require(kind==2 and ref.name=='.rodata.cst16' and start%16==0 and
                        data==e.read(node,dst,16,'.rodata'), 'character masks')
                field.update(data=data.hex(),source_offset=start)
            elif ref and ref.name.startswith('.data.rel.ro.'):
                require(dst in relative, 'panic path pointer')
                require(kind==2 and sym['st_value']==0 and ref.data_size==24, 'panic Location')
                field['location'] = literal(obj,ref,node,dst,relative)
                field['record'] = ref.data().hex()
                field['path_va'] = relative[dst]
            elif dst in TABLES:
                require(kind==2 and (va,off)==TABLES[dst][:2] and sym['st_value']==0,
                        'enum table reference')
                record['cases'] = table(obj,ref,sec,node,dst)
            elif dst in names:
                require(kind==(4 if dst in (0x46dcde0,0x1686260,0x167eed0,0x167f130,0x1686300) else 2) and label.removeprefix('.text.')==names[dst] and
                        sym['st_value']==0, 'formatter reused from parent')
            else:
                require(kind==2 and ref.name.startswith('.rodata'), 'data binding')
                start = sym['st_value']
                size = sym['st_size'] or ref.data_size
                data = ref.data()[start:start+size]
                require(size>0 and len(data)==size and data==e.read(node,dst,size,'.rodata'), ('literal',hex(dst)))
                if dst==0x479378:
                    require(va==0x1680d35 and struct.unpack('<3Q',data)==(2,2,7),
                            'assertion label lengths')
                field['data'] = data.hex()
            fields.append(field)
            struct.pack_into('<i',placed,off,dst-va-off-4)
        c = e.bp.compare(body,raw,fields)
        require(c['relocation_qualified'] and placed==raw, ('placement',hex(va)))
        if fields:
            require(not e.bp.compare(body,raw,fields[1:])['relocation_qualified'], 'missing field')
        else:
            require(va in (0x1680500,0x1686260,0x1687260) and body==raw, 'raw core write')
        require(not e.bp.compare(body,bytes([raw[0]^1])+raw[1:],fields)['relocation_qualified'],'opcode')
        for field in fields:
            off = field['offset']
            bad = bytearray(raw)
            bad[off] ^= 1
            require(e.bp.compare(body,bad,fields)['relocation_qualified'] and
                    e.destination(bad,va,off)!=field['destination'], 'redirect')
        record.update(raw_equal=c['raw_equal_bytes'],unwind=e.unwind(node,frame,name,obj,sec))
        matches[hex(va)] = record
        print(hex(va),len(body),record['raw_equal'],len(fields),c['non_relocation_bytes'])
    order = matches[hex(ORDER)]
    require(len(order['cases'])==27 and len(order['fields'])==38,'all arms')
    require(sum('data' in r for r in order['fields'])==28, 'order literals')
    for dest, count in ((PRICE,3),(STRING,1),(0x64df6f0,4),(0x64e0a78,1)):
        require(sum(r['destination']==dest for r in order['fields'])==count,'formatter multiplicity')
    outcome_row = matches[hex(OUTCOME)]
    require(len(outcome_row['cases'])==10 and len(outcome_row['fields'])==11 and
            sum('data' in r for r in outcome_row['fields'])==10, 'outcome literals')
    require([(r['offset'], r['destination']) for r in matches[hex(STAMP)]['fields']]==
            [(15,0x64e1158),(71,0x64e1160)], 'date then time')
    return matches


if __name__=='__main__':
    result = display.run(Path(sys.argv[1]).resolve(), sys.modules[__name__])
    path = HERE/'order.json'
    if sys.argv[2:]==['--write']:
        path.write_text(result)
    require(result==path.read_text(),'order replay')
    print('PASS repeat cap, Display, Order, Outcome and seven adapters')
