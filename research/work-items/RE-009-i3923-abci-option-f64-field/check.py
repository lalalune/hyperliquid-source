"""RE-009 #3923. Check the optional double writer, its two keys and unwind data."""
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
WORK = Path('research/work-items').resolve()
sys.path.insert(0, str(WORK/'RE-009-node115-abci-checkpoint-execution'))
from verify import SHA, Target, compare, operands, require, sha
sys.path.insert(0, str(WORK/'RE-009-node115-abci-rmp-f64-serialize-field'))
from record import functions, UNITS

VA = 0x3d34dd0
ROLES = ['write_str', 'serialize_f64', 'finish_grow', 'do_reserve_and_handle']


def one_frame(read, offset):
    return read(offset, 4+int.from_bytes(read(offset, 4), 'little'))


def object_frame(paths, symbol):
    found = []
    for path in paths:
        if symbol.encode() not in path.read_bytes():
            continue
        with path.open('rb') as stream:
            e = ELFFile(stream)
            tab = e.get_section_by_name('.symtab')
            for sym in tab.get_symbol_by_name(symbol) or []:
                idx = sym['st_shndx']
                if not isinstance(idx, int):
                    continue
                require(sym['st_size'] == 316 and sym['st_value'] == 0 and
                        sym['st_info']['type'] == 'STT_FUNC' and e['e_type'] == 'ET_REL', 'symbol')
                r = e.get_section_by_name('.rela.eh_frame')
                item, = [x for x in r.iter_relocations() if tab.get_symbol(x['r_info_sym'])['st_shndx'] == idx]
                require(item['r_info_type'] == 2 and item['r_addend'] == 0, 'frame relocation')
                raw = e.get_section_by_name('.eh_frame').data()
                off = item['r_offset'] - 8
                cie = off + 4 - struct.unpack_from('<I', raw, off+4)[0]
                found.append(tuple(one_frame(lambda p,n: raw[p:p+n], k) for k in (cie, off)))
    result, = found
    return result


def fields(folder):
    paths = sorted(folder.glob('app-*.rcgu.o'))
    (sym, body, refs), = [row for row in functions(paths, UNITS[0][2]) if 'rmp_serde' in row[0]]
    return paths, sym, body, refs


def candidate(folder):
    paths, sym, body, refs = fields(folder/'target/release/deps')
    cie, fde = object_frame(paths, sym)
    require(len(body) == 316 and len(refs) == 4 and fde[8:12] == bytes(4), 'extent')
    helpers = []
    for (r, name), role in zip(refs, ROLES):
        require(role in name and (r['width'], r['kind'], r['addend']) == (4,4,-4), role)
        (_, code, slots), = functions(paths, name.split('.llvm.')[0])
        helpers.append((role, code, [x for x,_ in slots]))
    files = ['probe/app/src/main.rs','probe/Cargo.lock','probe/Cargo.toml','rmps/src/encode.rs','rmp/src/encode/dec.rs']
    hashes = {f: sha((folder/f).read_bytes()) for f in files}
    return body, [r for r,_ in refs], cie, fde, helpers, hashes


def edges(t, start):
    b = t.body(start)
    return {i.address: d for i,d in operands(t.disassemble(start,b),start,start+len(b)).values()
            if i.mnemonic == 'call'}


def inputs(t):
    for caller, site, target in [(0x422ed40, 0x422ee82, 0x3c13960), (0x3c13960, 0x3c153ac, 0x3d35550)]:
        require(edges(t, caller)[site] == target, 'writer chain')
    require(t.read(0x3c1539d, 7) == bytes.fromhex('498d97381d0000'), 'pt base')
    data = []
    for start, site, key, reg, pos in [
        (0x3c13960, 0x3c15141, b'partial_liquidation_cooldown', 'rdx', 0x1cc0),
        (0x3d35550, 0x3d35586, b'pt', 'rsi', None),
        (0x3d35550, 0x3d357a3, b'prp', 'rsi', None),
        (0x3d35550, 0x3d357ca, b'PriorityRateDelayParams', 'rdx', None),
        (0x3d35550, 0x3d35a63, b'A', 'rdx', 16),
    ]:
        ins = t.disassemble(start,t.body(start))
        index, = [k for k,i in enumerate(ins) if i.address == site]
        key_ref = next(i for i in reversed(ins[:index]) if i.mnemonic=='lea' and i.op_str.startswith(reg+', [rip'))
        addr = key_ref.address + key_ref.size + key_ref.disp
        require(t.read(addr,len(key)) == key, 'field literal')
        before = ins[ins.index(key_ref):index]
        size_reg = 'edx' if reg=='rsi' else 'ecx'
        require(any(i.mnemonic=='mov' and i.op_str.split(',')[0]==size_reg and i.operands[1].imm==len(key)
                    for i in before), 'key length')
        if site == 0x3d357ca:
            require(edges(t,start)[site] == 0x419a000 and
                    any(i.op_str == 'r8d, 6' for i in before), 'delay params')
        else:
            require(edges(t,start)[site] == (VA if pos else 0x41c6110), 'edge')
        first = key_ref.address
        if pos:
            a,b = ins[ins.index(key_ref)-2:ins.index(key_ref)]
            require(a.op_str == f'r8, qword ptr [r15 + {pos:#x}]' and
                    b.op_str == f'xmm0, qword ptr [r15 + {pos+8:#x}]', 'tag/value pair')
            first = a.address
        data.append(dict(start=start, site=site, key=key.decode(), literal=addr,
                         tag_offset=pos, first=first, instructions=t.read(first,site+5-first).hex()))
    return data


def witnesses(t):
    # Choose destinations before consulting the optional field body.
    calls = edges(t, 0x44a7470)
    dests = []
    for length in (1270,486):
        addr, = {v for v in calls.values() if len(t.body(v)) == length}
        dests.append(addr)
    growth = list(edges(t, 0x3d51d10).values())
    require(len(growth)==4 and growth[0]==growth[1] and growth[2]==growth[3] and
            [len(t.body(d)) for d in growth[::2]] == [233,142], 'growth roles')
    return dests+growth[::2]


def place(code, refs, targets):
    placed = bytearray(code)
    for field, dest in zip(refs, targets, strict=True):
        off = field['offset']
        require(code[off:off+4]==bytes(4), 'nonempty slot')
        struct.pack_into('<i',placed,off,dest+field['addend']-VA-off)
    return bytes(placed)


def run(d):
    t = Target()
    print('RE-009 #3923 node #115', SHA)
    require((d/'a').resolve() != (d/'second').resolve(), 'build roots')
    a = candidate(d/'a')
    require(a == candidate(d/'second'), 'two-build drift')
    code, refs, cie, fde, helpers, hashes = a
    dests = witnesses(t)
    placed = place(code, refs, dests)
    body = t.body(VA)
    resolved = operands(t.disassemble(VA,body),VA,VA+len(body))
    require([(r['offset'],v) for r,v in zip(refs,dests)] ==
            [(off,v) for off,(_,v) in resolved.items()], 'destination readback')
    cmp = compare(code,body,refs)
    require(placed==body and cmp['relocation_qualified'] and len(body)==316, 'placement')
    hits = [v for v,row in t.fdes.items() if row['end']-v==316 and
            compare(code,t.body(v),refs)['relocation_qualified']]
    require(hits==[VA], 'FDE census')
    row = t.fdes[VA]
    native_frame = one_frame(t.read, row['fde'])
    adjusted = bytearray(fde)
    struct.pack_into('<Ii',adjusted,4,row['fde']+4-row['cie'],VA-row['fde']-8)
    require(row['lsda'] is None and one_frame(t.read,row['cie'])==cie and adjusted==native_frame, 'unwind')
    print('two builds', sha(code), 'unplaced', cmp['raw_equal_bytes'], '/316, fixed', cmp['equal_non_relocation_bytes'], '/300')
    print('FDE hits', list(map(hex,hits)), 'placed 316/316', sha(body), 'CIE/FDE',len(cie),len(fde))
    callers = inputs(t)
    for item in callers:
        print(hex(item['site']), item['key'], hex(item['literal']))
    support = []
    for (role,b,slots), target in zip(helpers,dests):
        native = t.body(target)
        result = compare(b,native,slots) if len(b)==len(native) else None
        print(role,hex(target),len(b),len(native), 'fixed equal',result and result['relocation_qualified'])
        support.append(dict(role=role,target=target,native_sha256=sha(native),native_length=len(native),
                            source=b.hex(),relocations=slots,comparison=result))
    controls = []
    for name in ('required','narrow'):
        _,_,b,rel = fields(d/name)
        require(len(b)!=316 or not compare(b,body,[r for r,_ in rel])['relocation_qualified'],name)
        controls.append(dict(name=name, code=b.hex(), length=len(b)))
        print(name,len(b),'rejected')
    for n in range(316):
        bad = bytearray(body)
        bad[n] ^= 1
        require(bad!=placed and compare(code,bad,refs)['relocation_qualified'] ==
                any(r['offset']<=n<r['offset']+4 for r in refs), 'mask sensitivity')
    for n in range(4):
        bad = dests.copy()
        bad[n]+=1
        require(place(code,refs,bad)!=body, 'destination')
    for changed in (body[:-1], body+b'\0'):
        try:
            compare(code, changed, refs)
        except ValueError as exc:
            require('extent' in str(exc), 'unexpected error')
        else:
            raise ValueError('bad extent accepted')
    print('316 bit flips, 4 wrong destinations and 2 length changes rejected')
    record = dict(start=VA,end=VA+316,frame=row,object_fde=fde.hex(),cie=cie.hex(),native_fde=native_frame.hex(),
                  object=code.hex(),source_body_sha256=sha(placed),target_body_sha256=sha(body),
                  comparison=cmp,relocations=refs,helpers=support,callers=callers,controls=controls)
    doc = dict(node115=SHA,inputs=hashes,records=[record])
    for name, data in [('census.json',(json.dumps(doc,indent=2, sort_keys=True)+'\n').encode()),('bodies.bin',placed)]:
        path = HERE/name
        if sys.argv[2:] == ['--save']:
            path.write_bytes(data)
        require(path.read_bytes()==data, name)


if __name__ == '__main__':
    run(Path(sys.argv[1]))
