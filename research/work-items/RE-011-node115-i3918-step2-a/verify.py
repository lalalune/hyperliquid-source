"""RE-011 #3918. Static inspection of node 115. Only the Rust fixture driver runs."""
import bisect
import difflib
import json
import re
import struct
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

import cases
from build import BATCH, P, ROOT, W, sha, compile_once

if not __debug__:
    raise SystemExit("Assertions required")
sys.path.insert(0, str(ROOT/'tools'))
from byte_progress import compare

BASE = '724f3d16415d4a506ae8443035b59711a1751aa5'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
NODE = ROOT/'artifacts/node/115/hl-node'
TARGETS = {'wide': (0x38e41f0, 0x38e487c, 0x813, 0x38988b0),
           'narrow': (0x38e1060, 0x38e1756, 0x800, 0x38984a0),
           'drop': (0x38f9750, 0x38f9825, None, None)}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
data = NODE.read_bytes()
assert sha(data) == SHA
print(P.name, 'base', BASE, 'node115', SHA, flush=True)
with NODE.open('rb') as fd:
    elf = ELFFile(fd)
    sections = {s.name: (s['sh_addr'], s['sh_offset'], s['sh_size']) for s in elf.iter_sections()}
    slots = {a: c for a, b, c in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
             if b == 8}
    dyn = elf.get_section_by_name('.dynsym')
    plt = {r['r_offset']: dyn.get_symbol(r['r_info_sym']).name
           for r in elf.get_section_by_name('.rela.plt').iter_relocations() if r['r_info_type'] == 7}


def read(va, n):
    off, = [o+va-a for a,o,s in sections.values() if a and a <= va and va+n <= a+s]
    return data[off:off+n]


def i32(va):
    return struct.unpack('<i', read(va, 4))[0]


def frame(start, end):
    # Header and CIE conventions checked as in pair A, with the FDE encoded PC and size.
    h, _, size = sections['.eh_frame_hdr']
    eh, _, span = sections['.eh_frame']
    assert read(h, 4).hex() == '011b033b' and h+4+i32(h+4) == eh
    assert size == 12+8*i32(h+8)
    i = bisect.bisect_left(range(i32(h+8)), start, key=lambda ix: h+i32(h+12+8*ix))
    row = h+12+8*i
    f = h+i32(row+4)
    length, back, rel, count = struct.unpack('<IIii', read(f, 16))
    cie = f+4-back
    assert eh <= cie < f and f+4+length <= eh+span and not i32(cie+4)
    assert read(cie+8, 11).hex() == '017a504c5200017810079b' and read(cie+24,1) == b'\x1b'
    assert h+i32(row) == f+8+rel == start and start+count == end
    return dict(header=hex(row), fde=hex(f), cie=hex(cie), record=read(f, 4+length).hex())


def code(buf, start):
    ins = list(md.disasm(buf, start))
    assert sum(i.size for i in ins) == len(buf)
    return ins


def lines(ins):
    return [f'{i.address:x}  {i.bytes.hex():<22} {i.mnemonic} {i.op_str}' for i in ins]


def canonical(s):
    return re.sub(r'\.llvm\.\d+$', '', re.sub('17h[0-9a-f]{16}E', 'E', s))


def witness():
    # All ordinary addresses come from a different compiled and registered callback.
    r = json.loads((BATCH/'records.json').read_text())
    row, = r['records']
    a = row['start']
    orig = read(a, row['end']-a)
    src = (BATCH/'body.bin').read_bytes()
    assert sha(src) == row['source_body_sha256'] and sha(orig) == row['target_body_sha256']
    assert compare(src, orig, row['relocations']) == row['comparison']
    addresses = {}
    for rel in row['relocations']:
        field = a+rel['offset']
        symbol = rel['symbol'].split('#')[0]
        val = i32(field)-rel['addend']+(0 if rel['kind']==23 else field)
        assert addresses.setdefault(symbol, val) == val == int(r['operand_targets'][rel['symbol']],16)
    assert slots[addresses['_rjem_sdallocx']] == 0x635de30
    stub = addresses['_Unwind_Resume']
    assert read(stub,2).hex() == 'ff25' and plt[stub+6+i32(stub+2)] == '_Unwind_Resume'
    return addresses


def symbol_key(symbol):
    s = canonical(symbol)
    if '8positionE' in s:
        return 'position'
    if 'type_check_fail_tokenE' in s:
        return 'type_check_fail_token'
    if s.startswith('.LCPI'):
        return 'pool'
    return s


def place(buf, rels, start, addresses):
    placed = bytearray(buf)
    log = []
    used = set()
    for r in rels:
        o, k, a = r['offset'], r['kind'], r['addend']
        field = set(range(o,o+4))
        assert r['width'] == 4 and k in (2,4,9,23) and not used & field
        assert buf[o:o+4] == bytes(4) and (a in (0,8) if k==23 else a==-4)
        used.update(field)
        name = symbol_key(r['symbol'])
        if name == 'pool':
            # This compiler-only literal has no corresponding target instruction.
            log.append([o,name,r['constant'],'unplaced'])
            continue
        dest = addresses[name]
        disp = dest+a-(0 if k==23 else start+o)
        struct.pack_into('<i', placed, o, disp)
        log.append([o,name,hex(dest),hex(disp),hex(slots[dest]) if k==9 and dest in slots else None])
    return bytes(placed), log


def dispatch(number, start):
    hits = [a for a in range(0x646e4e0, 0x646e4e0+21*32, 32) if read(a,20) == number.to_bytes(20,'big')]
    row, = hits
    assert slots[row+24] == start
    return hex(row)


def operands(ins):
    # Typed direct edges, RIP-relative data or indirect slots and thread-local displacements.
    for i in ins:
        for op in i.operands:
            if op.type == cs.CS_OP_IMM and i.mnemonic == 'call':
                yield i.address, i.mnemonic, 4, op.imm
            if op.type != cs.CS_OP_MEM:
                continue
            if op.mem.base == cs.x86.X86_REG_RIP:
                yield i.address, i.mnemonic, 2 if i.mnemonic in ('movdqa','movaps') else 9, i.address+i.size+op.mem.disp
            if op.mem.segment == cs.x86.X86_REG_FS:
                yield i.address, i.mnemonic, 23, op.mem.disp


def compact(ins):
    for i in ins:
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            yield i.mnemonic+' (local branch)'
        elif i.group(cs.CS_GRP_CALL) and i.operands[0].type == cs.CS_OP_IMM:
            yield f'call {i.operands[0].imm:#x}'
        elif any(o.type==cs.CS_OP_MEM and o.mem.base==cs.x86.X86_REG_RIP for o in i.operands):
            yield re.sub(r'\[rip .*?\]', f'[{i.address+i.size+i.disp:#x}]', i.mnemonic+' '+i.op_str)
        else:
            yield i.mnemonic+' '+i.op_str


def type_check(addr, bits):
    name = f'(address,uint{bits})'.encode()
    ins = code(read(addr,249),addr)
    load, = [i for i in ins if i.mnemonic == 'lea' and 'rax, [rip' in i.op_str]
    literal = load.address+load.size+load.disp
    assert read(literal,len(name)) == name
    i = ins.index(load)
    assert [x.op_str for x in ins[i+1:i+4]] == [
        'qword ptr [r14 + 0x10], rax', 'qword ptr [r14 + 0x18], 0x10', 'byte ptr [r14], 0']
    assert ins[i-2].op_str == 'rax, 0x8000000000000000'
    assert ins[i-1].op_str == 'qword ptr [r14 + 8], rax'
    return dict(name=name.decode(), address=hex(literal), evidence=lines(ins[i-2:i+4]))


def rejected(f):
    try:
        f()
    except (AssertionError, ValueError):
        return True
    raise AssertionError('control accepted')


def projection(ins, name):
    # Compare selected control and data flow independent of the instruction diff.
    def find(op, args):
        i, = [i for i,x in enumerate(ins) if (x.mnemonic,x.op_str)==(op,args)]
        return i

    tags = [j for j,i in enumerate(ins) if (i.mnemonic,i.op_str)==('call','0x38f9750')]
    assert len(tags) == 5
    slot = 16 if name=='wide' else 24
    for j in tags:
        assert ins[j-1].mnemonic=='lea' and ins[j-1].op_str==f'rdi, [rsp + {slot:#x}]'
    for j in tags[:4]:
        assert ins[j-2].mnemonic=='mov' and ins[j-2].op_str==f'byte ptr [rsp + {slot:#x}], 1'
    assert find('cmp','rbx, 0x1f')==tags[0]+1 and find('cmp','rbx, 0x3f')==tags[2]+1
    assert ins[tags[0]+2].mnemonic=='jbe' and ins[tags[2]+2].mnemonic=='ja'
    assert ins[tags[0]+2].operands[0].imm == ins[tags[2]+3].address
    assert ins[tags[2]+2].operands[0].imm == ins[tags[3]-2].address
    assert ins[tags[4]+1].mnemonic=='mov' and ins[tags[4]+1].op_str=='edi, 0xd'
    pos = find('call','0x38bebf0')
    assert tags[3] < pos < tags[4]
    assert ins[pos+1].op_str == f'eax, byte ptr [rsp + {slot+28:#x}]'
    assert ins[pos+5].op_str == 'al, 2' and ins[pos+6].mnemonic=='jne'
    assert ins[pos+6].operands[0].imm > ins[tags[-1]].address
    assert ins[tags[4]-2].mnemonic=='jmp'
    charge = find('add','rbx, 0x1888')
    assert ins[charge+1].op_str=='rbx, qword ptr [rsp + 0xb8]' and ins[charge+2].mnemonic=='jbe'
    assert find('cmp','rcx, 0x7d0') < find('add','rax, 0x3e8') < tags[0]
    return dict(slot=slot, initial_tag=1, initial_sites=[hex(ins[j].address) for j in tags[:4]],
                fifth=hex(ins[tags[4]].address), helper=hex(ins[pos].address),
                error_check=hex(ins[pos+5].address), output_charge=hex(ins[charge].address))


def record(name, meta, body, text):
    start, end, number, failure = TARGETS[name]
    target = read(start,end-start)
    bindings = witness()
    bindings.update(position=0x38bebf0, type_check_fail_token=failure)
    rels = meta['relocations']
    placed, log = place(body, rels, start, bindings)
    ti, si = code(target,start), code(placed,start)
    result = dict(start=hex(start), end=hex(end), target_sha256=sha(target),
                  target_bytes=len(target), target_instructions=len(ti), frame=frame(start,end),
                  source_instructions=len(si), placement=log, placed_sha256=sha(placed),
                  unplaced_equal=body==target, placed_equal=placed==target)
    assert not result['unplaced_equal']
    text.extend([name+' target']+lines(ti)+[name+' Rust object, hypothetical placement']+lines(si))
    if name == 'drop':
        assert len(body) == len(target)
        result['raw'] = compare(body,target,rels)
        assert result['raw']['relocation_qualified'] and placed == target
        for r in rels:
            alt = dict(bindings)
            alt[symbol_key(r['symbol'])] += 8
            assert place(body,rels,start,alt)[0] != target
        for i in range(len(placed)):
            wrong = bytearray(placed)
            wrong[i] ^= 1
            assert wrong != target
        assert rejected(lambda: compare(body[:-1],target,rels))
        assert not compare(body,target,rels[1:])['relocation_qualified']
        result['controls'] = ['wrong GOT/PLT +8', 'every placed byte flipped separately',
                              'truncation', 'missing first relocation']
    else:
        result['dispatch_row'] = dispatch(number,start)
        result['failure'] = type_check(failure,32 if name=='wide' else 16)
        assert rejected(lambda: dispatch(number ^ 0x13,start))
        assert rejected(lambda: type_check(failure,16 if name=='wide' else 32))
        assert rejected(lambda: compare(body,target,rels))
        result['guard_target'] = projection(ti,name)
        result['guard_build'] = projection(si,name)
        for ins, buf in ((ti,target),(si,placed)):
            first = next(j for j,x in enumerate(ins) if x.op_str=='0x38f9750')
            charge = next(x for x in ins if x.op_str=='rbx, 0x1888')
            for i in (ins[first-2], charge):
                corrupt = bytearray(buf)
                corrupt[i.address-start+i.imm_offset] ^= 1
                assert rejected(lambda: projection(code(bytes(corrupt),start),name))
        assert [(op,d) for _,op,k,d in operands(ti) if k==2] == [('movdqa',0x454f90)]
        assert read(0x454f90,16) == bytes([255])*14+bytes(2)
        def edges(ins):
            return [(pc,op,k,d) for pc,op,k,d in operands(ins) if k!=2]
        actual, prediction = edges(ti), edges(si)
        assert [e[1:] for e in actual] == [e[1:] for e in prediction], (actual,prediction)
        assert len(actual) == len([r for r in rels if r['kind'] != 2])
        result['edges'] = [[hex(x),hex(y),op,k,hex(d)]
                           for (x,op,k,d),(y,*_) in zip(actual,prediction,strict=True)]
        assert [e[-1] for e in actual].count(0x38f9750) == 5
        assert [e[-1] for e in actual].count(0x38bebf0) == 1
        for offset, r in enumerate(rels):
            if r['kind']==2:
                continue
            bad = bytearray(placed)
            bad[r['offset']] ^= 8
            assert edges(code(bytes(bad),start)) != prediction
        result['controls'] = ['wrong dispatch', 'swapped failure type', 'unequal extent',
                              'initial error tag and output charge corrupted on each side',
                              'each placed external operand bit 3']
        result['instruction_diff'] = list(difflib.unified_diff(
            list(compact(ti)),list(compact(si)),fromfile='target',tofile='placed',lineterm=''))
    return result, placed


def links(meta, raw, name):
    # All five calls to the same local STT_FUNC, independent of offsets in another build.
    item = meta[name]
    body = raw[item['offset']:item['offset']+item['size']]
    start = TARGETS[name][0]
    rels = [r for r in item['relocations'] if r['symbol'] == meta['drop']['section']]
    assert len(rels) == 5 and all(r['kind']==4 for r in rels)
    placed, _ = place(body,rels,start,witness())
    sites = [i.address for i in code(placed,start) if i.mnemonic=='call'
             and i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm==0x38f9750]
    assert sites == [start+r['offset']-1 for r in rels]
    return [hex(x) for x in sites]


def produce(builds, raw):
    info = dict(target=SHA, base=BASE, inputs={}, links={}, comparisons={})
    for f in [P/'main.rs', P/'probe.rs', P/'cases.py', BATCH/'records.json', BATCH/'body.bin',
              BATCH/'harness/Cargo.toml', BATCH/'harness/Cargo.lock', BATCH/'MANIFEST.sha256']:
        info['inputs'][str(f.relative_to(ROOT))] = sha(f.read_bytes())
    for line in (BATCH/'MANIFEST.sha256').read_text().splitlines():
        digest, name = line.split(maxsplit=1)
        if name.startswith('harness/'):
            assert sha((BATCH/name).read_bytes()) == digest
    pos = P.parent/'RE-011-node115-position-38bebf0'
    ref = json.loads((pos/'object.json').read_text())
    old = (pos/'object-body.bin').read_bytes()
    actual = read(0x38bebf0,651)
    assert ref['comparison']['target']==dict(start='0x38bebf0',size=651,sha256=sha(actual))
    assert ref['comparison']['built_sha256']==sha(old)
    assert compare(old,actual,ref['object']['relocations'])['relocation_qualified']
    info['helper'] = ref['comparison']['target']
    for k, b in builds.items():
        fn = b['functions']
        assert b['tests']['total'] == 1604
        for name, item in fn.items():
            a = item['offset']
            assert sha(raw[a:a+item['size']]) == item['body_sha256']
        info['links'][k] = {n: links(fn,raw,n) for n in ['wide','narrow']}
    assert builds['3']['tests'] == builds['1']['tests']
    assert sum(i['size'] for b in builds.values() for i in b['functions'].values())==len(raw)
    print('PASS both widths x both profiles x five local drop calls')
    text, rows = [], []
    all_placed = bytearray()
    for name, (a,b,number,_) in TARGETS.items():
        unit = '3' if name == 'drop' else '1'
        meta = builds[unit]['functions'][name]
        o = meta['offset']
        body = raw[o:o+meta['size']]
        result, placed = record(name,meta,body,text)
        result.update(placed_offset=len(all_placed),units=int(unit))
        info['comparisons'][name] = result
        path = str(P.relative_to(ROOT))
        row = dict(start=a,end=b,target='node115',evidence=path+'/records.json',
                   target_body_sha256=result['target_sha256'],relocations=None)
        if number is not None:
            print(f'PARTIAL {a:#x} {len(body)} vs {b-a}, {len(result["edges"])} ordered external fields agree')
            row.update(id=f'node115-evm-position-read-{a:x}',component='evm',
                       label=f'HyperEVM position read {number:#06x} ({a:#x})',
                       source_kind='first-party clean-room rebuild',
                       comparison_mode='extent-mismatch',
                       boundary_basis='Full #115 FDE selected by dispatch row '+result['dispatch_row']+
                                      ' and complete one-CGU ThinLTO Rust STT_FUNC',
                       source=dict(path=path+'/raw.bin', encoding='binary', offset=o,
                                   length=len(body),body_sha256=sha(body)))
        else:
            print('PASS 0x38f9750 drop, raw 193/213, placed 213/213, 5 fields, existing dependency')
            assert sha(body)=='46e36bc902a58ef61e5cd3dfe44ed87cdf2912367aec57d656c9c160de585ce9'
            row.update(id='node115-dep-alloy-sol-types-error-drop-38f9750',
                       component='foundation',dependency='vendored-crates',
                       label='alloy-sol-types Error drop glue (0x38f9750)',
                       source_kind='alloy-sol-types 1.6.1 Rust ThinLTO with independently placed relocations',
                       boundary_basis='Complete #115 FDE and three-CGU STT_FUNC reached by both position reads',
                       source=dict(path=path+'/placed.bin',encoding='binary',offset=len(all_placed),
                                   length=len(body),body_sha256=sha(placed)))
            alt = builds['1']['functions'][name]
            alt_raw = raw[alt['offset']:alt['offset']+alt['size']]
            alt_code, alt_log = place(alt_raw,alt['relocations'],a,witness())
            actual = code(read(a,b-a),a)
            other = code(alt_code,a)
            assert len(alt_raw)==191
            assert [(op,k,d) for _,op,k,d in operands(actual)] == [(op,k,d) for _,op,k,d in operands(other)]
            diff = list(difflib.unified_diff(list(compact(actual)),list(compact(other)),
                                             fromfile='target',tofile='one CGU',lineterm=''))
            assert diff.count('-neg rax')==diff.count('+jle (local branch)')==2
            info['short_drop'] = dict(placement=alt_log, placed_sha256=sha(alt_code), diff=diff)
            text.extend(['one CGU drop, placed']+lines(other))
        rows.append(row)
        all_placed.extend(placed)
    return {'records.json': (json.dumps(info,indent=2, sort_keys=True)+'\n').encode(),
            'candidates.json': (json.dumps(dict(schema_version=1,windows=rows),indent=2, sort_keys=True)+'\n').encode(),
            'placed.bin': bytes(all_placed), 'disassembly.txt': ('\n'.join(text)+'\n').encode()}



def comparable(builds):
    # Cargo hashes the workspace path. Preserve CGU indices, symbol roles,
    # constant indices, relocation metadata, body hashes and all test results.
    result = json.loads(json.dumps(builds, sort_keys=True))
    for build in result.values():
        for item in build['functions'].values():
            assert re.fullmatch(r'[0-9a-f]{64}', item.pop('object_sha256'))
            item['object'] = re.sub(r'[0-9a-f]{16}', '<hash>', item['object'])
            item['symbol'] = canonical(item['symbol'])
            item['section'] = canonical(item['section'])
            for field in item['relocations']:
                field['symbol'] = re.sub(r'(anon\.)[0-9a-f]{32}(?=\.)',
                                         r'\1<hash>', canonical(field['symbol']))
    return result


if __name__ == '__main__':
    assert sys.argv[1:] in ([],['--record'],['--rebuild'])
    if '--rebuild' in sys.argv:
        from build import rebuild
        builds, raw = rebuild()
        assert raw == (P/'raw.bin').read_bytes()
        archived = json.loads((P/'compiled.json').read_text())
        if builds != archived:
            assert comparable(builds) == comparable(archived)
            print('Rechecking archived object metadata after checkout-dependent name changes')
            assert produce(builds, raw) == produce(archived, raw)
            builds = archived
    else:
        src = W if '--record' in sys.argv else P
        raw = (src/'raw.bin').read_bytes()
        builds = json.loads((src/'compiled.json').read_text())
    artifacts = produce(builds,raw)
    artifacts.update({'raw.bin':raw,'compiled.json':(json.dumps(builds,indent=2, sort_keys=True)+'\n').encode()})
    for name, blob in artifacts.items():
        if '--record' in sys.argv:
            (P/name).write_bytes(blob)
        else:
            assert (P/name).read_bytes() == blob, name
    print('PASS complete records and corruption controls')
