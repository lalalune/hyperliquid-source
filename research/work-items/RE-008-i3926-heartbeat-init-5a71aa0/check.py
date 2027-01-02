"""Compare the heartbeat row writes without accepting an unequal extent."""
from pathlib import Path
import runpy
import sys
import capstone as cs

items = Path('research/work-items')
base = runpy.run_path(str(items/'RE-008-i3926-heartbeat-pair-5a71d90/census.py'))
location = runpy.run_path(str(items/'RE-008-i3926-heartbeat-joint-5a327a0/check.py'))['location']
uw, require, digest, destination = (base[k] for k in ('uw','require','digest','destination'))
VA = 0x5a71aa0


def decode(body):
    ins = list(cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64).disasm(body, 0))
    require(sum(i.size for i in ins) == len(body), 'decode')
    return {i.address: i.mnemonic+' '+i.op_str for i in ins}


def inputs(im, node):
    require(im.ends[0x5a71ee0] == 0x5a722ec and im.ends[VA] == 0x5a71d90, 'bounds')
    caller = decode(im.body(0x5a71ee0))
    require(caller[0x5a72221-0x5a71ee0].startswith('call qword ptr [rip') and
            im.operand(0x5a72221, 2) == 0x64e87c0 and node.slots[0x64e87c0] == hex(VA), 'caller')
    loc = im.operand(0x5a720fe, 3)
    require(location(node, loc) == ('node/src/consensus/heartbeat_tracker.rs',59,39), 'owner')
    print('caller', hex(loc), location(node, loc), '0x5a72221', im.at(0x5a72221,6).hex())
    for off, dest in [(30,0x64e0990),(276,0x4dda030),(738,0x64a3718),(744,0x64df830)]:
        require(im.operand(VA,off) == dest, off)
        print('target field', off, hex(dest))
    require(node.slots[0x64e0990] == '0x1629690' and node.slots[0x64df830] == '0x1680c10', 'slots')
    require(location(node,0x64a3718)[1:] == (534,47), 'target panic')
    return im.body(VA)


def stores(target, obj, verbose=False):
    # Check the complete straight-line spans between key setup and call.
    # No byte permutation goes into a coverage comparison.
    for code, reg, off in [(target,'r14',0x40),(obj,'r15',0x3f)]:
        ins = decode(code)
        require(ins[off] == 'add rbx, 0x148' and ins[off+7] == 'lea rbp, [rsp + 0x80]', 'bases')
        require(ins[0x53 if reg == 'r14' else 0x4e] == f'lea {reg}, [rsp + 0x98]', 'scratch')
        require(ins[0x17] == 'lea rdi, [rsp + 4]' and ins[0x1c].startswith('call '), 'clock')
        require(ins[0xfe] == 'lea rdi, [rsp + 0x90]' and ins[0x106] == 'mov rsi, rbx'
                and ins[0x109] == 'lea rdx, [rsp + 0x10]' and ins[0x10e] == 'lea rcx, [rsp + 0x28]'
                and ins[0x113].startswith('call '), 'insert')
    require(target[0x77:0x90] == obj[0x77:0x90] and target[0xfe:0x114] == obj[0xfe:0x114], 'key and call')
    # The only different register is the scratch pointer. Decode its two
    # stores explicitly and compare the other bytes in this group directly.
    for code,reg,start in [(target,'r14',0x97),(obj,'r15',0x90)]:
        ins = decode(code[start:start+16])
        require(ins == {0:'mov eax, dword ptr [rsp + 0xc]', 4:f'mov dword ptr [{reg} + 8], eax',
                        8:'mov rax, qword ptr [rsp + 4]', 13:f'mov qword ptr [{reg}], rax'}, 'time')
    for a,b,n in [(0x90,0xb0,7),(0xa7,0xa0,16),(0xb7,0xf5,9),(0xc0,0xb7,62)]:
        require(target[a:a+n] == obj[b:b+n], (a,b,n))
        if verbose:
            print('exact group',hex(a),hex(b),n,target[a:a+n].hex())
    if verbose:
        print('scratch stores',target[0x97:0xa7].hex(),obj[0x90:0xa0].hex())


def probe(path, node, target):
    primary = path.name == 'primary'
    loop = path.name == 'loop'
    (file,raw,fields), = [(f,b,r) for f in sorted(path.glob('row.row*.rcgu.o'))
                          for name,b,r in base['read_object'](f)[0] if name == 'populate']
    local = uw.Image((path/'row').read_bytes())
    addr = local.symbols['populate']
    linked = local.body(addr,len(raw))
    obj = uw.Object(file.read_bytes())
    (sec,pos,n), = [(s,p,z) for aliases,s,p,z in obj.functions() if 'populate' in aliases]
    frame = local.frame(addr)
    require(n == len(raw) == frame['range'] == {'primary':797, 'control':702, 'loop':736}[path.name], 'extent')
    require(not uw.differences(frame,obj.frame(sec,pos)), 'object frame')
    diff = uw.differences(frame,node.frame(VA))
    require(diff == ['range','cfa','lsda'], diff)
    print(path.name, n, digest(raw), 'unwind differences', diff, 'sites',frame['sites'])
    print('cfa',frame['cfa'].hex(),'lsda',frame['lsda'].hex())
    expected = [(30,9),(276,4),(770,2),(776,9),(785,2),(791,9)] if primary else [
        (30,9),(236,4),(688,2),(694,9)]
    if loop:
        expected = [(30,9),(260,4),(722,2),(728,9)]
    for (rel,ref),(off,kind) in zip(fields,expected,strict=True):
        require(rel == dict(offset=off,width=4,kind=kind,addend=-4), rel)
        dest = destination(linked,addr,off)
        category,symbol = ref
        if kind == 2:
            loc = location(local,dest)
            require(loc == location(node,0x64a2068 if off == 785 else 0x64a3718), loc)
            print('PC32',off,loc)
        else:
            fragment = '3Utc3now' if off == 30 else ('6insert17h' if kind == 4 else 'unwrap_failed')
            require(category == 'symbol' and fragment in symbol, symbol)
            require(local.slots[dest] == symbol if kind == 9 else local.symbols[symbol] == dest, 'link')
            print('field',off,kind,symbol)
    require(base['compare'](raw,linked,[x for x,_ in fields])['relocation_qualified'], 'linked')
    if primary:
        ins = decode(linked)
        require(ins[0x12b] == 'test dl, 1' and ins[0x12e] == 'je 0x30e'
                and ins[0x30e].startswith('lea rdi, [rip')
                and decode(target)[0x129] == 'test r15, r15', 'extra branch')
        print('extra branch', raw[0x12b:0x134].hex(), 'to +0x30e')
        print('shared key', target[0x77:0x90].hex(), 'call setup', target[0xfe:0x114].hex())
        stores(target,raw,True)
        stores(target,linked)
        for i in range(0x77,0x114):
            bad = bytearray(raw)
            bad[i] ^= 1
            try:
                stores(target,bytes(bad))
            except (ValueError,KeyError):
                continue
            raise ValueError(('missed mutation',i))
        print('single-bit changes rejected',0x114-0x77)
    elif loop:
        # Fixed diagnostic split immediately after insert. Both unequal
        # functions are rejected below. No subset enters the registry.
        src, dst = raw[264:], target[280:]
        require(len(src) == len(dst) == 472, 'tail extents')
        for code, delta in [(target,16),(raw,0)]:
            ins = decode(code)
            require(ins[0x206 + delta] == 'je ' + hex(0x60 + delta) and
                    ins[0x294 + delta] == 'jmp ' + hex(0x67 + delta), 'loop edges')
        rels = [dict(x,offset=x['offset']-264) for x,_ in fields if x['offset'] >= 264]
        score = base['compare'](src,dst,rels)
        require(score['relocation_qualified'] and score['raw_equal_bytes'] == 466, score)
        print('diagnostic post-insert +264 / +280', digest(src), digest(dst), score)
        for i in range(len(src)):
            bad = bytearray(src)
            bad[i] ^= 1
            require(base['compare'](bad,dst,rels)['relocation_qualified'] ==
                    (458 <= i < 462 or 464 <= i < 468), i)
        print('tail mutations: 464 rejected, 8 inside relocation fields')
    else:
        require('lea r14, [rsp + 0x98]' not in decode(raw).values() and
                'lea r15, [rsp + 0x98]' not in decode(raw).values(), 'control scratch')
    try:
        base['compare'](raw,target,[x for x,_ in fields])
    except ValueError:
        print('unequal complete bodies rejected')
    else:
        raise ValueError('extent mismatch accepted')


if __name__ == '__main__':
    print('node115',base['SHA'])
    node = uw.load_target()
    target = inputs(base['Image'](node.data),node)
    frame = node.frame(VA)
    print('target',len(target),digest(target),'sites',frame['sites'])
    print('cfa',frame['cfa'].hex(),'lsda',frame['lsda'].hex())
    for mode in ('primary','control','loop'):
        probe(Path(sys.argv[1])/mode,node,target)
