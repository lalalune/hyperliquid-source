"""RE-005 #3912. Follow helper PC32 data and recover the integer acceptance branches."""
import argparse
from collections import Counter
import json
from pathlib import Path
import capstone
import referents as ref
from errors import (EXTRA, HERE, LOCAL, SELECT, baseline, check, delta, digest, encode,
                    extract, require, rust, uw)

# Readers, common success block offset, tag-range guard offset.
INTEGER = {
    0x1ff05c0: (418,12), 0x1feff60: (881,15),
    0x1fefdf0: (227,14), 0x1ff0390: (432,14),
}


def integer(h,offsets,im):
    success,guard = INTEGER[h]
    positive = h in (0x1feff60,0x1ff0390)
    rmp = h in (0x1ff05c0,0x1feff60)
    buf = 'rsi' if rmp else 'rdi'
    reg = 'rax' if rmp else 'rbx'
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    ins = {i.address-h:i for i in md.disasm(im.body(h),h)}

    def at(t):
        i = ins[t]
        return i.mnemonic+' '+i.op_str

    require(len(offsets)==8 and at(guard-5)==f'movzx eax, byte ptr [{buf}]'
            and at(guard-2)=='dec eax' and at(guard)=='cmp eax, 7'
            and ins[guard+3].mnemonic=='ja','tag guard')
    miss = int(ins[guard+3].op_str,16)-h
    require(ins[guard+9].mnemonic=='lea' and at(guard+16)=='movsxd rax, dword ptr [rcx + rax*4]'
            and at(guard+20)=='add rax, rcx' and at(guard+23)=='jmp rax','table addressing')
    require([x for x in range(256) if ((x-1)&0xffffffff)<=7]==list(range(1,9)),'tag bounds')
    require(miss in ins and miss>success,'noninteger path')
    require(at(success+4).endswith('], 9') if rmp else at(success)=='xor r15d, r15d','result tag')
    paths = []
    for tag,start in enumerate(offsets,1):
        signed = tag>4
        width = 1<<((tag-1)%4)
        load = ins[start]
        op = (('movsx' if signed else 'movzx') if width<4 else
              'movsxd' if signed and width==4 else 'mov')
        dst = 'e'+reg[1:] if not signed and width<8 else reg
        ty = {1:'byte',2:'word',4:'dword',8:'qword'}[width]
        require(at(start)==f'{op} {dst}, {ty} ptr [{buf} + {width}]','integer load')
        t = start+load.size
        if positive or signed:
            require(at(t)==f'test {reg}, {reg}','integer test')
            t += ins[t].size
        branch = ins[t]
        taken = int(branch.op_str,16)-h
        fall = t+branch.size
        cond = branch.mnemonic
        require(taken in ins and (taken==success or fall==success),'success edge')
        if not positive and not signed:
            require(cond=='jmp' and taken==success,'unsigned unconditional')
        else:
            pair = ('jne','je') if not signed else ('jg','jle') if positive else ('jns','js')
            require(cond==pair[int(fall==success)] and (taken==success)!=(fall==success),'zero guard')
        bits = width*8
        low = -(1<<(bits-1)) if signed else 0
        high = (1<<(bits-int(signed)))-1
        controls = []
        for value in sorted({low,0,1,high}|({-1} if signed else set())):
            # Sign after the actual extension to 64 bits. Unsigned high-bit
            # values are valid on JNE even if the register sign bit is set.
            sign = bool(value & (1<<63))
            jump = {'jmp':True,'jne':value!=0,'je':value==0,'jns':not sign,
                    'js':sign,'jg':not sign and value!=0,'jle':sign or value==0}[cond]
            accepted = (taken if jump else fall)==success
            require(accepted==(value>=int(positive)),'boundary')
            controls.append([value,accepted])
        paths.append(dict(tag=tag,start=start,load=at(start),branch=t,condition=cond,
                          target=taken,fallthrough=fall,controls=controls))
    print(hex(h),'success',success,'outside 1..8',miss,'guards',[r['condition'] for r in paths])
    return dict(success=success,miss=miss,paths=paths)


def selected(mode):
    return {h:r for h,r in baseline(mode).items() if h not in (LOCAL,*ref.ROOTS[mode]) and
            any(f['kind']==2 for f in r['fields'])}


def capture(mode,root,im,node):
    rows = selected(mode)
    graph = extract(root,mode,im,selection=SELECT|EXTRA,trace=True)
    trace = delta(json.loads(encode(graph)),mode,node)
    check(trace,mode,im,node)
    saved = json.loads((HERE/'errors.json').read_bytes())['data'][mode]
    for a,b in zip(trace,saved,strict=True):
        require(all(a[k]==b[k] for k in ('start','calls','unit','definition')),'caller drift')
    keys = {(r['unit'],r['section']):r['start'] for r in graph if r['start'] in rows}
    require(set(keys.values())==set(rows),'helper set')
    return ref.extract(root,mode,helpers=keys,helpers_by_va=rows)


def verify(data,im,node):
    observations = {}
    methods = {}
    for mode in ('rmp','json'):
        group = data[mode]
        obs = ref.verify(group,im,node,helper_rows=selected(mode))
        observations[mode] = obs
        counts = Counter()
        for h,records in obs.items():
            for t,item in records.items():
                r = group[str(h)][str(t)]
                counts[r['kind']] += 1
                if r['kind']=='table' and h in INTEGER:
                    item['paths'] = integer(h,r['offsets'],im)
                if r['kind']=='vtable':
                    methods.setdefault(r['method'],set()).add(item['method'])
                    print('vtable',hex(item['destination']),hex(item['method']),r['method'])
                if r['kind']=='bytes':
                    print('bytes',hex(item['destination']),bytes.fromhex(r['raw']))
                if r['kind']=='location':
                    print('location',hex(item['destination']),r['raw'],item['target_record'])
        print(mode,counts)
    require(len(methods)==5 and all(len(v)==1 for v in methods.values())
            and len(set.union(*methods.values()))==5,'method aliases')
    require(data['rmp'][str(0x21dee30)]==data['json'][str(0x21dee30)],'unexpected dispatch')
    return observations


if __name__=='__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--objects',type=Path,nargs=2,metavar=('RMP','JSON'))
    ap.add_argument('--write',action='store_true')
    args = ap.parse_args()
    im = rust.Image(rust.NODE.read_bytes())
    node = uw.Image(im.data,uw.TARGET_NAMES)
    path = HERE/'helpers.json'
    if args.objects:
        data = {m:capture(m,d,im,node) for m,d in zip(('rmp','json'),args.objects,strict=True)}
        data = json.loads(encode(data))
    else:
        require(not args.write,'need objects')
        data = json.loads(path.read_bytes())['objects']
    report = encode(dict(target_sha256=rust.SHA,objects=data,observations=verify(data,im,node)))
    if args.write:
        path.write_bytes(report)
    if args.objects and report!=path.read_bytes():
        saved = json.loads(path.read_bytes())
        require(encode(verify(saved['objects'],im,node))==encode(saved['observations']),'saved data')
        def stable(record):
            for mode in record['objects'].values():
                for group in mode.values():
                    for r in group.values():
                        if r['kind']=='location':
                            r['raw'] = r['raw'][:16]+r['raw'][32:]
            return encode(record)
        require(stable(saved)==stable(json.loads(report)),'rebuild drift')
    else:
        require(report==path.read_bytes(),'helper drift')
    print(path.name,digest(report))
