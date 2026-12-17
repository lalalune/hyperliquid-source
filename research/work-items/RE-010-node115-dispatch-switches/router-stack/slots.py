"""Trace stack byte origins at displaced argument boundaries, offline."""
from pathlib import Path
import json
import sys
import capstone as cs

HERE = Path(__file__).resolve().parent
P = HERE.parent
sys.path.insert(0,str(P/'router-cfg'))
from replay import build, v, require


def lanes(label, start, size):
    return [(label,i) for i in range(start,start+size)]


def trace(insns, frame, inputs):
    mem = [None]*frame
    regs = inputs.copy()
    ptr = {}
    for i in insns:
        if i.mnemonic.startswith('j') or i.mnemonic == 'cmp':
            continue
        dst,src = i.operands
        if dst.type == cs.CS_OP_REG:
            d = i.reg_name(dst.reg)
            regs.pop(d,None)
            ptr.pop(d,None)
            if i.mnemonic == 'mov' and i.op_str == d+', rsp':
                ptr[d] = 0
            elif src.type == cs.CS_OP_MEM:
                base = i.reg_name(src.mem.base)
                require(not src.mem.index, 'index')
                if i.mnemonic == 'lea':
                    if base == 'rsp':
                        ptr[d] = src.mem.disp
                else:
                    require(i.mnemonic in ('mov','movups','movzx') and base in ('r13','r15'), 'load')
                    regs[d] = lanes(base,src.mem.disp,src.size)
            continue
        require(i.mnemonic in ('mov','movaps') and i.reg_name(dst.mem.base) == 'rsp'
                and not dst.mem.index and src.type == cs.CS_OP_REG, 'stack write')
        off = dst.mem.disp
        value = regs[i.reg_name(src.reg)]
        require(0 <= off <= frame-dst.size and len(value) == dst.size, 'store bounds')
        require(i.mnemonic != 'movaps' or off%16 == 0, 'alignment')
        mem[off:off+dst.size] = value
    return mem,ptr


def disjoint(frame,objects):
    used = set()
    for start,size,align in objects:
        require(start%align == 0 and 0 <= start <= frame-size,'object bounds')
        region = set(range(start,start+size))
        require(not used & region,'live alias')
        used.update(region)


def check(body,base,rows):
    code = v.decode(body,base)
    seq = list(code.values())
    require([i.mnemonic for i in seq[:7]] == ['push']*6+['sub'] and
            seq[6].op_str.startswith('rsp, '),'prologue')
    frame = seq[6].operands[1].imm
    require(frame%16 == 8,'frame alignment')
    result = {}
    for tag in (41,47,63,74):
        entry = int(rows[tag][3 if base else 4],16)
        call,_,path,_ = v.walk(code,entry)
        mem,ptr = trace(path,frame,{})
        key = ptr['rcx' if tag in (41,63) else 'rdx']
        require(mem[key:key+20] == lanes('r13',0,20),'key origin')
        if tag == 63:
            arg = ptr['rsi']
            require(mem[arg:arg+12] == lanes('r15',96,12),'context origin')
            other = (arg,12,4)
        else:
            require(ptr['rdi'] == 0,'result base')
            other = (ptr['rdi'],112,16)
        disjoint(frame,[(key,20,1),other])
        # No read from retired argument storage before the reply is formed.
        pending = [(call.address+call.size, set())]
        visited = set()
        while pending:
            pc, ancestors = pending.pop()
            require(pc not in ancestors, "cycle")
            visited.add(pc)
            i = code[pc]
            if i.mnemonic == 'cmp' and i.op_str == 'ebp, 0x3b9aca00':
                continue
            require(i.mnemonic in ('mov','movaps','cmp','jmp','je','jne'), 'postcall')
            for op in i.operands:
                if op.type == cs.CS_OP_MEM:
                    require(i.reg_name(op.mem.base) == 'rsp' and not op.mem.index,'postcall base')
                    d = op.mem.disp
                    if op.access & cs.CS_AC_READ:
                        require(tag != 63 and 0 <= d <= 112-op.size,'retired read')
                    else:
                        require(112 <= d <= 240-op.size,'reply write')
            if i.mnemonic.startswith('j'):
                pending.append((int(i.op_str,16), ancestors | {pc}))
            if i.mnemonic != 'jmp':
                pending.append((pc+i.size, ancestors | {pc}))
        result[tag] = dict(key=key,other=other,call=hex(call.address),
                           path=[[hex(i.address),i.bytes.hex()] for i in path],
                           post=[hex(pc) for pc in sorted(visited)])
    [join] = [k for k,i in enumerate(seq) if i.op_str == 'ebp, 0x3b9aca00' and i.mnemonic == 'cmp']
    clock = seq[join+3:join+12]
    require(len(clock) == 9 and clock[0].mnemonic == clock[-1].mnemonic == 'call','timer calls')
    mem,ptr = trace(clock[1:-1],frame,{r:lanes(r,0,n) for r,n in
                                      [('rax',8),('edx',4),('r14',8),('ebp',4)]})
    end,start = ptr['rsi'],ptr['rdx']
    disjoint(frame,[(112,128,16),(ptr['rdi'],32,8),(start,16,8),(end,16,8)])
    for addr,sec,ns in [(end,'rax','edx'),(start,'r14','ebp')]:
        require(mem[addr:addr+12] == lanes(sec,0,8)+lanes(ns,0,4),'timer origin')
    result['timer'] = dict(frame=frame,start=start,end=end,
                           path=[[hex(i.address),i.bytes.hex()] for i in clock])
    return result


def main():
    n = v.read_target(v.NODE.read_bytes())
    v.DECODER.detail = True
    obj,repeat = build(tests=True),build()
    graphs = json.loads((P/'router-cfg/graphs.json').read_text())
    report = dict(sha=v.SHA)
    for name in ('direct','timed'):
        rec,body,rows = v.switch(n,obj,name,0)
        require(obj.function(name) == repeat.function(name),'repeat')
        base,_,size = v.SWITCHES[name]
        off = n.offset(base)
        target = n.blob[off:off+size]
        for label,data,origin in [('source',body,0),('target',target,base)]:
            require(data.hex() == graphs[name][label],'graph drift')
            r = check(data,origin,rows)
            report[name+'_'+label] = r
            print(name,label,'keys',*[r[t]['key'] for t in (41,47,63,74)],
                  'start/end',r['timer']['start'],r['timer']['end'])
            code = v.decode(data,origin)
            # Redirect the start-time pointer onto the live end-time object.
            bad = bytearray(data)
            ins = code[int(r['timer']['path'][-2][0],16)]
            require(ins.mnemonic == 'lea' and ins.op_str.startswith('rdx, [rsp +')
                    and ins.disp_size == 4, 'start address')
            pos = ins.address-origin+ins.disp_offset
            bad[pos:pos+4] = r['timer']['end'].to_bytes(4,'little')
            try:
                check(bytes(bad),origin,rows)
            except ValueError as e:
                require(str(e) == 'live alias','wrong alias control')
                print(hex(ins.address),'live alias rejected')
            else:
                raise ValueError('accepted alias')
            for tag,pattern in [(41,'eax, dword ptr [r13 + 0x10]'),
                                (63,'ecx, dword ptr [r15 + 0x68]'),
                                ('timer','rdx, [rsp +')]:
                [ins] = [code[int(pc,16)] for pc,_ in r[tag]['path']
                         if code[int(pc,16)].op_str.startswith(pattern)]
                bad = bytearray(data)
                bad[ins.address-origin+ins.size-4 if tag == 'timer' else
                    ins.address-origin+ins.size-1] ^= 8
                try:
                    check(bytes(bad),origin,rows)
                except ValueError as e:
                    require(str(e) in ('key origin','context origin','live alias','timer origin',
                                       'object bounds'),'unexpected failure')
                    print(hex(ins.address),str(e),'rejected')
                else:
                    raise ValueError('accepted corruption')
    (HERE/'slots.json').write_text(json.dumps(report,indent=2)+'\n')


if __name__ == '__main__':
    main()
