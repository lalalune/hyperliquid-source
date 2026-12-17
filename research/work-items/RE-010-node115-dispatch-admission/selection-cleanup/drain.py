"""Follow normal freeze rejection from the previously checked tag store."""
import json
import re
from pathlib import Path
import sys

Q = Path(__file__).resolve().parent
sys.path.insert(0, str(Q.parent/'freeze-handoff'))
from check import v, md, disp

HELPER = 0x2443a40


def validate(code, row, tree):
    pc = min(code)
    regs = {'rsp': 0, 'rbx': 'root'}
    sel = row['selection']
    mem = {sel:'root', sel+8:'height', sel+16:'length'}
    trace = []
    tested = False
    for _ in range(32):
        i = code[pc]
        trace.append(pc)
        pc += i.size
        op = i.mnemonic
        if op == 'nop':
            continue
        if op == 'jmp':
            pc = i.operands[0].imm
            continue
        if op == 'je':
            assert tested
            if not tree:
                pc = i.operands[0].imm
            continue
        if op == 'call':
            assert i.op_str == hex(HELPER)
            base = regs['rsi']
            assert base == row['result']
            assert not tree or tested
            cursor = [int(tree),0,'root','height'] if tree else [0]
            for offset in (0,32):
                assert [mem[base+offset+8*k] for k in range(len(cursor))] == cursor
            assert mem[base+64] == ('length' if tree else 0)
            cmp, branch = code[pc], code[pc+code[pc].size]
            assert cmp.mnemonic == 'cmp' and cmp.operands[0].size == 8
            assert disp(cmp,cmp.operands[0],'rsp') == regs['rdi']
            assert cmp.operands[1].type == 2 and cmp.operands[1].imm == 0
            assert branch.mnemonic == 'jne' and branch.operands[0].imm == trace[-3]
            assert [code[t].op_str.split(',')[0] for t in trace[-3:-1]] == ['rdi','rsi']
            return tested, i.address, trace+[pc,branch.address]
        dst, src = i.operands
        def name(o):
            assert o.type == 1
            return {'eax':'rax','ecx':'rcx'}.get(i.reg_name(o.reg), i.reg_name(o.reg))
        if op == 'test':
            assert name(dst) == name(src) and regs[name(dst)] == 'root'
            assert code[pc].mnemonic == 'je'
            tested = True
        elif op == 'xor':
            assert name(dst) == name(src)
            regs[name(dst)] = 0
        elif op == 'lea':
            regs[name(dst)] = disp(i,src,'rsp')
        else:
            assert op == 'mov'
            if src.type == 3:
                assert src.size == 8
                value = mem[disp(i,src,'rsp')]
            else:
                value = regs[name(src)] if src.type == 1 else src.imm
            if dst.type == 3:
                assert dst.size == 8
                mem[disp(i,dst,'rsp')] = value
            else:
                regs[name(dst)] = value
    raise AssertionError('missing call')


def main():
    image = v.load_image()
    assert image.exact_fde(HELPER) == (HELPER,HELPER+938)
    digest = v.digest(v.read(image,HELPER,938))
    assert digest == 'ecf81d6141753b9f7502a7aef5f40fda4edd9e4015dc6c8ed98fd308e2ad1575'
    rows = json.loads((Q.parent/'freeze-handoff/calls.json').read_text())['rows']
    out, arms = [], []
    for row in rows:
        arm = row['arm']
        assert arm == len(out)
        assert image.exact_fde(row['start']) == (row['start'],row['end'])
        if arm == 82:
            prefix = v.read(image,0x2c0ce53,row['entry']-0x2c0ce53)
            assert prefix.hex() == '488b5c2430f30f6f44243848899c24b8000000f30f7f8424c0000000'
            assert row['selection'] == 184 and row['reply'] == 'r15'
        reject = bytes.fromhex(row['reject_hex'])
        assert v.read(image,row['rejection'],len(reject)) == reject
        start = row['rejection']+len(reject)
        raw = v.read(image,start,row['end']-start)
        def decode(data):
            return {i.address:i for i in md.disasm(data,start)}
        code = decode(raw)
        dynamic, call, path = validate(code,row,False)
        paths = [path]
        if dynamic:
            arms.append(arm)
            ok, same, present = validate(code,row,True)
            assert ok and same == call
            paths.append(present)
        end = path[-1]+code[path[-1]].size
        raw = raw[:end-start]
        controls = []
        for va in (call,path[-2],path[-1]):
            pos = va-start+code[va].size-1
            try:
                validate(decode(v.mutate(raw,pos)),row,False)
            except (AssertionError,KeyError):
                controls.append(pos)
            else:
                raise ValueError(arm,pos)
        out.append(dict(arm=arm,start=start,call=call,paths=paths,hex=raw.hex(),mutations=controls))
    print(v.SHA256, len(out), 'arms',len(arms),'root tests',3*len(out),'mutations rejected')
    print(arms)
    rust = (v.ROOT/'src/action-dispatch/tests/selection_cleanup.rs').read_text()
    assert arms == list(map(int,re.findall(r'[0-9]+',rust.split('= &[')[1].split(']')[0])))
    assert len(out)==92 and len(arms)==36
    (Q/'paths.json').write_text(json.dumps(dict(target=v.SHA256,dependency='rust-alloc',
        helper=HELPER,helper_sha256=digest,rows=out),separators=(',',':'))+'\n')


if __name__ == '__main__':
    main()
