"""Derive a synthetic input matrix from static guard instructions."""
from pathlib import Path
import json
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
P = HERE.parent
sys.path.insert(0, str(P))
import verify as v
from verify import require


def guard(code, entry, tag):
    call, bypass, yes, no = v.walk(code, entry)
    require(call and bypass, 'missing split')
    [branch] = [i for i in no if i.mnemonic.startswith('j') and i.mnemonic != 'jmp']
    k = no.index(branch)
    require(yes[:k+1] == no[:k+1], 'prefix')
    taken = int(branch.op_str, 0)
    require({yes[k+1].address,no[k+1].address} == {taken,branch.address+branch.size}, 'edges')
    cmp = no[k-1]
    require(cmp.mnemonic == 'cmp', 'comparison')
    if tag == 61:
        require(no[0].op_str == 'rcx, qword ptr [r12 + 0x28]' and no[0].mnemonic == 'mov'
                and no[1].mnemonic == 'movabs' and no[1].op_str.startswith('rax, ')
                and k == 3 and cmp.op_str == 'rcx, rax', 'quantity')
        limit = int(no[1].op_str.split(', ')[1],0)
        values = [0,limit-1,limit,limit+1,1<<63,(1<<64)-1]
    else:
        if tag == 63:
            require(no[k-2].mnemonic == 'movzx' and no[k-2].op_str ==
                    'eax, byte ptr [r15 + 0xb9a]', 'mode byte')
        operand, imm = cmp.op_str.split(', ')
        require(operand == {63:'al',64:'byte ptr [r15 + 0xb9a]',75:'byte ptr [r15 + 0x42ad]'}[tag],
                'guard byte')
        limit, values = int(imm,0), range(256)
    tail = [i for i in no[k+1:] if i.mnemonic != 'jmp']
    require(all(i.mnemonic == 'mov' for i in tail), 'unexpected bypass operation')
    args = [i.op_str for i in tail]
    require(args.pop(0).startswith('word ptr [rsp + 0x80], '), 'error position')
    error = int(tail[0].op_str.split(', ')[1],0)
    if tag == 61:
        require(args.pop(0) == 'qword ptr [rsp + 0x88], rcx', 'lost amount')
    require(args in (['al, 0xf','byte ptr [rsp + 0x70], al'],['byte ptr [rsp + 0x70], 0xf']),
            'reply discriminant')
    def vector(op):
        return [(x,error if {'je':x==limit,'jne':x!=limit,'jae':x>=limit,'ja':x>limit,'jb':x<limit}[op]
                 == (taken == no[k+1].address) else 0) for x in values]
    rows = vector(branch.mnemonic)
    require(rows != vector({'je':'jne','jne':'je','jae':'ja','jb':'jae'}[branch.mnemonic]), 'branch control')
    def dump(path):
        return [[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in path]
    return rows,dict(call=dump(yes+[call]),bypass=dump(no))


def compile_matrix(matrix, tests):
    with tempfile.TemporaryDirectory(dir=v.ROOT/'work') as tmp:
        d = Path(tmp)
        roots = (P/'roots.rs').read_text(encoding="utf-8").replace('../../../src/',str(v.ROOT/'src')+'/')
        roots = roots.replace('enabled: bool','enabled: u8').replace('{ self.enabled }','{ self.enabled != 0 }')
        for tag, method in [(61,'cwithdraw'),(63,'cuser_modify'),(64,'reassess_fees'),(75,'send_to_evm_with_data')]:
            start = roots.index('fn '+method+'(&mut self')
            at = roots.index('{',start)+1
            roots = roots[:at] + f'\n#[cfg(test)] cases::hit({tag});' + roots[at:]
        (d/'roots.rs').write_text(roots, encoding="utf-8")
        cases = (P/'cases.rs').read_text(encoding="utf-8").replace('enabled: true','enabled: 1')
        cases = cases.replace('enabled = true','enabled = 1').replace('enabled = false','enabled = 0')
        (d/'cases.rs').write_text(cases+(HERE/'matrix.rs').read_text(encoding="utf-8"), encoding="utf-8")
        (d/'matrix.tsv').write_text(matrix, encoding="utf-8")
        def rust(*args):
            subprocess.run(['rustc',*v.FLAGS,*args],cwd=d,check=True)
        rust('--crate-type=rlib',P/'slots.rs','-o','libslots.rlib')
        args = ['--extern','slots=libslots.rlib','roots.rs']
        rust(*args,'--emit=obj','-o','roots.o')
        if tests:
            rust(*args,'--test','-o','cases')
            subprocess.run(['./cases','--test-threads=1'],cwd=d,check=True)
        return v.Object((d/'roots.o').read_bytes())


def main():
    n = v.read_target(v.NODE.read_bytes())
    matrix, paths, expected = '', {}, {}
    print(v.SHA,v.FLAGS,flush=True)
    for name in ('direct','timed'):
        base,table,size = v.SWITCHES[name]
        require(n.exact_fde(base)==(base,base+size),'FDE')
        code = v.decode(n.blob[n.offset(base):n.offset(base)+size],base)
        entries = struct.unpack_from('<92i',n.blob,n.offset(table))
        for tag in (61,63,64,75):
            key = f'{name}-{tag}'
            rows, path = guard(code,table+entries[tag],tag)
            # Corrupt decoded branch and error immediates separately in memory.
            for ins in path["bypass"]:
                addr, raw, op, operands = ins
                if op in ("jae","je","jne") or operands.startswith("word ptr [rsp + 0x80],"):
                    pc = int(addr,16)
                    data = bytearray.fromhex(raw)
                    if op == "mov":
                        data[-2] ^= 1
                    else:
                        require(data[0]==15,"near condition")
                        data[1] ^= 1
                    changed = dict(code)
                    changed.update(v.decode(bytes(data),pc))
                    altered,_ = guard(changed,table+entries[tag],tag)
                    require(altered != rows,"accepted corruption")
            paths[key] = dict(target=path)
            expected[key] = rows
            matrix += ''.join(f'{name}\t{tag}\t{x}\t{reason}\n' for x,reason in rows)
    obj, repeat = compile_matrix(matrix,True), compile_matrix(matrix,False)
    for name in ('direct','timed'):
        require(obj.function(name)==repeat.function(name),'build drift')
        v.switch(n,obj,name,0)
        _,body,arms,_ = obj.function(name)
        code = v.decode(body,0)
        for tag in (61,63,64,75):
            key = f'{name}-{tag}'
            rows, path = guard(code,arms[tag],tag)
            require(rows==expected[key],'guard mismatch')
            paths[key]['rust'] = path
            print(key,len(rows),'bypass',sum(bool(r) for _,r in rows),'branch and error controls rejected')
    (HERE/'paths.json').write_text(json.dumps(paths,indent=1)+'\n', encoding="utf-8")
    (HERE/'matrix.tsv').write_text(matrix, encoding="utf-8")


if __name__ == '__main__':
    main()
