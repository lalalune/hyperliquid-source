import hashlib
import subprocess
from place import caller, path, place, position, save

bodies = []
rows = bytearray()
count = 0
for root,call,gate,site,store,copy in [
    (0x1f7e100,0x1f810a7,0x1f806bb,0x1f7eff3,0x1f81f6f,0x1f7f20d),
    (0x4112920,0x41158a7,0x4114ea3,0x41137f0,0x411677f,0x4113a0a),
]:
    ops = caller(root)
    def dest(pc):
        assert ops[pc].mnemonic=='call'
        return ops[pc].operands[0].imm
    start = dest(call)
    bodies.append((start,place('3pdl',start,dict(more=dest(gate),value=dest(site)))))
    path(ops,call-44,'call')
    path(ops,call-25,'call')
    path(ops,call,'je')
    missing = path(ops,call+19,'je')[-1].operands[0].imm
    length = path(ops,missing,'call')[-2].operands[1].imm
    assert length==6
    path(ops,site,'je')
    path(ops,site+19,'jmp')
    path(ops,store,'jmp')
    base = path(ops,copy,'call')[1].disp
    assert ops[store].disp==ops[call+27].disp==ops[site+27].disp==8
    assert ops[store+5].disp-base==0xb98
    val = dest(site)
    reader = caller(val)
    for i in reader.values():
        print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
    def imm(offset):
        return reader[val+offset].operands[1].imm
    for offsets,flag in [([0x77,0x117,0x12f,0x148,0x160],0),([0x7d,0xab,0xcb,0xed],imm(0xeb))]:
        word = bytes(map(imm,offsets))
        assert reader[val+0x165].op_str=='eax, eax'
        for tag,name in enumerate([b'Local',b'Sandbox',b'Testnet',b'Mainnet']):
            prefix = b',"' + name + b'",\n '
            for n in range(1,len(word)+1):
                for extra in ([b'']+[bytes([x]) for x in range(256)] if n<len(word) else [b']',b',',b'']):
                    if n<len(word) and extra==word[n:n+1]:
                        continue
                    data = prefix+word[:n]+extra
                    code = 0 if n==len(word) else imm(0x19a if extra else 0x16e)
                    end = len(data) if code else len(prefix)+n
                    line,col = position(data[:end]) if code else (0,0)
                    rows.extend([len(data),end,code,line,col,tag,flag])
                    rows.extend(data)
                    count+=1
save(bodies)
subprocess.run(['work/pdl'],input=rows,check=True)
print('matched',count,hashlib.sha256(rows).hexdigest())
for index in (1,2,3,4):
    bad = rows.copy()
    bad[index]^=1
    result = subprocess.run(['work/pdl'],input=bad,capture_output=True)
    assert result.returncode and b'assertion' in result.stderr
    print('rejected',index)
