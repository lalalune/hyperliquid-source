"""Compose scanner, string reader, field dispatch, visitor and completion."""
import hashlib
import importlib.util
import struct
import subprocess
from pathlib import Path

root = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("scanner",root/"locus-map-next/compare.py")
scanner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scanner)
from replay import image, codec, position, body
from compare import rip
finish = scanner.finish
imm = finish.imm
rows = bytearray()
count = 0
slot = 0x64e08f8
off, target = image.relative_addends([slot])[slot]
print("RELATIVE",hex(slot),hex(off),hex(target))
string = body(target)
assert target == 0x5c56b60 and imm(string,0x5c56baa) == 0x5c55f50
assert imm(string,0x5c56c57) == 34 and imm(string,0x5c56be3) == 92
for start, site, back, end, pool, visitor, stub in [
    (0x1f7e100,0x1f7e2c8,0x1f7ef86,0x1f7fda9,0x5d3be3,0x2690d70,0x2cf1360),
    (0x4112920,0x4112ae8,0x4113783,0x4114529,0x7c374d,0x46826b0,0x45a8fe0),
]:
    scan = scanner.scan(start,site,back,end)
    ops = finish.caller(start)
    call = site+80
    finish.dump(ops, call-24,call+87)
    assert rip(ops[call]) == slot and imm(ops,call+6) == imm(string,0x5c56cd2)
    assert imm(ops,call+22) == imm(ops,imm(ops,site+13)+8)
    va = imm(ops,call+44)
    field = finish.caller(va)
    labels = [struct.pack("<HB",imm(field,va+18+i*25),imm(field,va+28+i*25)) for i in range(16)]
    assert b"".join(labels[:7]) == image.read(pool,21)
    print("labels",hex(pool),labels)
    table = rip(ops[call+71])
    entry = image.read(table+20,4)
    arm = table+struct.unpack("<i",entry)[0]
    dup = imm(ops,arm+5)
    finish.dump(ops,arm,arm+20)
    finish.dump(ops,dup,dup+83)
    assert ops[arm].disp == ops[back-4].disp and imm(ops,arm)==4
    assert rip(ops[dup]) == pool+15
    template = image.read(rip(ops[dup+58]),22)
    missing = image.read(0x4325c4,20)
    print("tag5",hex(table),entry.hex(),hex(arm),template.hex(),missing.hex())
    duplicate = template[1:18]+labels[5]+template[20:21]
    def emit(data, flags, at, tag, kind, msg=b"", first=0, pos=None):
        global count
        error = kind < 50 or kind == 100
        line,col = pos or (position(data[:at]) if error else (0,0))
        rows.extend([len(data),flags,at,5+error,first,tag,kind,line,col,len(msg)])
        rows.extend(data+msg)
        count += 1
    def complete(prefix,tag):
        data = prefix+b' \n }!'
        for flags in range(64):
            present = [flags>>i&1 for i in range(6)]
            present.insert(5,tag!=4)
            if all(present):
                emit(data,flags,len(data)-2,tag,70+tag)
            else:
                msg = missing[1:16]+labels[present.index(0)]+missing[18:19]
                emit(data,flags,len(data)-1,tag,100,msg,int(tag==4))
    complete(b'{',4)
    def quoted(label,mask):
        return b'"'+b''.join(b'\\u%04x'%b if mask>>i&1 else bytes([b])
                             for i,b in enumerate(label))+b'"'
    for name in [b'Local',b'Sandbox',b'Testnet',b'Mainnet']:
        status,tag = codec.run_visitor(image,visitor,{stub:codec.error_stub},"visitor_result",name)[0]
        assert status=="ok"
        for mask in range(8):
            token = b'"'+name+b'"'
            if mask&1:
                token = b'{'+token+b':null}'
            prefix = b'{\n '+quoted(labels[5],mask)+b' : '+token
            complete(prefix,tag)
            for i,label in enumerate(labels+[b'Chn',b'chnx',b'']):
                for variant in range(8):
                    key = prefix+b',\n '+quoted(label,variant)
                    if i==5:
                        for tail,n in [(b':?',0),(b' \n}!',3),(b'',0),(b' ,',1)]:
                            emit(key+tail,63,len(key)+n,tag,100,duplicate)
                    else:
                        emit(key+b' :?',63,len(key),tag,50+min(i,16))
            for tail in [b'']+[bytes([b]) for b in range(256)]:
                data = prefix+b' \n,'+tail
                at,_,_,kind,line,col = scan(data,len(prefix),0)
                if kind==1:
                    emit(data,63,len(data),tag,imm(string,0x5c56d06))
                else:
                    emit(data,63,at,tag,kind,pos=(line,col))
            for b in range(32):
                key = prefix+b', "ab'+bytes([b])
                emit(key+b' }',63,len(key)+2,tag,imm(string,0x5c56d18),pos=position(key))
probe = ["work/map-chain"]
subprocess.run(probe,input=rows,check=True)
print("matched",count,hashlib.sha256(rows).hexdigest())
for index in [*range(2,9),16]:
    bad = rows.copy()
    bad[index] ^= 1
    result = subprocess.run(probe,input=bad,capture_output=True)
    assert result.returncode == 101 and b"assertion" in result.stderr
    print("rejected",index)
