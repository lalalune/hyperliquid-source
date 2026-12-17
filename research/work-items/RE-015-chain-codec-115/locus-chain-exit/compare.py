"""Static CFG witnesses plus composed visitor and delimiter traces."""
import hashlib
import struct
import subprocess
from collections import deque
from pathlib import Path

root = Path(__file__).resolve().parents[1]
# Load by path because the earlier map replay also uses the name compare.
import importlib.util
spec = importlib.util.spec_from_file_location("finish",root/"locus-finish/compare.py")
finish = importlib.util.module_from_spec(spec)
spec.loader.exec_module(finish)
from replay import image, codec, position


def witness(ops, start, end):
    todo = deque([start])
    prev = {start: None}
    while todo:
        pc = todo.popleft()
        if pc == end:
            break
        i = ops[pc]
        edges = [] if i.mnemonic in ("jmp","ret","ud2") else [pc+i.size]
        if i.mnemonic.startswith("j") and i.op_str.startswith("0x"):
            edges.append(i.operands[0].imm)
        for edge in edges:
            if edge in ops and edge not in prev:
                todo.append(edge)
                prev[edge] = pc
    path = []
    pc = end
    while pc is not None:
        path.append(pc)
        pc = prev[pc]
    print("CFG witness",hex(start),hex(end),len(path))
    for pc in reversed(path):
        i = ops[pc]
        print(hex(pc),i.bytes.hex(),i.mnemonic,i.op_str or "-")


rows = bytearray()
count = 0
for entry, calls, ends, visitor, stub in [
    (0x1f7e100,[0x1f7ef67,0x1f8107b],[0x1f7fda9,0x1f7f22b],0x2690d70,0x2cf1360),
    (0x4112920,[0x4113764,0x411587b],[0x4114529,0x4113a28],0x46826b0,0x45a8fe0),
]:
    ops = finish.caller(entry)
    assert finish.imm(ops,calls[0]) == finish.imm(ops,calls[1])
    for seq, call in enumerate(calls):
        finish.dump(ops,call,call+36)
        assert finish.imm(ops,call+5) == 1 and ops[call+13].mnemonic == "je"
        failure = finish.imm(ops,call+13)
        assert ops[failure].disp == ops[call+5].disp+8
        store = finish.imm(ops,failure+(8 if seq else 13))
        assert ops[store].disp == ops[store+8].disp+8 and finish.imm(ops,store+8) == 2
        assert ops[ends[seq]-22].disp == ops[store+8].disp
        assert finish.imm(ops,ends[seq]-14) == 0xba0
        witness(ops,failure,ends[seq])
        close = finish.scan(finish.imm(ops,ends[seq]),seq)
        prefix = b'[0,1,2,3,4' if seq else b'{"chn"'
        sep = b',\n' if seq else b':\n'

        def emit(tail, used, depth, kind, peek=False):
            global count
            data = prefix+tail
            at = len(prefix)+used
            after = depth
            line = col = 0
            if not 50 <= kind < 54:
                prior = at
                at, discarded = close(data,at)
                after = 256 if depth == 256 else 1 if kind == 24 else depth+1
                line,col = position(data[:at if kind >= 200 else prior+peek])
            rows.extend(struct.pack("<9H",len(data),2 if kind == 201 else seq,len(prefix),
                                    depth,at,after,kind,line,col)+data)
            count += 1

        for b in [b""]+[bytes([i]) for i in range(256)]:
            if not seq:
                emit(b' \n'+b,0,2,201)
            if b not in (sep[:1],b' ',b'\r',b'\n',b'\t'):
                code = (2 if seq else 3) if not b else (200 if b == b']' else 7) if seq else 6
                emit(b' \n'+b,2,2,code,True)
        for name in [b"Local",b"Sandbox",b"Mainnet",b"Testnet",b"LOCAL"]:
            status,tag = codec.run_visitor(image,visitor,{stub:codec.error_stub},"visitor_result",name)[0]
            quoted = b'"'+name+b'"'
            for suffix in [b"",b" \n}",b"\t]",b", \n]",b",true",b" \rX"]:
                for depth in [1,2,254,256]:
                    for obj in [False,True]:
                        token = b'{'+quoted+b':null}' if obj else quoted
                        tail = sep+token+suffix
                        if obj and depth == 1:
                            emit(tail,len(sep),depth,24,True)
                        elif status == "ok":
                            emit(tail,len(sep)+len(token),depth,50+tag)
                        else:
                            emit(tail,len(sep)+len(quoted)+obj,depth,0)
        for token,code in [(b'{"Local":true',100),(b'{"Local":nulX',9)]:
            emit(sep+token+b'}]',len(sep)+len(token),2,code)

probe = ["work/exit-chain"]
subprocess.run(probe,input=rows,check=True)
print("matched",count,hashlib.sha256(rows).hexdigest())
for index in range(8,18,2):
    rows[index] ^= 1
    bad = subprocess.run(probe,input=rows,capture_output=True)
    assert bad.returncode and b"assertion" in bad.stderr
    print("rejected",index)
    rows[index] ^= 1
