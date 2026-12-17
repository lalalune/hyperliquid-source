"""Extract both ordered guard paths and replay every successful sibling mask."""
import hashlib
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"locus-map-completion"))
from compare import caller, path, rip, image
from replay import codec, position


def branch(ops, pc):
    while True:
        i = ops[pc]
        print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)
        pc += i.size
        if i.mnemonic in ("je", "jne"):
            dest = i.operands[0].imm
            return (pc, dest) if i.mnemonic == "je" else (dest, pc)
        assert not i.mnemonic.startswith("j")


rows = bytearray()
count = 0
for start, entry, pool, fmt, visitor, stub in [
    (0x1f7e100,0x1f7e2db,0x5d3be3,0x2e31fb0,0x2690d70,0x2cf1360),
    (0x4112920,0x4112afb,0x7c374d,0x46f32c0,0x46826b0,0x45a8fe0),
]:
    ops = caller(start)
    pc = path(ops, entry, "jne")[-1].operands[0].imm
    messages = {}
    for index in range(16):
        pc, absent = branch(ops, pc)
        if index in (7, 15):
            join = path(ops, absent, "jmp")[-1].operands[0].imm
            while pc != join:
                i = ops[pc]
                assert i.mnemonic.startswith(("mov", "lea"))
                print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)
                pc += i.size
            continue
        fail = path(ops, absent, "call")
        assert fail[-1].operands[0].imm == fmt
        va = rip(fail[0])
        assert va == pool+index*3
        label = image.read(va, fail[2].operands[1].imm)
        [template] = [rip(i) for i in fail if i.op_str.startswith("rdi, [rip")]
        raw = image.read(template,20)
        assert len(label)==3 and raw[0]==15 and raw[16:]==bytes.fromhex("c0016000")
        messages[index] = raw[1:16]+label+raw[18:19]
        print(index, hex(va), label.hex(), hex(template), raw.hex())
    print("assembly",hex(pc))
    for name in (b"Local", b"Sandbox", b"Testnet", b"Mainnet"):
        status, tag = codec.run_visitor(image, visitor, {stub:codec.error_stub},"visitor_result",name)[0]
        assert status=="ok"
        data = b'{"'+image.read(pool+15,3)+b'":"'+name+b'" \n }!'
        line,col = position(data[:-1])
        for mask in range(8192):
            flags = mask & 63
            tail = mask >> 6
            present = (flags&31) | 32 | ((flags&32)<<1) | (tail<<8)
            msg = next((v for k,v in messages.items() if not present>>k&1),b"")
            rows.extend([len(data),flags,tail,tag,7,line,col,len(msg)])
            rows.extend(data+msg)
            count += 1
subprocess.run(["work/required"],input=rows,check=True)
print("matched",count,hashlib.sha256(rows).hexdigest())
for index in (3,4,5,6,8+rows[0],len(rows)-len(data)-6):
    bad = rows.copy()
    bad[index] ^= 1
    p = subprocess.run(["work/required"],input=bad,capture_output=True)
    assert p.returncode and b"assertion" in p.stderr
    print("rejected",index)
