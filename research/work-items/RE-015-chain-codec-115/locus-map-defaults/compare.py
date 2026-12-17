"""Track bytes in the two optional map paths, with unknown stack bytes explicit."""
import hashlib
import subprocess
import sys
from pathlib import Path
from capstone.x86_const import X86_OP_IMM, X86_OP_REG, X86_OP_MEM

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"locus-map-completion"))
from compare import caller, path, rip, image
from replay import codec

assert __debug__


def span(start, end):
    out = []
    while start < end:
        i = ops[start]
        out.append(i)
        print(hex(start), i.bytes.hex(), i.mnemonic, i.op_str)
        start += i.size
    assert start == end
    return out


def alternatives(guard):
    cmp, branch = path(ops,guard,"jne")
    assert cmp.mnemonic == "cmp" and cmp.op_str.endswith(", rbx")
    absent = path(ops,branch.address+branch.size,"jmp")
    present = span(branch.operands[0].imm,absent[-1].operands[0].imm)
    return absent[:-1], present


def move(code, stack):
    regs = {}
    ptr = {"rsp":0}
    for i in code:
        dst,src = i.operands
        def addr(op):
            assert not op.mem.index
            return ptr[i.reg_name(op.mem.base)] + op.mem.disp

        def reg(op):
            return {"ax":"rax","al":"rax","eax":"rax","bl":"rbx","ebx":"rbx"}.get(
                i.reg_name(op.reg), i.reg_name(op.reg))

        if i.mnemonic == "lea":
            ptr[reg(dst)] = addr(src)
            continue
        if i.mnemonic in ("xor","xorps"):
            assert src.reg == dst.reg
            data = [0]*dst.size
        elif i.mnemonic in ("mov","movsd","movups","movaps","movzx"):
            if src.type == X86_OP_IMM:
                data = list(src.imm.to_bytes(dst.size,"little"))
            elif src.type == X86_OP_REG:
                data = regs[reg(src)][:dst.size]
            elif i.reg_name(src.mem.base) == "rip":
                data = list(image.read(rip(i),src.size))
                print("constant",hex(rip(i)),bytes(data).hex())
            else:
                data = stack[addr(src):addr(src)+src.size]
        else:
            raise AssertionError(i.mnemonic)
        if dst.type == X86_OP_REG:
            # Only low lanes consumed. The uaR cleanup flag writes AL,
            # leaving upper bytes of EAX unspecified.
            regs[reg(dst)] = (data + [None]*8 if i.reg_name(dst.reg)=="al"
                              else data + [0]*8)
        else:
            assert dst.type == X86_OP_MEM and len(data)==dst.size
            stack[addr(dst):addr(dst)+dst.size] = data


def reader(index, edge, call, back):
    table = rip(ops[start+0x25f])
    entry = image.read(table+4*index,4)
    arm = table+int.from_bytes(entry,"little",signed=True)
    print("dispatch",index,hex(table),entry.hex(),hex(arm))
    prefix = span(arm,edge+6)
    assert prefix[-1].mnemonic=="jae"
    duplicate = next(i for i in prefix if i.mnemonic=="jne")
    label = rip(ops[duplicate.operands[0].imm])
    print("duplicate",hex(label),image.read(label,3).hex())
    assert image.read(label,3)=={7:b"uaR",15:b"msc"}[index]
    success = span(prefix[-1].operands[0].imm,back+5)
    assert success[0].operands[1].imm==58 and ops[call].mnemonic=="call"
    assert success[-1].mnemonic=="jmp" and success[-1].operands[0].imm==start+0x1c0
    # Follow the non-error exit. The sentinel calculation touches RAX
    # only in the msc path where the second reader word lives in RDX.
    return [i for i in success if i.address>call and i.mnemonic in
            ("mov","movups","lea")]


rows = bytearray()
count = 0
for start,ua,msc,uout,mout,chain,copy,visitor,stub in [
    (0x1f7e100,0x1f803fd,0x1f8121b,0x1f814c1,0x1f8162d,0x1f816ea,0x1f7fd8b,0x2690d70,0x2cf1360),
    (0x4112920,0x4114bdc,0x4115a1b,0x4115cd1,0x4115e3d,0x4115efa,0x411450b,0x46826b0,0x45a8fe0),
]:
    ops = caller(start)
    _,base,size,call = path(ops,copy,"call")
    assert rip(call)==0x64df508 and size.operands[1].imm==0xba0
    if start == 0x1f7e100:
        ur = reader(7,0x1f7e78f,0x1f7ede9,0x1f7ee2d)
        mr = reader(15,0x1f7e6c1,0x1f7ecb2,0x1f7ed20)
    else:
        ur = reader(7,0x4112faf,0x41135e5,0x411362a)
        mr = reader(15,0x4112ee1,0x41134e0,0x411354e)
    u,m = alternatives(ua),alternatives(msc)
    us = span(uout,uout+32)
    ms = span(mout,mout+0x7a)
    cs = span(chain,chain+12)
    for flags in range(4):
        stack = [None]*0x3000
        # Distinct symbolic byte indices above 255 for each reader.
        if flags&1:
            stack[0x338:0x358] = range(256,288)
            move(ur,stack)
        if flags&2:
            stack[0x338:0x378] = range(288,352)
            move(mr,stack)
        stack[ops[chain].disp] = 352
        move(u[flags&1],stack)
        move(m[flags>>1]+us+ms+cs,stack)
        record = stack[base.disp:base.disp+size.operands[1].imm]
        known = [(j,v) for j,v in enumerate(record) if v is not None]
        assert len(known) == (97 if flags&2 else 92)
        print("projection",flags,[(hex(j),v) for j,v in known])
        for name in (b"Local", b"Sandbox", b"Testnet", b"Mainnet"):
            status,tag = codec.run_visitor(image,visitor,{stub:codec.error_stub},"visitor_result",name)[0]
            assert status=="ok"
            data = b'{"chn":"'+name+b'"}'
            for seed in range(64):
                inputs = hashlib.shake_256(bytes([seed])).digest(96)
                table = bytes(range(256))+inputs+bytes([tag])
                pad = seed*4+1
                expected = bytearray([pad])*len(record)
                for j,v in known:
                    expected[j] = table[v]
                rows.extend([len(data),flags,pad])
                rows.extend(data+inputs+expected)
                count += 1
subprocess.run(["work/defaults"],input=rows,check=True)
print("matched",count,hashlib.sha256(rows).hexdigest())
for offset in (0x9f8,0xa00,0xa38,0xa58,0xa72,0xa73,0xb9a):
    bad = rows.copy()
    bad[3+rows[0]+96+offset] ^= 1
    p = subprocess.run(["work/defaults"],input=bad,capture_output=True)
    assert p.returncode and b"assertion" in p.stderr
    print("rejected",hex(offset))
