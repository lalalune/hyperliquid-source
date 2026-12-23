# SPDX-License-Identifier: MIT
# FDE reader adapted from RE-012-node115-i11361-pair-b/verify.py (MIT).
"""Static #115 block projection and JSON key comparison. No target execution."""
import hashlib
from pathlib import Path
import struct

import capstone as cs

if not __debug__:
    raise SystemExit("assertions required")

# Read just this ELF64 little-endian image. Check the exact CIE records that
# decode PC-relative signed 32-bit initial locations for the selected FDEs.
def sections(data):
    assert data[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<H", data, 18)[0] == 62
    table = struct.unpack_from("<Q", data, 40)[0]
    stride, count, index = struct.unpack_from("<HHH", data, 58)
    assert stride == 64 and index < count and table + count * stride <= len(data)
    rows = [struct.unpack_from("<IIQQQQIIQQ", data, table + stride * i) for i in range(count)]
    start, n = rows[index][4:6]
    names = data[start:start+n]
    for pos, _, _, va, off, size, *_ in rows:
        yield dict(name=names[pos:names.index(0, pos)].decode(), address=va, offset=off, size=size)


CIES = {0xca6ed8: "00000000017a5200017810011b0c070890010000",
        0x103d604: "00000000017a504c5200017810079b11244b051b1b0c070890010000"}


def sha(b):
    return hashlib.sha256(b).hexdigest()


w = Path(__file__).resolve().parent
binpath = Path("artifacts/node/115/hl-node")
data = binpath.read_bytes()
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert sha(data) == digest
print("RE-012-node115-i11361-uncles", digest, "Capstone", cs.__version__)
sec = {s["name"]: s for s in sections(data)}
for name in (".rodata", ".eh_frame", ".eh_frame_hdr"):
    assert sec[name]["offset"] == sec[name]["address"]
t = sec[".text"]
bias = t["address"] - t["offset"]
assert bias == 4096
raw = [f"node115 {digest} ELF-VA x86-64 Intel text-bias={bias:#x}"]


def section(name):
    s = sec[name]
    return data[s["offset"]:s["offset"] + s["size"]]


def literal(va, n):
    r = sec[".rodata"]
    assert r["address"] <= va <= r["address"] + r["size"] - n
    word = data[va:va+n]
    raw.append(f"DATA {va:x} {word.hex()} {word!r}")
    return word.decode()


# Resolve the selected .eh_frame_hdr rows to actual PC-relative FDEs and CIEs.
block, header, entry, array = 0x299e250, 0x22db990, 0x25ac080, 0x25383b0
wanted = {block, header, entry, array, 0x25bf160, 0x25a4460, 0x1720370, 0x2a05f60,
          0x2d02b00, 0x2dd5580, 0x2d058b0, 0x2a24880, 0x2a0b330, 0x22d0ca0, 0x260aba0}
wanted.update({0x2a0bf50,0x2a191e0,0x2b3ddb0,0x2b2be60,0x2698f40,0x26985d0,0x1968f20,0x41d5d90,
               0x176cc20,0x432b940,0x25b4a80,0x298c550,0x2e4b3d0,0x2a31790,0x2b16f30,0x2cf2d10,0x2a23350})
original = set(wanted)
wanted.update((0x2d02e80, 0x2dd6320, 0x2d04540))
extra = []
h = sec[".eh_frame_hdr"]["address"]
assert data[h:h+4] == bytes.fromhex("011b033b")
frame = sec[".eh_frame"]["address"]
assert h + 4 + struct.unpack_from("<i", data, h+4)[0] == frame
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code, spans = {}, {}
for rel, ptr in struct.iter_unpack("<ii", section(".eh_frame_hdr")[12:]):
    start, fde = h + rel, h + ptr
    if start not in wanted:
        continue
    n, delta, pc, size = struct.unpack_from("<IIii", data, fde)
    cie = fde + 4 - delta
    length, zero = struct.unpack_from("<II", data, cie)
    assert frame <= cie < fde < fde+4+n <= frame + sec[".eh_frame"]["size"] and not zero
    assert data[cie+4:cie+4+length].hex() == CIES[cie]
    end = start + size
    assert start not in spans and fde+8+pc == start and t["address"] <= start < end <= t["address"]+t["size"]
    body = data[start-bias:end-bias]
    spans[start] = (end, sha(body))
    (raw if start in original else extra).append(f"FDE {fde:x} CIE {cie:x} {start:x}..{end:x} {sha(body)}")
    ins = list(md.disasm(body, start))
    assert sum(i.size for i in ins) == size
    code.update((i.address, i) for i in ins)
assert set(spans) == wanted

# Successful checked-row path. All addresses are linked VAs.
slots={0x6449510:0x2b2be60,0x6449528:0x2b16f30,0x64e25a8:0x41d5d90,
       0x64e22d8:0x176cc20,0x64e2258:0x1720370}
callbacks={0x6450980:0x2dd6320, 0x6450b60:0x2d04540, 0x6445618:0x2a23350,
           0x64508c0:0x2dd5580, 0x6450b80:0x2d058b0, 0x6445688:0x2a24880, 0x64e13d8:0x946dcc}
slots.update(callbacks)
memcpy=0x64df508
seen={}
for at,kind,value in struct.iter_unpack('<QQq',section('.rela.dyn')):
    if at in slots or at==memcpy:
        assert at not in seen
        if at==memcpy:
            assert kind==(7<<32|6)
            pos=struct.unpack_from('<I',section('.dynsym'),7*24)[0]
            assert section('.dynstr')[pos:pos+7]==b'memcpy\0'
            seen[at]='memcpy'
        else:
            assert kind==8
            seen[at]=value
        (extra if at in callbacks else raw).append(f'RELA {at:x} {kind:x} {value:x}')
assert seen==slots|{memcpy:'memcpy'}
def rip(pc):
    i=code[pc]
    m=i.operands[-1].mem
    assert m.base==cs.x86.X86_REG_RIP
    return pc+i.size+m.disp
def expect(pc,asm):
    i=code[pc]
    assert i.mnemonic+' '+i.op_str==asm,(hex(pc),asm,i.mnemonic,i.op_str)
def disp(pc,op=1):
    return code[pc].operands[op].mem.disp
def imm(pc):
    return code[pc].operands[-1].imm
def check():
    for pc,target in [(0x2a2372a,0x2a0b330),(0x2a24ac8,0x2a0b330),(0x2a0b3fa,0x2a0bf50),
        (0x2a0c08e,0x2a191e0),(0x2a1934e,0x2b3ddb0),(0x2a1936f,0x2e4b3d0),
        (0x2b2c078,0x2698f40),(0x2698fc4,0x26985d0),(0x2698618,0x1968f20),
        (0x19690f4,0x17b82e0),(0x196973d,0x17b82e0),(0x41d5e2f,0x432b940),
        (0x299e2ba,0x22db990),(0x299e332,0x25ac080),(0x22db9dd,0x25b4a80),
        (0x22dba1d,0x25b4a80),(0x298c604,0x2a31790),(0x298c61a,0x25bf160)]:
        expect(pc,f'call {target:#x}')
    for pc,slot in [(0x2a0b784,0x64e2258),(0x19693ee,0x64e25a8),(0x1969b95,0x64e25a8),(0x41d5da5,0x64e22d8)]:
        assert code[pc].mnemonic=='call' and rip(pc)==slot
    # Body vector +338 in the wire object, qword +10 into xmm2 high lane.
    expect(0x176cc57,'lea r15, [r14 + 0x338]')
    expect(0x176cca4,'mov rcx, qword ptr [r15 + 0x10]')
    expect(0x176cca8,'mov qword ptr [rsp + 0x28], rcx')
    expect(0x176cd6f,'movaps xmm2, xmmword ptr [rsp + 0x20]')
    expect(0x176cd87,'movups xmmword ptr [rbx + 0x350], xmm2')
    count=disp(0x176cd87,0)+disp(0x176cca8,0)-disp(0x176cd6f)
    base=disp(0x41d5d9d)
    assert count==0x358 and base==0xd0 and disp(0x41d5e1f)==base+count
    expect(0x41d5f1b,f'cmp qword ptr [rsp + {base+count:#x}], 0')
    expect(0x41d5f24,'jne 0x41d5f85')
    expect(0x41d5f85,'mov word ptr [rbx + 0x10], 0x165')
    expect(0x41d5f8b,'mov qword ptr [rbx], 1')
    expect(0x41d605e,'lea rdi, [rbx + 8]')
    assert disp(0x41d6062)==base
    expect(0x41d6075,'mov qword ptr [rbx], 0')
    # Both decoder arms check the status, then take the payload at +8.
    for pc,branch,src in [(0x19693f4,0x19693fc,0x1969402),(0x1969b9b,0x1969ba3,0x1969cac)]:
        assert imm(pc)==1 and disp(pc,0)+8==disp(src)
    expect(0x19693fc,'je 0x196aecc')
    expect(0x1969ba3,'jne 0x1969c9f')
    expect(0x196ad1c,'jne 0x196a51f')
    expect(0x196b88b,'jmp 0x196a52e')
    expect(0x2698622,'jne 0x26986df')
    expect(0x2698fed,'jne 0x269903d')
    expect(0x2b2c089,'jne 0x2b2c0a0')
    # The task descriptor is installed at +10. Run at +0, result reader at +18.
    assert rip(0x2b3de71)==0x6449510
    expect(0x2b3de78,'mov qword ptr [rsp + 0x90], rsi')
    expect(0x2b3df3b,'lea rsi, [rsp + 0x80]')
    expect(0x2b3dfa5,'mov rax, r15')
    expect(0x2e4b464,'mov rax, qword ptr [rdi + 0x10]')
    expect(0x2e4b46d,'call qword ptr [rax + 0x18]')
    expect(0x2b2c26c,'mov dword ptr [rsp + 0x470], 1')
    expect(0x2b2c2ad,'lea r12, [rbx + 0x38]')
    expect(0x2b16f73,'cmp dword ptr [rsp], 1')
    expect(0x2b16f7d,'add r14, 0x40')
    # (size setup, call, missing prefix, length) for each ordinary success copy.
    for size,call,skip,n in copies:
        expect(size,f'mov edx, {n:#x}')
        if call in (0x196b2ec,0x196b363):
            expect(call,'call r13')
            assert rip(0x196b2dd)==memcpy
        else:
            assert code[call].mnemonic=='call' and rip(call)==memcpy
        assert skip <= 0x80 and count+8<=skip+n
    # Tail copies in reader, adapter and materializer. Check positions, not just lengths.
    for src,origin,dst,dest,skip in [
        (0x196a417,0x610,0x196a41f,0x18a0,0x28),(0x1969d4b,0x9a0,0x1969e0e,0xd80,0x28),
        (0x196aacd,0x230,0x196ab46,0x1150,0x28),(0x196b3aa,0x1150,0x196b3b2,0x230,0x28),
        (0x269904a,0x3c8,0x2699083,0,0x28),(0x2a193c8,0x90,0x2a194b2,0,0x28),
        (0x2a0c133,0xf8,0x2a0c231,0,0x38),(0x2a0b475,0x80,0x2a0b57f,0x460,0x70)]:
        assert disp(src)==origin+skip and (imm(dst) if code[dst].mnemonic=='add' else disp(dst))==dest+skip
    assert disp(0x2a0b5b9)==0x460 and disp(0x2a0b5b1)==disp(0x2a0b77c)==0xcd8
    assert disp(0x17206d7)-disp(0x1720397)==count
    expect(0x17206df,'mov qword ptr [rsp + 0x70], rax')
    expect(0x1720f3c,'mov rbx, qword ptr [rsp + 0x70]')
    expect(0x1720fc2,'test rbx, rbx')
    expect(0x1720fc5,'je 0x1721017')
    expect(0x1721081,'mov qword ptr [r12 + 0x3a0], rbx')
    assert disp(0x1721081,0)==disp(0x299e31c)+disp(0x25383bf)==0x3a0
    expect(0x25383e0,'je 0x2538444')
    assert data[rip(0x299e323):rip(0x299e323)+imm(0x299e32d)]==b'uncles'
    # Two additional header constraints, independent of the array. No hashing.
    expect(0x432b951,'test rdx, rdx')
    expect(0x432b954,'je 0x432ba0f')
    assert (rip(0x432ba1a),rip(0x432ba0f))==(0x457d80,0x457d90)
    expect(0x41d5f52,'jne 0x41d5f85')
    assert disp(0x41d5f26)-base==disp(0x22db9c7)==0x80
    assert disp(0x41d5eee)-base==disp(0x22dba07)==0xa0
    assert disp(0x41d5ec0)-base==disp(0x22dbab7)==0x220
    expect(0x41d5ecb,'je 0x41d5ed7')
    expect(0x41d5ecd,'xorps xmm0, xmm0')
    assert (rip(0x41d5ee3),rip(0x41d5ed7))==(0x457c40,0x457c50)
    expect(0x41d5f19,'jne 0x41d5f85')
    expect(0x25b4b01,'jmp 0x298c550')
    expect(0x298c571,'mov word ptr [rsp + 6], 0x7830')
    assert rip(0x298c593)==rip(0x2a317a9)==0x455d40
    assert data[0x455d40:0x455d50]==b'0123456789abcdef'
    assert imm(0x298c612)==66
copies=[]
for row in '''41d606a 41d606f 0 378
1969412 1969417 0 378
196a427 196a42c 28 350
196b2e4 196b2ec 0 378
196b35b 196b363 0 3c8
196b3ba 196b3bf 28 3b8
196b862 196b867 0 3e0
1969c9f 1969cb4 0 378
1969d3e 1969d53 28 350
1969e09 1969e1e 28 350
196a71b 196a720 0 378
196aadd 196aae2 28 350
196ab56 196ab5b 28 350
196a52e 196a536 0 3e0
26986e4 26986ec 0 3e0
2699057 269905c 28 3b8
269908c 2699091 28 3b8
2b2c0c5 2b2c0ca 18 3c8
2b2c12a 2b2c12f 18 3c8
2b2c213 2b2c218 28 3b8
2b2c261 2b2c266 28 3b8
2b2c2c1 2b2c2c9 0 3e8
2b16f60 2b16f65 0 3e8
2b16f89 2b16f91 0 3e0
2b16ffe 2b17006 0 3e0
2e4b47e 2e4b488 0 3e0
2a193d8 2a193dd 28 3b8
2a1946c 2a19471 28 3b8
2a194be 2a194c6 28 3b8
2a0c143 2a0c148 38 3a8
2a0c19b 2a0c1a0 38 3a8
2a0c23d 2a0c245 38 3a8
2a0b485 2a0b48a 70 370
2a0b58f 2a0b594 70 370
2a0b5c1 2a0b5c6 0 378
172039f 17203a4 0 378'''.splitlines():
    copies.append(tuple(int(s,16) for s in row.split()))
check()
print(len(spans),'complete FDEs,',len(copies),'copy sites, 12 relative slots and dynamic memcpy')
for pc,offset,mask in [(0x41d5f1b,-1,1),(0x41d5f24,0,1),(0x176cc57,-4,8),(0x19693ee,-4,8),
        (0x1969b95,-4,8),(0x2b3de71,-4,8),(0x2e4b46d,-1,8),(0x2a0b485,-4,0x40),
        (0x17206d7,-4,8),(0x41d5ecb,0,1),(0x432b954,1,1)]:
    orig=code[pc]
    b=bytearray(orig.bytes)
    b[offset]^=mask
    code[pc]=next(md.disasm(bytes(b),pc))
    try: check()
    except AssertionError:
        print('REJECT',hex(pc),orig.bytes.hex(),'->',b.hex(),code[pc].mnemonic,code[pc].op_str)
    else: raise ValueError(hex(pc))
    finally: code[pc]=orig
check()
for at,n in [(0x457d80,32),(0x457c40,32),(0x455d40,16),(rip(0x299e323),6),(rip(0x22db9d1),10),(rip(0x22dba11),9)]:
    raw.append(f'DATA {at:x} {data[at:at+n].hex()}')
for pc,i in code.items():
    if any(start<=pc<spans[start][0] for start in original if start not in (0x2d02b00,0x2dd5580,0x2a05f60,0x2a24880,0x2d058b0,0x22d0ca0,0x260aba0,0x25bf160,0x25a4460)):
        raw.append(f'{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
producer = ('\n'.join(raw)+'\n').encode()
assert producer == (w/'producer.txt').read_bytes()
print('producer.txt', sha(producer))


# Extra checks on both method registrations, the admission branch and the
# distinct positive-count paths. Calls use the normal-return edge here.
def reachable(start, entry=None, without=(), stop=()):
    pending = [entry if entry is not None else start]
    visited = set()
    while pending:
        pc = pending.pop()
        if pc in visited or pc in without:
            continue
        assert start <= pc < spans[start][0]
        visited.add(pc)
        i = code[pc]
        if pc in stop or i.mnemonic in ("ret", "ud2"):
            continue
        if i.group(cs.CS_GRP_JUMP):
            if i.operands[0].type == cs.CS_OP_IMM:
                pending.append(imm(pc))
            elif pc in (0x299e3db, 0x2538479):
                # Both writers have an error tail call after the stack restore.
                assert i.mnemonic == "jmp" and rip(pc) == 0x64e13c8
            else:
                # Five ordinary transaction arms observed in the full view.
                assert pc == 0x1720aa7 and rip(0x1720a99) == 0x47ed2c
                table = 0x47ed2c
                arms = [table + x for x in struct.unpack_from("<5i", data, table)]
                assert arms == [0x1720aa9, 0x1720bb3, 0x1720af1, 0x1720b15, 0x1720acd]
                pending.extend(arms)
            if i.mnemonic == "jmp":
                continue
        pending.append(pc + i.size)
    return visited


def routes():
    for method, key, width, call, register, loaders, poll_call, reply in (
        (b"eth_getBlockByHash", 0x2a060ef, 0x2a060fe, 0x2a06103, 0x2d02e80,
         (0x2d02ee8, 0x2dd63ac, 0x2d04924), 0x2d0493d, 0x2d04be8),
        (b"eth_getBlockByNumber", 0x2a06125, 0x2a06134, 0x2a06139, 0x2d02b00,
         (0x2d02b68, 0x2dd560c, 0x2d05c0c), 0x2d05c25, 0x2d05ec0),
    ):
        assert data[rip(key):rip(key)+imm(width)] == method
        expect(call, f"call {register:#x}")
        for site, owner in zip(loaders, (0x2dd6320, 0x2d04540, 0x2a23350)
                               if method.endswith(b"Hash") else (0x2dd5580, 0x2d058b0, 0x2a24880)):
            assert callbacks[rip(site)+24] == owner
        expect(poll_call, "call qword ptr [rax + 0x18]")
        expect(reply, "call 0x22d0ca0")
    expect(0x2a236b5, "call 0x2698b20")
    expect(0x2a236c0, "cmp rax, 1")
    expect(0x2a236c4, "jne 0x2a2378d")
    expect(0x2a236ca, "mov qword ptr [rbx + 0xb8], 5")
    expect(0x2a236d5, "mov qword ptr [rbx + 0xc0], rdx")
    expect(0x2a0c265, "mov r12d, 2")
    expect(0x2a0c26b, "jmp 0x2a0c1e6")
    expect(0x2a0b59a, "cmp r15, 2")
    expect(0x2a0b59e, "jne 0x2a0b5b1")
    expect(0x2a0b5a0, "mov qword ptr [rsp + 0x840], 2")
    expect(0x2a0b5ac, "jmp 0x2a0b7fd")
    expect(0x2a0b78a, "cmp dword ptr [rsp + 0x80], 2")
    expect(0x2a0b792, "jne 0x2a0b7e2")
    for size, call, skip in (
        (0x2a0b7f2, 0x2a0b7f7, 0), (0x2a0b805, 0x2a0b80d, 0),
        (0x2a24af2, 0x2a24af7, 0), (0x2a24b2c, 0x2a24b34, 0),
        (0x2a2375f, 0x2a23764, 8), (0x2a237a4, 0x2a237ac, 8),
        (0x2a237c6, 0x2a237ce, 8), (0x2a237e2, 0x2a237ea, 0),
        (0x22d0d4b, 0x22d0d50, 0), (0x22d0dde, 0x22d0de6, 0),
    ):
        expect(size, f"mov edx, {0x3c0-skip:#x}")
        if call in (0x2a237ac, 0x2a237ce):
            expect(call, "call r13")
            assert rip(0x2a2379d) == memcpy
        else:
            assert code[call].mnemonic == "call" and rip(call) == memcpy
    expect(0x22d0e31, "call 0x260aba0")
    expect(0x260ad46, "cmp rax, 2")
    expect(0x260ad4a, "jne 0x260ad67")
    assert data[rip(0x260ad4c):rip(0x260ad4c)+imm(0x260ad53)] == b"null"
    expect(0x260ad6d, "call 0x299e250")


def admission():
    for pc, asm in (
        (0x176cc30, "mov r14, rsi"), (0x176cc33, "mov rbx, rdi"),
        (0x41d5d9a, "mov rbx, rdi"), (0x41d6096, "jmp 0x41d5dbd"),
        (0x19693de, "lea rdi, [rsp + 0xd80]"), (0x19693f4, "cmp dword ptr [rsp + 0xd80], 1"),
        (0x1969b85, "lea rdi, [rsp + 0x230]"), (0x1969b9b, "cmp dword ptr [rsp + 0x230], 1"),
    ):
        expect(pc, asm)
    start = 0x41d5d90
    all_paths = reachable(start)
    assert {0x41d606f, 0x41d6075, 0x41d5f8b, 0x41d6081} <= all_paths
    # Every ordinary path to the success return writes its output discriminant.
    assert reachable(start, without=(0x41d5f8b, 0x41d6075)).isdisjoint({0x41d5fd2})
    assert 0x41d6075 not in reachable(start, without=(0x41d606f,))
    assert code[0x41d5f1b].operands[0].size == 8
    assert 0x41d5f1b + code[0x41d5f1b].size == 0x41d5f24
    for mandatory in (0x41d5f1b, 0x41d5f24, 0x41d5f26):
        assert 0x41d606f not in reachable(start, without=(mandatory,))
    bad = reachable(start, imm(0x41d5f24))
    assert 0x41d5f8b in bad and 0x41d606f not in bad
    assert 0x41d5fd2 not in reachable(start, imm(0x41d5f24), without=(0x41d5f8b,))
    # No intervening call or store to the guarded count on the accepted tail.
    for pc in all_paths:
        if 0x41d5f26 <= pc < 0x41d606f and pc not in bad:
            i = code[pc]
            assert i.mnemonic != "call"
            for op in i.operands:
                if op.type == cs.CS_OP_MEM and op.access & cs.CS_AC_WRITE:
                    assert op.mem.base == cs.x86.X86_REG_RSP
                    assert op.mem.disp+op.size <= 0x428 or op.mem.disp >= 0x430


def projection():
    start = 0x1720370
    stop = 0x1721081
    # Compute reachability to the count store across both transaction modes.
    assert stop in reachable(start, stop=(stop,))
    expect(0x2a0b774, "lea rdi, [rsp + 0x80]")
    expect(0x2a0b77c, "lea rsi, [rsp + 0xcd8]")
    expect(0x1720392, "mov qword ptr [rsp + 0x58], rdi")
    expect(0x1720397, "lea rdi, [rsp + 0x578]")
    expect(0x17206d7, "mov rax, qword ptr [rsp + 0x8d0]")
    expect(0x172105e, "mov r12, qword ptr [rsp + 0x58]")
    expect(0x1721071, "mov qword ptr [r12 + 0x390], rax")
    for mandatory in [(0x17203a4,), (0x17206d7,), (0x17206df,), (0x1720c85, 0x1720ead), (0x1720f3c,), (0x1721017,)]:
        assert stop not in reachable(start, without=mandatory, stop=(stop,))
    for tag, store in enumerate((0x1720ead, 0x1720c85)):
        expect(store, f"mov qword ptr [rsp + 0xd0], {tag}")
        assert stop in reachable(start, store, stop=(stop,))
    expect(0x1720c94, "jmp 0x1720ebc")
    expect(0x1720f41, "mov rsi, rbx")
    expect(0x1720f44, "shl rsi, 5")
    expect(0x1720f5a, "je 0x1720f6e")
    expect(0x1720f77, "test rsi, rsi")
    expect(0x1720f7a, "je 0x1720faa")
    expect(0x1720faa, "mov ebp, 1")
    expect(0x1720fa3, "test rbx, rbx")
    expect(0x1720fa6, "jne 0x1720fc7")
    expect(0x1720fd1, "mov r12, rbx")
    expect(0x1720feb, "call r14")
    expect(0x1721007, "add r13, 0x300")
    expect(0x172100e, "add r15, 0x20")
    expect(0x1721012, "dec r12")
    expect(0x1721015, "jne 0x1720fe0")
    expect(0x1721079, "mov qword ptr [r12 + 0x398], rbp")
    assert rip(0x1721047) == memcpy
    # Exclude direct overwrites of the saved count between the spill and reload.
    for pc, i in code.items():
        if 0x17206df < pc < 0x1720f3c:
            for op in i.operands:
                if op.type == cs.CS_OP_MEM and op.access & cs.CS_AC_WRITE and op.mem.base == cs.x86.X86_REG_RSP:
                    assert op.mem.disp+op.size <= 0x70 or op.mem.disp >= 0x78
        if 0x1720f3c < pc < stop:
            assert not {i.reg_name(reg) for reg in i.regs_access()[1]} & {"rbx","ebx","bx","bl","bh"}


def writer():
    assert 0x299e3c7 in reachable(block)
    assert 0x299e3c7 not in reachable(block, without=(0x299e332,))
    assert 0x299e35f not in reachable(block, without=(0x299e332,))
    expect(0x299e25a, "mov rbx, rdi")
    expect(0x299e31c, "lea rcx, [rbx + 0x390]")
    expect(0x299e340, "cmp dword ptr [rbx + 0x370], 2")
    expect(0x299e347, "je 0x299e36d")
    expect(0x299e35f, "call 0x25a4460")
    expect(0x25ac092, "mov rbx, rcx")
    expect(0x25ac0cf, "call 0x25bf160")
    expect(0x25ac0f5, "mov rsi, rbx")
    expect(0x25ac101, "jmp 0x25383b0")
    expect(0x25383bb, "mov r14, qword ptr [rsi + 8]")
    expect(0x25383bf, "mov r12, qword ptr [rsi + 0x10]")
    expect(0x25383dd, "test r12, r12")
    expect(0x25383e8, "call 0x298c550")
    expect(0x25383f2, "shl r12, 5")
    expect(0x25383f6, "add r14, 0x20")
    expect(0x25383fa, "add r12, -0x20")
    expect(0x2538410, "test r12, r12")
    expect(0x2538413, "je 0x2538444")
    expect(0x2538430, "call 0x298c550")
    expect(0x2538435, "add r14, 0x20")
    expect(0x2538439, "add r12, -0x20")
    expect(0x2538440, "je 0x2538410")
    assert 0x2538453 in reachable(array, imm(0x25383e0))
    assert {0x25383e8, 0x2538430}.isdisjoint(reachable(array, imm(0x25383e0)))
    assert 0x25383e8 in reachable(array, 0x25383e0 + code[0x25383e0].size)
    assert rip(0x25bf191) == 0x64e13d8
    literal_at = rip(0x299e323)
    key = data[literal_at:literal_at+imm(0x299e32d)]
    assert all(data[callbacks[0x64e13d8]+char] == 0 for char in key)
    assert data[rip(0x299e350):rip(0x299e350)+imm(0x299e35a)] == b"transactions"
    for site in (0x25bf183, 0x25bf25a, 0x25bf273, 0x25ac0e8, 0x25383cf, 0x2538453):
        expect(site, "call 0x22f2f70")
    q, end, colon, left, right = (data[rip(i):rip(i)+1] for i in
        (0x25bf177, 0x25bf264, 0x25ac0d9, 0x25383c3, 0x2538444))
    assert q+key+end+colon+left+right == b'"uncles":[]'


routes()
admission()
projection()
writer()

# Record additional instructions absent from the original producer transcript.
for line in extra:
    print(line)
for pc in (
    0x2a060ef, 0x2a060fe, 0x2a06103, 0x2d02ee8, 0x2dd63ac, 0x2d04924,
    0x2d0493d, 0x2d04be8, 0x2a236b5, 0x2a2372a, 0x2a06125, 0x2a06134,
    0x2a06139, 0x2d02b68, 0x2dd560c, 0x2d05c0c, 0x2d05c25, 0x2d05ec0,
    0x2a24ac8, 0x2a24af2, 0x2a24af7, 0x2a24b2c, 0x2a24b34,
    0x22d0d4b, 0x22d0d50, 0x22d0dde, 0x22d0de6, 0x22d0e31, 0x260ad46,
    0x260ad4a, 0x260ad4c, 0x260ad53, 0x260ad6d, 0x25bf177, 0x25bf183,
    0x25bf191, 0x25bf25a, 0x25bf264, 0x25bf273,
):
    i = code[pc]
    print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
for at, length in ((rip(0x2a060ef), 18), (rip(0x2a06125), 20), (0x47ed2c, 20),
                   (rip(0x260ad4c), 4), (rip(0x299e350), 12)):
    print(f"DATA {at:x} {data[at:at+length].hex()}")
for pc in (0x25bf177, 0x25bf264, 0x25ac0d9, 0x25383c3, 0x2538444):
    print(f"DATA {rip(pc):x} {data[rip(pc)]:02x}")
print("PASS hash and number routes, ten reply copies, null bypass and field order")
print('PASS matched quote, key, colon and bracket bytes for "uncles":[]')

# Evaluate only the decoded branch predicates. These are width and direction
# controls, including high-only bits, not fabricated archive rows.
def next_pc(pc, equal):
    branch = code[pc]
    assert branch.mnemonic in ("je", "jne")
    return imm(pc) if equal == (branch.mnemonic == "je") else pc + branch.size


for count in (0, 1, 2, 1 << 32, (1 << 64) - 1):
    guard = code[0x41d5f1b]
    assert guard.mnemonic == "cmp" and guard.operands[0].size == 8
    decision = next_pc(0x41d5f24, count == imm(0x41d5f1b))
    assert decision == (0x41d5f85 if count else 0x41d5f26)
    print(f"COUNT {count:#x} checked-row next={decision:#x}")
    if count < 3:
        branch = next_pc(0x1720f7a, (count << imm(0x1720f44)) == 0)
        assert branch == (0x1720f7c if count else 0x1720faa)
        loop = next_pc(0x1720fa6 if count else 0x1720fc5, count == 0)
        assert loop == (0x1720fc7 if count else 0x1721017)
        put = next_pc(0x25383e0, count == 0)
        assert put == (0x25383e2 if count else 0x2538444)
        print(f"GENERIC {count} projection={loop:#x} array={put:#x}")

# Re-decode single-instruction edits in memory. No files are changed.
for pc, pos, mask, verify in (
    (0x2a060fe, 1, 1, routes), (0x2a2375f, 1, 8, routes),
    (0x41d5f1b, 0, 8, admission), (0x41d6096, 1, 1, admission),
    (0x1720f7a, 0, 1, projection), (0x1720fa6, 0, 1, projection),
    (0x25383dd, 0, 8, writer), (0x25383e8, 1, 1, writer),
    (0x299e347, 0, 1, writer), (0x25ac101, 1, 1, writer),
):
    orig = code[pc]
    b = bytearray(orig.bytes)
    b[pos] ^= mask
    changed, = md.disasm(bytes(b), pc)
    assert changed.size == orig.size
    code[pc] = changed
    try:
        verify()
    except AssertionError:
        print("REJECT", hex(pc), orig.bytes.hex(), "->", b.hex(), changed.mnemonic, changed.op_str)
    else:
        raise ValueError(hex(pc))
    finally:
        code[pc] = orig
for verify in (check, routes, admission, projection, writer):
    verify()
print("PASS checked-row guard, transaction modes, zero and nonzero array branches, 21 mutations rejected")
