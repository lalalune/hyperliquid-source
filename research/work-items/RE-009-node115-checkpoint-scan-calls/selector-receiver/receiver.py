"""RE-009. Backward reaching definitions at both exact-selector drop calls."""
from collections import defaultdict
from pathlib import Path
import sys
import capstone as cs

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root/'scan-landings'))
from trace import decode, eh_frame_records, capture, read, body, digest, resolve, call


def reaching(ins, stop, reg):
    pred = defaultdict(set)
    for pc, i in ins.items():
        if i.mnemonic.startswith('j'):
            assert i.operands[0].type == cs.CS_OP_IMM
            pred[i.operands[0].imm].add(pc)
        if i.mnemonic not in ('jmp', 'ret', 'ud2'):
            pred[pc+i.size].add(pc)
    seen, defs, todo = set(), set(), [stop]
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        seen.add(pc)
        if not pred[pc]:
            assert ins[pc].mnemonic == "nop", hex(pc)
            continue
        for prev in pred[pc]:
            i = ins[prev]
            if any(i.reg_name(r) in (reg, reg+'d', reg+'w', reg+'b')
                   for r in i.regs_access()[1]):
                defs.add(prev)
            else:
                todo.append(prev)
    return sorted(defs), sorted(seen)


def routes(ins, start, success=False):
    # Track only the known result of the capacity/niche comparison.
    seen, todo = set(), [start]
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        seen.add(pc)
        if pc in (0x18a, 0xa56):
            continue
        i = ins[pc]
        assert not any(i.reg_name(r).startswith('r15') for r in i.regs_access()[1])
        if pc == 0xa4a:
            todo.append(0xa56 if success else 0xa4c)
            continue
        if i.mnemonic.startswith('j'):
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ('jmp', 'ret', 'ud2'):
            todo.append(pc+i.size)
    print('route', hex(start), len(seen), 'gate/slow/drop/success',
          [hex(p) for p in (0x16f,0xc56,0x18a,0xa56) if p in seen])
    assert (seen & {0x16f,0xc56,0x18a,0xa56}) == (
        {0xa56} if success else {0x16f,0xc56,0x18a})
    assert (0x7b7 in seen) == (start == 0x742)


def dispatch(code, base, rows, rel, table, drop):
    assert code[0x17d:0x192] == bytes.fromhex('48b80000000000000080498906498b074c89ffff10')
    assert code[0xcc6:0xcd1] == bytes.fromhex('4889c3498b074c89ffff10')
    assert code[0xc56:0xc58] == b'\xff\x15'
    assert resolve(code, base, 0xc58) == 0x64df9f0
    assert rel[0x64df9f0] == 0x5c87d50 and rel[table] == drop
    assert code[0xc5c] == 0xe9 and resolve(code, base, 0xc5d) == base+0x17d
    for pc, expected in [(0x191,(0,0)), (0xc5b,(0xcc6,0)), (0xcd0,(0xcd6,1))]:
        assert [(p,a) for lo,hi,p,a in rows if lo <= pc < hi] == [expected]
    assert code[0xcd6:0xcd8] == b'\xff\x15'
    assert resolve(code, base, 0xcd8) == 0x64df4c0 and rel[0x64df4c0] == 0x1680cab


def inspect(base, msg, ctor, table, drop):
    code = body(node, base)
    ins = {i.address:i for i in md.disasm(code, 0)}
    assert sum(i.size for i in ins.values()) == len(code) == 3467
    loc = frames[base]['lsda']
    rows = decode(read(node, loc, 200), ins, len(code))
    print('selector', hex(base), len(code), digest(code), 'LSDA', hex(loc))
    for n in [0x14a, 0x73a, 0x8e3]:
        call(node, base+n, msg)
        assert code[n+5:n+8] == bytes.fromhex('4989c7')
    call(node, msg+65, ctor)
    assert code[0x91:0x93] == b'\xff\x15' and resolve(code,base,0x93) == 0x64e0968
    assert code[0x97:0xa7] == bytes.fromhex('4c8b7c2420837c2418010f84ab000000')
    # The loaded success vector aliases r15 syntactically. r12 is its capacity
    # on this arm and the error niche on the other arm.
    assert code[0x67e:0x688] == bytes.fromhex('4c8b6424604c8b7c2468')
    assert code[0x7b7:0x7c1] == bytes.fromhex('49bc0000000000000080')
    assert code[0xa35:0xa56] == bytes.fromhex(
        '48b800000000000000804939c4488bac24e8000000750a4c8b742478e919f7ffff')
    for start in (0x152,0x742,0x8eb,0x688):
        routes(ins, start, start == 0x688)
    for stop, reg, want in [(0xa3f,'r12',[0x67e,0x7b7]), (0x16f,'r15',
                             [0x97,0x14f,0x683,0x73f,0x8e8]),
                            (0xc56,'r15',[0x97,0x14f,0x683,0x73f,0x8e8]),
                            (0x18a,'r15',[0x97,0x14f,0x683,0x73f,0x8e8])]:
        defs, seen = reaching(ins, stop, reg)
        print(hex(base+stop), reg, [hex(base+p) for p in defs], len(seen))
        assert defs == want
    for lo,hi in [(0x86,0xa7),(0x14a,0x192),(0x665,0x688),(0x73a,0x742),
                  (0x7b7,0x7c1),(0x8e3,0x8eb),(0xa35,0xa56),(0xc24,0xc61),(0xcc6,0xcdc)]:
        print(hex(base+lo), code[lo:hi].hex())
    for make, slot, target in [(ctor,table,drop),(0x14cc070,0x63fa3a8,0x14cb850)]:
        raw = body(node, make)
        assert raw[5:8] == b'\x48\x8d\x05' and resolve(raw,make,8) == slot
        print('constructor', hex(make), raw.hex(), 'slot', hex(slot), 'drop',
              hex(target), len(body(node,target)), digest(body(node,target)))
        args = (base,rows,rel,slot,target)
        dispatch(code,*args)
        for off in (0x186,0x18c,0x191,0xc58,0xc5d,0xccb,0xcd0,0xcd8):
            bad = bytearray(code)
            bad[off] ^= 1
            try:
                dispatch(bad,*args)
            except AssertionError:
                continue
            raise ValueError(off)
        try:
            dispatch(code,base,rows,{**rel,slot:rel[slot+8]},slot,target)
        except AssertionError:
            print('rejected eight code mutations and slot substitution')
        else:
            raise ValueError('accepted adjacent slot')


md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
print(sys.version.split()[0], cs.__version__)
node = capture()
rel = node.relative()
frames = {f['start']:f for f in eh_frame_records(node.blob,node.sections)[1]
          if f['start'] in (0x25d3f20,0x59ffa30)}
assert rel[0x64e0968] == 0x1501290
call(node,0x150134b,0x14cc980)
call(node,0x14cc9be,0x14cc070)
for va in (0x1501290,0x14cc980):
    print(hex(va),body(node,va).hex())
inspect(0x25d3f20,0x2a02000,0x2a020b0,0x6444bb8,0x2a01a40)
inspect(0x59ffa30,0x4ece230,0x4ece2a0,0x649e478,0x4ecddc0)
