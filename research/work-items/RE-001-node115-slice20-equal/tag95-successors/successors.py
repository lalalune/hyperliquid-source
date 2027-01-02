"""RE-010 #3914. Pair the successor CFGs from the ready exits."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'tag95-initial-cursors'))
from check import decode, images, md

# target start, Rust start, target stop, Rust stop, target/Rust register swaps
ROWS = {
    '4same': [(0x2b5,0x235,0x372,0x2f2,('rdx','rdi')),
              (0x423,0x3f3,0x4e2,0x4b2,('rdi','rdx'))],
    '5order': [(0x1f2,0x1e2,0x2c5,0x2b5,()),
               (0x466,0x434,0x530,0x500,('r12','r15'))],
}


def shape(i, swap):
    def reg(n):
        name = i.reg_name(n)
        # The eighth load reads the old scratch before defining the cursor.
        if swap == ("rdi","rdx") and 0x470 <= i.address <= 0x49e and name == "rdx":
            return name
        if swap and name in swap:
            return swap[1-swap.index(name)]
        if swap == ('rdx','rdi') or swap == ('rdi','rdx'):
            return {'edi':'edx','edx':'edi'}.get(name,name)
        return name

    if i.mnemonic == 'nop':
        return ('nop',)
    args = []
    for o in i.operands:
        if o.type == 1:
            value = reg(o.reg)
        elif o.type == 2:
            value = 'edge' if i.mnemonic.startswith('j') else o.imm
        else:
            m = o.mem
            value = (reg(m.segment),reg(m.base),reg(m.index),m.scale,m.disp)
        args.append((o.type,o.size,value))
    return i.mnemonic, args


def edges(i):
    after = i.address+i.size
    if not i.mnemonic.startswith('j'):
        return [after]
    dest = i.operands[0].imm
    return [dest] if i.mnemonic == 'jmp' else [dest,after]


def match(t,c,row):
    a,b,end,stop,swap = row
    todo = [(a,b)]
    paired = {end:stop}
    while todo:
        x,y = todo.pop()
        if x in paired:
            if not (paired[x] == y):
                raise AssertionError()
            continue
        if not (y not in paired.values()):
            raise AssertionError()
        paired[x] = y
        u,v = t[x],c[y]
        if not (shape(u,swap) == shape(v,())):
            raise AssertionError((hex(x),hex(y),u.op_str,v.op_str))
        todo.extend(zip(edges(u),edges(v),strict=True))
    if not (any(end in edges(t[x]) for x in paired if x != end)):
        raise AssertionError()
    del paired[end]
    return sorted(paired.items())


def compare(base,t,c,row):
    pairs = match(t,c,row)
    equal = tests = 0
    for x,y in pairs:
        left,right = t[x],c[y]
        equal += left.bytes == right.bytes
        print(hex(base+x),left.bytes.hex(),left.mnemonic,left.op_str,
              hex(y),right.bytes.hex(),right.mnemonic,right.op_str or '-')
        for body,i in ((t,left),(c,right)):
            if i.mnemonic == 'nop':
                continue
            fields = []
            if i.disp_size:
                fields.append(i.disp_offset)
            if i.imm_size:
                fields.append(i.imm_offset-1 if i.mnemonic.startswith('j') and
                              i.mnemonic != 'jmp' else i.imm_offset)
            for field in fields:
                data = bytearray(i.bytes)
                data[field] ^= 1
                body[i.address], = md.disasm(bytes(data),i.address)
                try:
                    match(t,c,row)
                except (AssertionError,KeyError):
                    tests += 1
                else:
                    raise AssertionError(('miss',hex(i.address)))
                finally:
                    body[i.address] = i
    print('paired',len(pairs),'identical instructions',equal,'bytes',
          sum(t[x].size for x,y in pairs),sum(c[y].size for x,y in pairs),
          'controls',tests)


if __name__ == '__main__':
    for symbol,base,target,candidate in images(Path(sys.argv[1])):
        for row in ROWS[symbol]:
            compare(base,decode(target),decode(candidate),row)
