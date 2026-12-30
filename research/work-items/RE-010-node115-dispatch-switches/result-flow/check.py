"""Static byte provenance from the first call through the reply discriminator."""
from pathlib import Path
import json
import sys
import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import verify as v
from verify import require

ARMS = (5, 16, 17, 41, 43, 47, 61, 62, 71, 74, 75, 81, 91)


def flow(code, call, success, trace):
    # Each byte of the opaque returned value has a distinct symbolic origin.
    stack = [f"input{i}" for i in range(112)] + [None] * 128
    regs = {}
    pc = call.address + call.size
    branch = check = None
    for _ in range(40):
        ins = code[pc]
        trace[hex(pc)] = ins.bytes.hex()
        pc += ins.size
        op = ins.mnemonic
        if op == 'cmp' and ins.op_str == 'ebp, 0x3b9aca00':
            require(check is not None and branch is None, 'missing test')
            expected = [14 if success else 15] + [None] * 15
            expected += [None] * 112 if success else [f"input{i}" for i in range(112)]
            require(stack[112:] == expected, 'reply bytes')
            return hex(check), hex(ins.address)
        if op == 'cmp':
            require(check is None and ins.op_str == 'word ptr [rsp], 0x1a2', 'result tag')
            check = ins.address
            branch = success
        elif op in ('je', 'jne'):
            require(branch is not None, 'unknown flags')
            if branch == (op == 'je'):
                pc = int(ins.op_str, 0)
            branch = None
        elif op == 'jmp':
            pc = int(ins.op_str, 0)
        elif op in ('mov', 'movaps'):
            dst, src = ins.operands
            def key(x):
                if x.type == capstone.CS_OP_REG:
                    return ins.reg_name(x.reg)
                require(x.type == capstone.CS_OP_MEM and ins.reg_name(x.mem.base) == 'rsp'
                        and not x.mem.index and not x.mem.segment
                        and 0 <= x.mem.disp <= len(stack) - x.size, 'stack operand')
                return slice(x.mem.disp, x.mem.disp + x.size)
            if src.type == capstone.CS_OP_IMM:
                require(dst.size == 1, 'unexpected constant')
                value = [src.imm]
            else:
                k = key(src)
                value = regs[k] if isinstance(k, str) else stack[k]
            k = key(dst)
            require(len(value) == dst.size, 'width')
            if isinstance(k, str):
                regs[k] = value
            else:
                stack[k] = value
        else:
            raise ValueError((hex(ins.address), op, ins.op_str))
    raise ValueError('unterminated conversion')


def inspect(body, base, rows, column):
    code = v.decode(body, base)
    trace, paths = {}, {}
    for i in ARMS:
        row = rows[i]
        call = code[int(row[column], 0)]
        require(call.mnemonic == 'call', 'missing arm call')
        trace[hex(call.address)] = call.bytes.hex()
        first, _, args, _ = v.walk(code, int(row[3 if base else 4], 0))
        require(first.address == call.address, "call path")
        writes = [x for x in args if x.op_str.startswith('rdi,')]
        require(writes[-1].op_str == 'rdi, rsp', 'hidden result pointer')
        a = flow(code, call, False, trace)
        require(a == flow(code, call, True, trace), 'exit mismatch')
        paths[i] = [row[2], hex(call.address), *a]
    require(len({p[2] for p in paths.values()}) == (3 if base else 1), 'test count')
    require(len({p[3] for p in paths.values()}) == 1, 'timer join')
    return dict(start=hex(base), length=len(body), sha256=v.digest(body),
                paths=paths, instructions=trace)


def main():
    node = v.read_target(v.NODE.read_bytes())
    obj = v.Object(v.compile_roots())
    other = v.Object(v.compile_roots())
    v.DECODER.detail = True
    out = dict(target=v.SHA, capstone=capstone.__version__, flags=v.FLAGS)
    for name in ('direct', 'timed'):
        rec, body, rows = v.switch(node, obj, name, 0)
        require(obj.function(name) == other.function(name), 'build drift')
        base, table, size = v.SWITCHES[name]
        off = node.offset(base)
        raw = node.blob[off:off+size]
        target = inspect(raw, base, rows, 6)
        source = inspect(body, 0, rows, 9)
        for old, new, reason in [('66813c24a201', '66813c24a101', 'result tag'),
                                 ('0f28442460', '0f28442450', 'reply bytes')]:
            damaged = raw.replace(bytes.fromhex(old), bytes.fromhex(new))
            try:
                inspect(damaged, base, rows, 6)
            except ValueError as e:
                require(str(e) == reason, str(e))
            else:
                raise ValueError('accepted damaged ' + reason)
        out[name] = dict(target=target, source=source)
        print(name, len(body), size, '13 pairs, both outcomes, tag and lane controls passed')
    (HERE / 'paths.json').write_text(json.dumps(out, indent=2) + '\n', encoding="utf-8")


if __name__ == '__main__':
    main()
