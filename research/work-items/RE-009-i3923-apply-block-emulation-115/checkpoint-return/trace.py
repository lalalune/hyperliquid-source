"""Track byte provenance across the three checkpoint copy stages."""
import contextlib
import io
import runpy
from pathlib import Path

with contextlib.redirect_stdout(io.StringIO()):
    t = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                           'shallow-tree-split' / 'trace_split.py'))
print('RE-009 #3923 #115', t['digest'], 'capstone', t['capstone'].__version__)
md = t['md']
md.detail = True
for start in (0x5a04e40, 0x5a06600, 0x5a07ec0, 0x5a08720):
    end = t['bounds'][start]
    pos = start - t['base'] + t['offset']
    body = t['image'][pos:pos + end - start]
    code = {i.address: i for i in md.disasm(body, start)}
    assert sum(i.size for i in code.values()) == len(body)
    print('FDE', hex(start), hex(end), t['hashlib'].sha256(body).hexdigest())
    if start < 0x5a07ec0:
        dest = {0x5a04e40: '0x5a07ec0', 0x5a06600: '0x5a08720'}[start]
        call, = [i for i in code.values() if i.mnemonic == 'call' and i.op_str == dest]
        print(hex(call.address), call.bytes.hex(), call.mnemonic, call.op_str)
        continue
    delta = start - 0x5a07ec0
    def show(i):
        print(f'{i.address:x} {i.bytes.hex():22s} {i.mnemonic} {i.op_str}')
    for a in [0x5a07ed4, 0x5a07ede, 0x5a07f2e, 0x5a07f38, 0x5a07f6e,
              0x5a07f78, 0x5a0801e, 0x5a080b9]:
        show(code[a+delta])
    assert code[0x5a07f2e+delta].op_str == 'rax, 0x8000000000000000'
    assert code[0x5a07f38+delta].op_str == 'qword ptr [rbx], rax'
    assert code[0x5a07ede+delta].op_str == 'r15, qword ptr [rsi + 0x28]'
    def copies(lo, hi, stack, out):
        regs = {'r15': bytes(range(56, 64))}
        mem = {'rsp': stack, 'rbx': out}
        while lo < hi:
            i = code[lo+delta]
            show(i)
            lo += i.size
            assert i.mnemonic in ('mov', 'movaps', 'movups')
            dst, src = i.operands
            def location(op):
                assert op.type == 3 and not op.mem.index
                return mem[i.reg_name(op.mem.base)], op.mem.disp
            if src.type == 1:
                value = regs[i.reg_name(src.reg)]
            else:
                buf, offset = location(src)
                value = buf[offset:offset+src.size]
            assert len(value) == dst.size
            if dst.type == 1:
                regs[i.reg_name(dst.reg)] = value
            else:
                buf, offset = location(dst)
                buf[offset:offset+dst.size] = value
        assert lo == hi
    stack = bytearray([255]*0x200)
    stack[:56] = range(56)
    stack[0x130:0x150] = range(96, 128)
    copies(0x5a08023, 0x5a08092, stack, None)
    stack[:0x40] = bytes([255])*64
    stack[0x180:0x1a0] = range(64, 96)
    copies(0x5a082b5, 0x5a08351, stack, None)
    for lo in (0x5a083da, 0x5a084f2):
        out = bytearray([255]*128)
        copies(lo, lo+0x5f, stack, out)
        assert sorted(out) == list(range(128))
        print('mapping', out.hex())
