"""RE-009 #115 complete directory error destructor, compile-only."""
import contextlib
import io
from pathlib import Path
import runpy
import subprocess as sp
import tempfile

assert __debug__
here = Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()):
    r = runpy.run_path(str(here.parent / 'retained-options/replay.py'))
raw, sha, out = r['raw'], r['sha'], r['output']
a = 0x3d57fc0
caller = 0x3d5ed10
target = r['extent'](a)
print('RE-009 storage node115', sha(raw), 'capstone', r['cs'].__version__)
for tool in ('rustc', 'objcopy', 'objdump', 'readelf'):
    print(out(tool, '--version').splitlines()[0])
for addr in (a, caller, 0x635de30):
    print('FDE', hex(addr), *map(hex, r['fde'][addr]), sha(r['extent'](addr)))
md = r['cs'].Cs(r['cs'].CS_ARCH_X86, r['cs'].CS_MODE_64)
md.detail = True
calls = []
for i in md.disasm(r['extent'](caller), caller):
    if i.mnemonic == 'call' and i.op_str == hex(a):
        calls.append(i.address)
        print('xref', hex(i.address), i.bytes.hex(), i.op_str)
assert calls == [0x3d5ef59, 0x3d60046]
assert len(target) == 209
print('target', target.hex())
for i in md.disasm(target, a):
    print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str.strip() or '-')
assert i.address+i.size == a+209

def build(tmp, tune):
    obj = tmp/'probe.o'
    args = ['rustc','--edition=2021','--crate-type=lib','-O','--emit=obj']
    if tune:
        args.append('-Cllvm-args=-inline-cold-callsite-threshold=1000')
    sp.run(args + [here/'drop.rs','-o',obj], check=True)
    def section(name):
        sp.run(['objcopy','--dump-section',f'{name}={tmp}/dump',obj],check=True)
        return (tmp/'dump').read_bytes()
    rows = [line.split() for line in out('objdump','-r','-j','.text.release',obj).splitlines()
            if line.startswith('0')]
    return section('.text.release'), section('.gcc_except_table.release'), rows

with tempfile.TemporaryDirectory() as t:
    tmp = Path(t)
    base = build(tmp, False)[0]
    print('default', len(base), sha(base), base.hex())
    assert len(base) == 173
    result = build(tmp, True)
    assert result == build(tmp, True)
source, table, rows = result
print('source',len(source),sha(source),source.hex())
print('LSDA',table.hex())
for row in rows:
    print(*row)
ls = r['fde'][a][2]
assert table == raw[ls:ls+16] == bytes.fromhex('ffff010a3e058a0100438e0100000000')
offsets = [107,134,181,197,205]
expected = [(off,'R_X86_64_GOTPCREL','sdallocx') for off in offsets[:-1]]
expected.append((205,'R_X86_64_PLT32','_Unwind_Resume'))
assert [(int(off,16),kind,sym.split('-')[0]) for off,kind,sym in rows] == expected
assert all(sym.endswith('-0x0000000000000004') for _,_,sym in rows)
slot, plt = 0x64df4a0, 0x63f0a50
assert r['slots'][slot] == 0x635de30
jump = next(md.disasm(raw[plt-4096:plt-4096+6],plt))
assert jump.mnemonic == 'jmp' and plt+6+jump.operands[0].mem.disp == 0x64ee178
line, = [x for x in out('readelf','-Wr',r['node']).splitlines() if x.startswith('00000000064ee178 ')]
assert 'R_X86_64_JUMP_SLOT' in line and '_Unwind_Resume@' in line
print('GOT',hex(slot),'RELATIVE',hex(r['slots'][slot]),'PLT',hex(plt),jump.bytes.hex(),line)

def compare(body, candidate):
    assert len(body) == len(candidate) == 209
    pos = 0
    for off in offsets:
        assert body[pos:off] == candidate[pos:off]
        assert candidate[off:off+4] == bytes(4)
        dest = a+off+4+int.from_bytes(body[off:off+4],'little',signed=True)
        assert dest == (plt if off == 205 else slot)
        pos = off+4
    assert body[pos:] == candidate[pos:]

compare(target,source)
for j in range(len(target)):
    bad = bytearray(target)
    bad[j] ^= 1
    try:
        compare(bad,source)
    except AssertionError:
        continue
    raise AssertionError(j)
print('raw equal bytes',sum(x==y for x,y in zip(target,source)), '/209 normalized-only 1/1, 5 verified displacements, rejected 209/209 single-byte mutations')
