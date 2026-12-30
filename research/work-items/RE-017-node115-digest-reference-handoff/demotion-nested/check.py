"""Full Rust drop comparisons and the history row's unwind handoff."""
import runpy
import subprocess
import tempfile
from pathlib import Path

here = Path(__file__).resolve().parent
tables = runpy.run_path(str(here.parent / 'demotion-unwind/tables.py'))
base, run, sha = (tables[k] for k in ('base', 'run', 'sha'))
body, decode = base['body'], base['decode']
nested, fallback = 0x57db080, 0x57d86d0
large, small = 0x51dfbc0, 0x51dda90
assert __debug__


def build(source, opt):
    with tempfile.TemporaryDirectory(dir='work') as td:
        root = Path(td)
        (root/'layout.rs').write_text(source, encoding="utf-8")
        subprocess.run(['rustc','--crate-type=staticlib','--emit=obj',f'-Copt-level={opt}',
                        '-Clto=thin','-Coverflow-checks=yes','-Csave-temps','layout.rs'],
                       cwd=root, check=True)
        obj, = root.glob('*layout*-cgu.*.rcgu.o')
        symbols = run('nm','-S',obj).splitlines()
        relocs = run('readelf','-Wr',obj)
        def section(name):
            out = root/'bytes'
            run('objcopy','--dump-section',name+'='+str(out),obj)
            b = out.read_bytes()
            out.unlink()
            return b
        def records(name):
            block = relocs.split("Relocation section '.rela"+name+"'")[1].split('\n\n')[0]
            return [l.split() for l in block.splitlines()[2:]]
        result = {}
        for a, key in [(nested,'layout..Nested'),(fallback,'layout..Map$LT$12_usize'),
                       (large,'dying_next'),(small,'dying_next')]:
            names = ['.text.'+l.split()[-1] for l in symbols if key in l]
            if a in (large, small):
                # Bind the Rust iterator using the actual next wrapper relocation.
                wrapper = '.text.next_'+('large' if a == large else 'small')
                name, = [r[4] for r in records(wrapper) if r[4] in names]
            else:
                name, = names
            result[a] = name, section(name), records(name)
        return result, section('.gcc_except_table.'+result[nested][0][6:])


def compare(a, target, built, report=False):
    name, raw, records = built[a]
    assert len(raw) == len(target)
    if report:
        print(name, sha(raw), raw.hex())
    normalized = bytearray(target)
    ops = decode(a,target)
    sites = {}
    for k,i in ops.items():
        if i.mnemonic == 'call' or (i.mnemonic == 'jmp' and 'rip' in i.op_str):
            if i.imm_size:
                sites[k+i.imm_offset] = i.operands[0].imm, 'R_X86_64_PLT32'
            else:
                assert 'rip' in i.op_str
                sites[k+i.disp_offset] = i.address+i.size+i.disp, 'R_X86_64_GOTPCREL'
    for r in records:
        pos, _, kind, _, symbol, sign, addend = r
        pos = int(pos,16)
        dest, expected = sites.pop(pos)
        if report:
            print(' '.join(r), '=>', hex(dest))
        assert (kind,sign,addend) == (expected,'-','4')
        if dest == 0x64df4a0:
            assert symbol == 'release'
        elif dest == 0x64df4c0:
            assert symbol.endswith('16panic_in_cleanup')
        elif dest == 0x63f0a50:
            assert symbol == '_Unwind_Resume'
        else:
            assert dest in (large,small,fallback) and symbol == built[dest][0]
        assert raw[pos:pos+4] == bytes(4)
        normalized[pos:pos+4] = bytes(4)
    assert not sites
    diffs = [i for i in range(len(raw)) if target[i] != raw[i]]
    residual = [i for i in range(len(raw)) if normalized[i] != raw[i]]
    if report:
        print('length', len(raw), 'raw differences', diffs, 'outside RELA', residual)
    # Independent scheduling check only. Preserve all differences in byte metrics.
    spans = [(0x57,0x5f),(0xf9,0x105)] if a == nested else [(0x52,0x5e)]
    for start,end in spans:
        want = [bytes(i.bytes) for i in decode(a+start,normalized[start:end]).values()]
        got = [bytes(i.bytes) for i in decode(a+start,raw[start:end]).values()]
        assert got == want[1:] + want[:1]
        assert ops[start].mnemonic == 'mov' and ops[start].op_str.startswith('rdi, qword ptr')
        if report:
            print('schedule', hex(start), normalized[start:end].hex(), raw[start:end].hex())
    assert residual and all(any(lo <= i < hi for lo,hi in spans) for i in residual)


if __name__ == '__main__':
    print(sha(base['data']), base['cs'].__version__, base['rels'])
    print(run('rustc','-Vv').strip())
    src = (here/'layout.rs').read_text(encoding="utf-8")
    print('layout', sha(src.encode()))
    built, lsda = build(src,2)
    assert (built,lsda) == build(src,2)
    wrong, _ = build(src.replace('l.size(), 0','l.size(), 1'),2)
    alt, _ = build(src,3)
    for a in (nested,fallback,large,small):
        print(hex(a),'target/O2/O3 extents', len(body(a)),len(built[a][1]),len(alt[a][1]))
    for a in (nested,fallback):
        base['dump'](a)
        compare(a,body(a),built,True)
        for i in range(len(body(a))):
            bad = bytearray(body(a))
            bad[i] ^= 1
            try:
                compare(a,bad,built)
            except (AssertionError,KeyError):
                continue
            raise ValueError(i)
        for other in (wrong,alt):
            try:
                compare(a,body(a),other)
            except (AssertionError,KeyError):
                continue
            raise ValueError('unexpected candidate')
        print('rejected', len(body(a)), 'mutations, changed flags and O3')
    tables['verify'](nested,0x6d13a8,lsda,{
        0x96:(0x14d,0),0x136:(0,0),0x157:(0x164,1),0x15f:(0,0),0x164:(0,0)})
