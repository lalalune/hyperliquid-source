"""RE-009 #3923. Spot result producers on both ABCI begin-block routes."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'lists', 'research/work-items/RE-009-abci-row-lists/verify.py')
lists = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lists)
from dispatch import Target, compare, require, sha
import unwind_compare_115 as unwind

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
base, fold, prior = lists.base, lists.fold, lists.prior
PAIR, SHORT, WIDE = 0x562f0e0, 0x58672e0, 0x5864060
FREE, COPY, RESUME = 0x64df4a0, 0x64df508, 0x63f0a50
SYMBOL = {0x5af1060:'wide_route', 0x5af14e0:'short_route', RESUME:'_Unwind_Resume'}
EXPECTED = {WIDE:[0x5af1060,COPY,FREE,FREE,RESUME], SHORT:[0x5af14e0,COPY,FREE,FREE,RESUME]}


def routes(t):
    rows = []
    for a, pc, target in [
        (0x5a04e40,0x5a04fe9,0x5483850), (0x5483850,0x5483a78,0x54b66b0),
        (0x54b66b0,0x54bbb99,PAIR), (0x5a06600,0x5a067ad,0x5483f50),
        (0x5483f50,0x5484194,0x54a9c70), (0x54a9c70,0x54af329,PAIR),
        (0x54b66b0,0x54bba4e,0x5b2e9a0), (0x5b2e9a0,0x5b2ea65,SHORT),
        (0x54a9c70,0x54af1de,0x5b319f0), (0x5b319f0,0x5b31ab5,WIDE),
        (SHORT,0x58673c3,0x5af14e0), (WIDE,0x5864143,0x5af1060),
        (0x5af14e0,0x5af1673,0x5590380), (0x5af1060,0x5af11f3,0x558cc90),
    ]:
        ins, va = base.edges(t,a)[pc-a+1]
        require(ins.address == pc and va == target and ins.mnemonic == 'call', 'caller')
        rows.append(dict(start=hex(a), end=hex(t.fdes[a]['end']), call=hex(pc),
                         raw=ins.bytes.hex(), target=hex(va)))
        print(hex(pc), 'calls', hex(va))
    return rows


def build(dst, deps, source, units=8):
    dst.mkdir()
    (dst/'run.rs').write_text(source)
    alloc, = deps.glob('libtikv_jemallocator-*.rlib')
    subprocess.run([*fold.base.BASE, f'-Ccodegen-units={units}', '-Crelocation-model=pie',
                    '--crate-type=rlib', '--emit=obj', '-L', f'dependency={deps}',
                    '--extern', f'tikv_jemallocator={alloc}', '--out-dir', dst, dst/'run.rs',
                    '-Cllvm-args=-inline-threshold=100'], check=True)
    return {u[1]:u for u in prior.functions(
        [prior.read_object(p) for p in sorted(dst.glob('run.*.o'))])}


def find(fs, token):
    unit, = [u for s,u in fs.items() if 'into_iter..IntoIter' in s
             and any(token in field[3] for field in u[3])]
    return unit


def measure(t, image, a, unit, fs):
    code, fields = unit[2:]
    native = t.body(a)
    require(len(native) == len(code), (hex(a),len(code)))
    relocs = prior.rows(fields)
    result = compare(code, native, relocs)
    require(result['relocation_qualified'], (hex(a), result))
    edges = base.edges(t,a)
    require(sorted(edges) == [r[0] for r in fields], 'field coverage')
    require([edges[p][1] for p in sorted(edges)] == EXPECTED[a], 'destinations')
    placed, links = bytearray(code), []
    for p,k,add,ref,*_ in fields:
        ins, va = edges[p]
        require(add == -4 and code[p:p+4] == bytes(4), 'RELA')
        row = dict(offset=p, site=hex(ins.address), target=hex(va), raw=ins.bytes.hex(),
                   symbol=base.parallel.stable(ref))
        if va == COPY:
            require(k == 9 and ref == 'memcpy', row)
            row['import'] = 'memcpy@GLIBC_2.14'
        elif va == FREE:
            dest, token = 0x635de30, '_rjem_sdallocx'
            require(k == 9 and token in ref and t.relative[va] == dest, row)
            row['destination'] = hex(dest)
        else:
            require(k == 4 and SYMBOL[va] in ref and ins.mnemonic in ('call','jmp','jne'), row)
            if va == RESUME:
                require(prior.imports(t)[va] == ref, 'import')
            else:
                child = fs[ref.removeprefix('.text.')]
                row.update(source_length=len(child[2]), target_length=len(t.body(va)),
                           qualifies=prior.qualifies(child[2],t.body(va),child[3]))
                require(not row['qualifies'], row)
        links.append(row)
        struct.pack_into('<i', placed, p, va-a-p-4)
    require(placed == native, 'placement')
    src, dst = base.frame(unit), image.frame(a)
    require((src['personality'],dst['personality']) in
            [(None,None),('rust_eh_personality','0x5cad7b0')], 'personality')
    status = unwind.cause(dict(src,personality=dst['personality']),dst)
    require(status == 'equal' and src['cfa'] == dst['cfa'] and src['lsda'] == dst['lsda'], (hex(a),status))
    mask = {p+i for p in edges for i in range(4)}
    for pos in range(len(native)):
        changed = bytearray(native)
        changed[pos] ^= 1
        require(compare(code,changed,relocs)['relocation_qualified'] == (pos in mask)
                and changed != placed, 'mutation')
    swaps = []
    for p,(_,dest) in edges.items():
        for group in [(0x5af1060,0x5af14e0)]:
            if dest not in group:
                continue
            other = group[1-group.index(dest)]
            bad = bytearray(native)
            struct.pack_into('<i',bad,p,other-a-p-4)
            require(compare(code,bad,relocs)['relocation_qualified'] and bad != placed,'swapped path')
            swaps.append([p,hex(other)])
    hits = [hex(x) for x,f in t.fdes.items() if f['end']-x == len(code)
            and prior.qualifies(code,t.body(x),fields)]
    return dict(start=a, end=a+len(code), fde=t.fdes[a], symbol=base.parallel.stable(unit[1]),
                source_body_sha256=sha(code), target_body_sha256=sha(native), comparison=result,
                relocations=relocs, bindings=links, source_frame=src, target_frame=dst,
                unwind=status, swaps=swaps, hits=hits)


def packing(t):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    dis = Cs(CS_ARCH_X86, CS_MODE_64)
    result = []
    for a, pc, end, vec, saved, pair in [
        (0x54b66b0,0x54bba4e,0x54bbb99,0x310,0x28,0x120),
        (0x54a9c70,0x54af1de,0x54af329,0x360,0x48,0x160),
    ]:
        ins = {op.address:op for op in dis.disasm(t.body(a),a)}
        # Follow the allocation triple through the normal and empty cases.
        checks = {
            pc-16:f'lea rdi, [rsp + {vec:#x}]',
            pc+5:f'mov rax, qword ptr [rsp + {vec+8:#x}]',
            pc+13:'mov qword ptr [rsp + 0x30], rax',
            pc+18:f'mov rax, qword ptr [rsp + {vec+16:#x}]',
            pc+26:f'mov qword ptr [rsp + {saved:#x}], rax',
            pc+31:'test rax, rax',
            pc+34:f'je {end-0x54:#x}',
            pc+0x52:'mov eax, dword ptr [r13 + 0x90]',
            pc+0x60:'movupd xmm0, xmmword ptr [r13 + 0x80]',
            pc+0x72:'mov rdx, qword ptr [r13 + 0x78]',
            end-0x6b:'add r13, 0xa0',
            end-0x54:f'mov rax, qword ptr [rsp + {vec:#x}]',
            end-0x4c:'mov rdx, qword ptr [rsp + 0x30]',
            end-0x47:f'mov rsi, qword ptr [rsp + {saved:#x}]',
            end-0x20:f'mov qword ptr [rsp + {pair+24:#x}], rax',
            end-0x18:f'mov qword ptr [rsp + {pair+32:#x}], rdx',
            end-0x10:f'mov qword ptr [rsp + {pair+40:#x}], rsi',
            end-8:f'lea rdi, [rsp + {pair:#x}]',
        }
        for addr, expected in checks.items():
            op = ins[addr]
            actual = op.mnemonic+' '+op.op_str
            require(actual == expected, (hex(addr),actual,expected))
            result.append(dict(pc=hex(addr),instruction=actual,raw=op.bytes.hex()))
        print(hex(a),'vector',hex(vec),'to second vector at',hex(pair+24),'checks',len(checks))
    return result


def replay(t,tmp,deps):
    trace = routes(t)
    source = (HERE/'produce.rs').read_text()
    relocations = subprocess.check_output(['readelf','-Wr','artifacts/node/115/hl-node'], text=True)
    slot, = [line.split() for line in relocations.splitlines() if line.startswith(f'{COPY:016x} ')]
    require(slot[2:] == ['R_X86_64_GLOB_DAT','0000000000000000','memcpy@GLIBC_2.14','+','0'], slot)
    image = unwind.Image(t.data)
    rows, controls = [], []
    body = None
    for a in (WIDE,SHORT):
        token = SYMBOL[EXPECTED[a][0]]
        model = source.replace('short_route',token)
        fs = build(tmp/token,deps,model)
        unit = find(fs,token)
        repeat = find(build(tmp/(token+'2'),deps,model),token)
        require(unit[2:] == repeat[2:] and base.frame(unit) == base.frame(repeat),'repeat')
        row = measure(t,image,a,unit,fs)
        require(row['hits'] == ['0x2702ec0',hex(WIDE),hex(SHORT)], 'peer selection')
        require(body is None or body == unit[2], 'shared object body')
        body = unit[2]
        row.update(source_offset=0, model_sha256=sha(model.encode()))
        rows.append(row)
        c = row['comparison']
        print(hex(a),token,'raw',c['raw_equal_bytes'],'/',c['bytes'],'outside',
              c['equal_non_relocation_bytes'],'fields',len(row['relocations']),'unwind',row['unwind'],
              'mutations',c['bytes'],'swaps',row['swaps'],'hits',row['hits'])
    for old,new in [('key[1]','key[0]'),('Nothing,','Unused, Nothing,')]:
        require(source.count(old)==1,old)
        fs = build(tmp/('bad'+str(len(controls))),deps,source.replace(old,new))
        u = find(fs,'short_route')
        for a in (WIDE,SHORT):
            require(not prior.qualifies(u[2],t.body(a),u[3]),old)
        controls.append(dict(before=old,after=new,size=len(u[2]),sha256=sha(u[2])))
        print('rejected',controls[-1])
    return body,dict(target_sha256=SHA,source_sha256=sha(source.encode()),records=rows,
                     packing=packing(t),copy_import=slot,controls=controls,routes=trace)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--deps', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    t = Target()
    require(sha(t.data) == SHA, 'node')
    print('RE-009 #3923', SHA)
    subprocess.run(['rustc','+1.95.0','-Vv'],check=True)
    os.environ['CARGO_BUILD_JOBS'] = '4'
    with tempfile.TemporaryDirectory(dir='work') as root:
        tmp = Path(root).resolve()
        if not args.deps:
            fold.runner.dependencies(tmp/'deps')
        code, report = replay(t,tmp,(args.deps or tmp/'deps/release/deps').resolve())
    for name, raw in [('bodies.bin',code),('census.json',(json.dumps(report,indent=2,default=bytes.hex, sort_keys=True)+'\n').encode())]:
        print(name,sha(raw))
        if args.write:
            (HERE/name).write_bytes(raw)
        require((HERE/name).read_bytes() == raw, name)
