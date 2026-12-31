"""RE-009 #3923. Rayon row bridges for 20-byte keys."""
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
WORKERS = {0x5b355d0: (0x59eeea0, 0x59e1ab0),
           0x5b3a940: (0x59edf90, 0x59deaf0),
           0x5b37760: (0x59ee210, 0x59e1120)}
GOT = {0x17c: (0x64df508, None, 'memcpy'),
       0x1d2: (0x64df9f0, 0x5c87d50, 'Once4call'),
       0x22e: (0x64e4e70, 0x5bbc210, 'global_registry'),
       0x39b: (0x64df6b8, 0x1680e80, 'panic_fmt'),
       0x3b6: (0x64df6b8, 0x1680e80, 'panic_fmt'),
       0x3cf: (0x64df730, 0x1680e60, 'panicking5panic')}
DATA = {0xdf: 0x64fdaf8, 0xee: 0x64fda80, 0x19e: 0x64fda80,
        0x1b4: 0x64fdaf8, 0x1c5: 0x648c498, 0x1cc: 0x648c4c0,
        0x389: 0x93e2cb, 0x390: 0x64bc420, 0x3a4: 0x93ebae,
        0x3ab: 0x64bcbd8, 0x3bd: 0x93e2ed, 0x3c4: 0x64bc578}


def build(dst, deps, source):
    dst.mkdir()
    (dst/'run.rs').write_text(source)
    extern = []
    for name in ('rayon', 'tikv_jemallocator', 'indexmap'):
        path, = deps.glob(f'lib{name}-*.rlib')
        extern += ['--extern', f'{name}={path}']
    subprocess.run([*fold.base.BASE, '-Ccodegen-units=4', '-Crelocation-model=pie',
                    '--crate-type=staticlib', '-Csave-temps', '-L', f'dependency={deps}',
                    *extern, '--out-dir', dst, dst/'run.rs', '-Clto=thin',
                    '-Cllvm-args=-inline-threshold=225'], check=True)
    objects = [prior.read_object(p) for p in sorted(dst.glob('run.*.o'))]
    fs = {u[1]: u for u in prior.functions(objects)}
    candidates = [u for s,u in fs.items() if 'bridge_producer_consumer6helper17h' in s
                  and any('lookup17h' in f[3] for f in u[3])]
    return objects, fs, candidates


def data_binding(t, objects, unit, field, va):
    pos, _, add, symbol, *_ = field
    obj, idx, off = base.parallel.prior.data(objects, unit[0], *field[3:])
    raw = obj.read(idx)[off:]
    if pos in (0xdf, 0xee, 0x19e, 0x1b4):
        require('DEFAULT' in symbol and va == 0x64fda80 + add + 4, 'LazyLock base')
        require(len(raw) == 128 and raw == t.read(0x64fda80, 128)
                and raw[120:124] == struct.pack('<I', 3), 'initial image')
        return dict(size=len(raw), unrelocated_sha256=sha(raw),
                    initializer=hex(t.relative[0x64fda80]), state_offset=120)
    if pos == 0x1c5:
        require(len(raw) == 40 and raw == t.read(va, 40)
                and struct.unpack('<5Q', raw) == (0,8,8,0,0), 'once table')
        slots = []
        for p,k,b,s,*_ in base.parallel.prior.fields(obj, idx):
            require(k == 1 and b == 0, 'method pointer')
            slots.append((p-off, base.parallel.stable(s), hex(t.relative[va+p-off])))
        require([(p,d) for p,_,d in slots] == [(24,'0x44dd1b0'),(32,'0x44db370')]
                and 'vtable.shim' in slots[0][1] and 'call_once_force' in slots[1][1], 'methods')
        return dict(unrelocated_sha256=sha(raw), methods=slots)
    if pos in (0x389, 0x3a4, 0x3bd):
        require(len(raw) == {0x389:34,0x3a4:9,0x3bd:30}[pos]
                and raw == t.read(va,len(raw)), 'message')
        return dict(message=raw.decode())
    bound = base.parallel.bind_constant(t, objects, unit, field, va)
    return dict(location=base.parallel.crate_path(bound['location']))


def measure(t, image, objects, fs, unit, path):
    driver, a = path[-2:]
    worker, join = WORKERS[a]
    direct = {0xd6: (0x4716be0, 'lookup17h'), 0x133: (0x4d53a50, 'row17h'),
              0x1e8: (0x5bbd780, 'FnOnce9call_once'), 0x31e: (worker, 'in_worker17h'),
              0x36d: (0x5adf9c0, 'CollectReducer'), 0x3e4: (0x5b0b540, 'drop_in_place'),
              0x3f5: (0x5b0da90, 'CollectResult'), 0x3fd: (0x63f0a50, '_Unwind_Resume')}
    loop = []
    for start,offset,dest,size in ((driver,0xac,a,324), (a,0x31e,worker,1025),
                                   (worker,0x53,join,215), (join,0x1c4,a,1212)):
        ins, d = base.edges(t,start)[offset]
        require(ins.mnemonic == 'call' and d == dest and len(t.body(start)) == size, 'loop')
        loop.append(dict(start=hex(start), call=hex(ins.address), raw=ins.bytes.hex(), dest=hex(d)))
    code, fields = unit[2:]
    native = t.body(a)
    relocs = prior.rows(fields)
    result = compare(code,native,relocs)
    require(len(native) == len(code) == 1025 and result['relocation_qualified'], result)
    decoded, linked, links = base.edges(t,a), bytearray(code), []
    require(set(decoded) == set(direct) | set(GOT) | set(DATA) == {f[0] for f in fields}, 'operands')
    for field in fields:
        pos,kind,add,ref,*_ = field
        inst,va = decoded[pos]
        require(add == (116 if pos in (0xdf,0x1b4) else -4), 'addend')
        row = dict(offset=pos, instruction=hex(inst.address), target=hex(va),
                   raw=inst.bytes.hex(), symbol=base.parallel.stable(ref))
        if pos in direct:
            dest, token = direct[pos]
            require(kind == 4 and inst.mnemonic == 'call' and dest == va and token in ref, row)
            if pos == 0x3fd:
                require(prior.imports(t)[va] == ref, 'PLT')
            else:
                child = fs.get(ref) or fs[ref.removeprefix('.text.')]
                row.update(source_length=len(child[2]), target_length=len(t.body(va)),
                           qualifies=prior.qualifies(child[2], t.body(va), child[3]))
                if pos in (0x36d,0x3e4,0x3f5):
                    require(row['qualifies'], row)
        elif pos in GOT:
            slot,dest,token = GOT[pos]
            require(kind == 9 and slot == va and token in ref and inst.mnemonic == 'call', row)
            if dest is not None:
                require(t.relative[slot] == dest, row)
                row['destination'] = hex(dest)
            else:
                require(ref == 'memcpy', row)
        else:
            require(kind == 2 and va == DATA[pos], row)
            row.update(data_binding(t,objects,unit,field,va))
        links.append(row)
        struct.pack_into('<i',linked,pos,va-a-pos-4)
    require(linked == native, 'placement')
    src, dst = base.frame(unit), image.frame(a)
    require(src['personality'] == 'rust_eh_personality' and dst['personality'] == '0x5cad7b0', 'personality')
    status = unwind.cause(dict(src, personality=dst['personality']), dst)
    require(status == 'equal' and src['lsda'] == dst['lsda'], 'unwind')
    mask = {p+i for p in decoded for i in range(4)}
    for pos in range(len(native)):
        corrupt = bytearray(native)
        corrupt[pos] ^= 1
        require(compare(code, corrupt, relocs)['relocation_qualified'] == (pos in mask)
                and linked != corrupt, 'mutation')
    for other,_ in WORKERS.values():
        if other != worker:
            corrupt = bytearray(native)
            struct.pack_into('<i',corrupt,0x31e,other-a-0x322)
            require(compare(code,corrupt,relocs)['relocation_qualified'] and linked != corrupt,'swap')
    return dict(start=a, end=a+1025, fde=t.fdes[a], symbol=base.parallel.stable(unit[1]),
                caller=hex(driver), loop=loop, source_offset=0,
                source_body_sha256=sha(code), target_body_sha256=sha(native), comparison=result,
                relocations=relocs, bindings=links, source_frame=src, target_frame=dst, unwind=status)


def replay(t,tmp,deps):
    source = (HERE/'bridge.rs').read_text()
    image = unwind.Image(t.data)
    routes = lists.routes(t)
    imports = subprocess.check_output(['readelf','-Wr','artifacts/node/115/hl-node'],text=True)
    line, = [line.split() for line in imports.splitlines() if line.startswith('00000000064df508 ')]
    require(line[2] == 'R_X86_64_GLOB_DAT' and line[4] == 'memcpy@GLIBC_2.14',line)
    def run(name):
        objects, fs, (u,) = build(tmp/name,deps,source)
        return u[2], [measure(t,image,objects,fs,u,p) for p in lists.PATHS]
    code, rows = run('first')
    require((code,rows) == run('repeat'), 'repeat')
    hits = [a for a,f in t.fdes.items() if f['end']-a == len(code) and
            compare(code,t.body(a),rows[0]['relocations'])['relocation_qualified']]
    require(sorted(hits) == sorted(WORKERS),hits)
    for row in rows:
        r = row['comparison']
        print(hex(row['start']), 'raw', r['raw_equal_bytes'], '/',len(code),'outside',
              r['equal_non_relocation_bytes'],'fields',len(row['bindings']),
              'unwind equal; 1025 mutations and two swaps rejected')
    controls = []
    for name, variant in [('tag',source.replace('kind.write(1)','kind.write(2)')),
                          ('wide',source.replace('[u8; 20]', '[u8; 24]'))]:
        require(variant != source,name)
        _,_,candidates = build(tmp/name,deps,variant)
        require(candidates and not any(prior.qualifies(u[2],t.body(hits[0]),u[3])
                                       for u in candidates),name)
        sizes = sorted(len(u[2]) for u in candidates)
        print('rejected',name,sizes)
        controls.append(dict(name=name,lengths=sizes))
    return code,dict(target_sha256=SHA,source_sha256=sha(source.encode()),records=rows,
                     hits=hits,controls=controls,routes=routes,memcpy=line)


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
