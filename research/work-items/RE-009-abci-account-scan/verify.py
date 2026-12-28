"""RE-009 #3923. State account scan reached from both action check functions."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
pairs = runpy.run_path('research/work-items/RE-009-abci-begin-pairs/verify.py')
from dispatch import Target, compare, require, sha
import unwind_compare_115 as unwind

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SCAN, NEXT = 0x55ffa50, 0x513f720
base, prior = pairs['base'], pairs['prior']
RUST = ['rustc','+1.95.0','--edition=2024','-Copt-level=3','-Coverflow-checks=yes']


def routes(t):
    records = []
    for worker, check in [(0x5b3c230,0x5921e20),(0x5b35f80,0x5921480)]:
        for a, pos, dest in [(worker,0x261,check), (check,0x3d8,SCAN)]:
            ins, va = base.edges(t,a)[pos]
            require(va == dest and ins.mnemonic == 'call', hex(a))
            print(hex(ins.address), 'calls',hex(dest))
            records.append(dict(start=a, site=ins.address, raw=ins.bytes.hex(), dest=dest))
        branch = t.read(check+0x3dc,9)
        require(branch.hex() == '84c0740a66c7038100','test al, skip or store 129')
        records.append(dict(site=check+0x3dc, raw=branch.hex(), skip=check+0x3ea))
    return records


def build(root, control=False):
    root.mkdir()
    up = (HERE/'up.rs').read_text(encoding="utf-8")
    if control:
        require(up.count('#[inline]') == 1, 'control marker')
        up = up.replace('#[inline]', '')
    (root/'up.rs').write_text(up, encoding="utf-8")
    (root/'scan.rs').write_bytes((HERE/'scan.rs').read_bytes())
    subprocess.run([*RUST,'--crate-type=rlib','-Cembed-bitcode=yes','up.rs'],cwd=root,check=True)
    subprocess.run([*RUST,'-Crelocation-model=pie','--crate-type=staticlib','--extern','up=libup.rlib',
                    '-Csave-temps','-Clto=thin','-Ccodegen-units=1','-Cllvm-args=-inline-threshold=150',
                    'scan.rs'],cwd=root,check=True)
    objs = [prior.read_object(p) for p in root.glob('scan.scan.*rcgu.o')]
    fs = {u[1]:u for u in prior.functions(objs)}
    scan = fs['member']
    edge, = scan[3]
    ref = edge[3].removeprefix('.text.')
    require(edge[:3] == (0x194,4,-4) and 'btree..map..Iter' in ref and '4next' in ref, edge)
    return objs, scan, fs[ref]


def measure(t, image, objs, u, a):
    code, fields = u[2:]
    native = t.body(a)
    require(len(code) == len(native) == (565 if a == SCAN else 552), 'size')
    relocs = prior.rows(fields)
    result = compare(code,native,relocs)
    require(result['relocation_qualified'],result)
    edges = base.edges(t,a)
    require(sorted(edges) == [f[0] for f in fields], 'field coverage')
    dests = [NEXT] if a == SCAN else [0x64a3718,0x64df830,0x64a2068,0x64df830]
    placed, bindings = bytearray(code), []
    for f, dest in zip(fields,dests,strict=True):
        pos,kind,add,ref,*_ = f
        ins,va = edges[pos]
        require(va == dest and add == -4 and code[pos:pos+4] == bytes(4),ref)
        row = dict(offset=pos, instruction=hex(ins.address), target=hex(va),
                   raw=ins.bytes.hex(), symbol=base.parallel.stable(ref))
        if va == NEXT:
            require(kind == 4 and ins.mnemonic == 'call','tree edge')
        elif va == 0x64df830:
            require(kind == 9 and ins.mnemonic == 'call' and 'unwrap_failed' in ref
                    and t.relative[va] == 0x1680c10,ref)
            row['destination'] = hex(t.relative[va])
        else:
            require(kind == 2 and ins.mnemonic == 'lea',ref)
            bound = base.parallel.bind_constant(t,objs,u,f,va)
            require(bound['location'].endswith(pairs['LOCATION'][va]),bound)
            row.update(location=base.parallel.crate_path(bound['location']),path_address=hex(t.relative[va]))
        bindings.append(row)
        struct.pack_into('<i',placed,pos,va+add-a-pos)
    require(placed == native,'placement')
    src, dst = base.frame(u), image.frame(a)
    require((src['personality'],dst['personality']) ==
            ((None,None) if a == SCAN else ('rust_eh_personality','0x5cad7b0')), 'personality')
    status = unwind.cause(dict(src,personality=dst['personality']),dst)
    require(status == 'equal' and src['lsda'] == dst['lsda'] and src['cfa'] == dst['cfa'], status)
    mask = {p+i for p in edges for i in range(4)}
    for pos in range(len(native)):
        bad = bytearray(native)
        bad[pos] ^= 1
        require(compare(code,bad,relocs)['relocation_qualified'] == (pos in mask)
                and placed != bad,'mutation')
    hits = sorted(x for x,f in t.fdes.items() if f['end']-x == len(native)
                  and prior.qualifies(code,t.body(x),fields))
    require(a in hits, hits)
    if a == SCAN:
        require(hits == [0x2c6f7c0, SCAN], hits)
        _, other = base.edges(t,hits[0])[0x194]
        require(other == 0x2390650, 'peer')
        bad = bytearray(native)
        struct.pack_into('<i',bad,0x194,other-SCAN-0x198)
        require(compare(code,bad,relocs)['relocation_qualified'] and placed != bad,'redirect')
        print('excluded',hex(hits[0]),'redirect to',hex(other),'rejected')
    print(hex(a),'raw',result['raw_equal_bytes'],'/',len(native),'outside',
          result['equal_non_relocation_bytes'],'mask survivors',len(mask),'placed survivors 0',
          'unwind',status,'hits',len(hits))
    for row in bindings:
        print(hex(row['offset']),row['target'],row.get('location',row['symbol']))
    return dict(start=a,end=a+len(code),fde=t.fdes[a],symbol=base.parallel.stable(u[1]),
                source_offset=0,source_body_sha256=sha(code),target_body_sha256=sha(native),
                comparison=result,relocations=relocs,bindings=bindings,source_frame=src,
                target_frame=dst,hits=hits,unwind=status)


def replay(t,tmp):
    trace = routes(t)
    image = unwind.Image(t.data)
    def run(root):
        objs, scan, child = build(root)
        row = measure(t,image,objs,scan,SCAN)
        helper = measure(t,image,objs,child,NEXT)
        helper.pop('source_offset')
        helper['compiler_hex'] = child[2].hex()
        return scan[2], row, helper
    code, row, helper = run(tmp/'first')
    require((code,row,helper) == run(tmp/'second'),'two builds')
    _, control, _ = build(tmp/'control',True)
    negative = compare(control[2],t.body(SCAN),prior.rows(control[3]))
    require(len(control[2]) == len(code) and not negative['relocation_qualified'],'no-inline control')
    print('without inline',len(code),'bytes, differences',negative['non_relocation_difference_offsets'])
    return code, dict(target_sha256=SHA,records=[row],helper=helper,routes=trace,control=negative,
                      inputs={name:sha((HERE/name).read_bytes()) for name in ('up.rs','scan.rs')})


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write',action='store_true')
    args = parser.parse_args()
    t = Target()
    require(sha(t.data) == SHA,'node')
    print('RE-009 #3923',SHA)
    subprocess.run(['rustc','+1.95.0','-Vv'],check=True)
    with tempfile.TemporaryDirectory(dir='work') as root:
        code, report = replay(t,Path(root).resolve())
    for name, raw in [('bodies.bin',code),('census.json',(json.dumps(report,indent=2,default=bytes.hex)+'\n').encode())]:
        print(name,sha(raw))
        if args.write:
            (HERE/name).write_bytes(raw)
        require((HERE/name).read_bytes() == raw,name)
