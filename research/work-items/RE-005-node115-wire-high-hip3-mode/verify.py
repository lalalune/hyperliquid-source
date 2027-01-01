"""Resolve the buffered HIP-3 mode visitor and reject the GovChoice lookalike."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = ROOT / 'research/work-items/RE-005-node115-wire-high-vote-drop'
spec = importlib.util.spec_from_file_location('wire_vote_drop', BASE/'verify.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


def build(path, choice=False):
    args = ['cargo', '+1.95.0', 'rustc', '--offline', '--locked', '--release', '--target', v.TARGET,
            '--', '-C', 'link-arg=-Wl,--emit-relocs', '-Ccodegen-units=16']
    if choice:
        args[args.index("--"):args.index("--")] = ["--features", "choice"]
    print(' '.join(args), flush=True)
    env = dict(os.environ, CARGO_HOME=str(path/'home'), CARGO_TARGET_DIR=str(path/'target'),
               CARGO_INCREMENTAL='0')
    proc = subprocess.run(args,cwd=v.workspace(path,HERE),env=env,capture_output=True,text=True)
    if proc.returncode:
        raise SystemExit(proc.stderr)
    return v.Image((path/'target'/v.TARGET/'release'/'wire-high-mode').read_bytes())


VISITOR = 0x546d410
SEED = 0x5686ba0
VTABLE = 0x64ac270
LABELS = 0x64a9e20
BRANCHES = {22: SEED, 111: 0x57aa810, 185: 0x57aa810, 279: 0x57aa810,
            345: 0x57ae710, 405: 0x57ae710, 465: 0x57ae710}
PC32 = {34: 0x925a60, 325: VTABLE, 385: VTABLE, 445: VTABLE}


def check_fields(body, fields):
    v.require(len(body) == 495, 'visitor size')
    v.require([r['offset'] for r in fields] == sorted(BRANCHES | PC32), 'visitor field set')
    for r in fields:
        o = r['offset']
        v.require(r['width'] == 4, 'field width')
        if o in BRANCHES:
            v.require(body[o-1] == 0xe8 and r['kind'] == 4 and r['addend'] == -4, 'PLT32 call')
        else:
            v.require(body[o-3:o] == b'\x48\x8d\x0d' and r['kind'] == 2, 'PC32 LEA')


def labels(img, p):
    import struct
    words = struct.unpack('<6Q', img.at(p, 48, '.data.rel.ro'))
    v.require(words == (0,1,0,1,0,1), 'variant lengths')
    pointers = [img.got[p+i*16] for i in range(3)]
    result = [img.at(q, 1, '.rodata').decode('ascii') for q in pointers]
    v.require(result == ['e','x','d'], 'variant names')
    return dict(address=p, pointers=pointers, names=result)


def seed_table(src, node, s):
    x, y = src.body(s), node.body(SEED)
    v.require(src.unwind(s) == node.unwind(SEED), 'variant unwind')
    fields = src.fields(s)
    data = {}
    for o in (253, 450):
        r, = [f for f in fields if f['offset'] == o]
        a, t = v.dest(x,s,o), v.dest(y,SEED,o)
        v.require(r['kind'] == 2 and a == r['value']+r['addend']+4 and t == LABELS and
                  x[o-3:o] == y[o-3:o] == b'\x48\x8d\x0d', 'variant list')
        data[o] = dict(compiled=labels(src,a), target=labels(node,t))
    return data


def formatter(src, node, u, t):
    for image, p in ((src,u), (node,t)):
        v.require(image.at(p,32,'.data.rel.ro') == bytes(16)+bytes([1])+bytes(15),
                  'unit Expected vtable')
        v.require(all(p+i not in image.got for i in (0,8,16)), 'vtable header')
    s, a = src.got[u+24], node.got[t+24]
    v.require(a == 0x5942730 and 'Expected' in src.symbols[s].name, 'fmt slot')
    result = v.callee(src,node,s,a)
    r, = src.fields(s)
    x, y = src.body(s), node.body(a)
    p, q = v.dest(x,s,14), v.dest(y,a,14)
    v.require((r['offset'],r['kind']) == (14,2) and r['value']+r['addend']+4 == p and
              x[11:14] == y[11:14] == b'\x48\x8d\x35' and x[18:23] == b'\xba\x04\0\0\0',
              'unit PC32 and length')
    v.require(src.at(p,4,'.rodata') == node.at(q,4,'.rodata') == b'unit', 'formatter literal')
    result.update(compiled_text=p,target_text=q,text='unit')
    return result


def compare_visitor(src, node):
    s = src.function('10visit_enum')
    x, y = src.body(s), node.body(VISITOR)
    fields = src.fields(s)
    check_fields(x,fields)
    check_fields(y,fields)
    stats = v.equal_code(x,y,fields)
    v.require(src.unwind(s) == node.unwind(VISITOR), 'visitor unwind')
    links = []
    for r in fields:
        o = r['offset']
        a, t = v.dest(x,s,o), v.dest(y,VISITOR,o)
        v.require(a == r['value']+r['addend']+4 and t == (BRANCHES | PC32)[o], 'destination')
        link = dict(offset=o, compiled=a, target=t)
        if o in BRANCHES:
            link['callee'] = v.callee(src,node,a,t)
            if o == 22:
                v.require(a == src.function('12variant_seed'), 'variant seed')
                link['variants'] = seed_table(src,node,a)
            elif t == 0x57aa810:
                v.require('content..Content$GT$' in src.symbols[a].name, 'content drop')
            else:
                v.require('12invalid_type' in src.symbols[a].name, 'invalid_type')
        elif o == 34:
            jumps = src.table(a,s,4)
            v.require(jumps == node.table(t,VISITOR,4) == [47,215,125,196], 'dispatch')
            link['cases'] = jumps
        else:
            link['formatter'] = formatter(src,node,a,t)
        links.append(link)
    return dict(start=VISITOR,end=VISITOR+len(x),source_offset=0,source_va=s,
                symbol=src.symbols[s].name,source_body_sha256=v.sha(x),
                target_body_sha256=v.sha(y),comparison=stats,unwind=src.unwind(s),
                relocations=fields,destinations=links)


def controls(src, node, row):
    failures = []
    for image, key, a in [(src,'compiled',row['source_va']), (node,'target',VISITOR)]:
        original = image.at
        for address, name in [(a,'opcode'),(a+22,'callee'),(a+34,'table address'),
                              (a+325,'vtable address'),(row['destinations'][1][key],'case'),
                              (row['destinations'][5]['formatter'][key+'_text'],'literal'),
                              (row['destinations'][0]['variants'][253][key]['pointers'][1],'variant')]:
            def change(p,n,section):
                raw = original(p,n,section)
                if p <= address < p+n:
                    i = address-p
                    return raw[:i]+bytes([raw[i]^1])+raw[i+1:]
                return raw
            image.at = change
            try:
                compare_visitor(src,node)
            except ValueError:
                failures.append([key,name])
            else:
                raise ValueError('accepted '+name)
            finally:
                image.at = original
    return failures


def replay(path,node):
    src = build(path)
    row = compare_visitor(src,node)
    v.require('Hip3BackstopLiquidatorMode' in row['symbol'], 'HIP-3 type')
    print(row['comparison'])
    rejected = controls(src,node,row)
    print('rejected',rejected)
    wrong = build(path,True)
    w = wrong.function('10visit_enum')
    v.require('GovChoice' in wrong.symbols[w].name, 'wrong control type')
    stats = v.equal_code(wrong.body(w),node.body(VISITOR),wrong.fields(w))
    alt = v.dest(wrong.body(w),w,22)
    v.require(alt == wrong.function('12variant_seed') and len(wrong.body(alt)) == 975,
              'GovChoice seed')
    try:
        compare_visitor(wrong,node)
    except ValueError as exc:
        v.require('extent' in str(exc), 'wrong rejection')
    else:
        raise ValueError('accepted GovChoice')
    print('GovChoice rejected, 975 vs 833 bytes',stats)
    return src.body(row['source_va']),dict(work_item=HERE.name,target_sha256=v.SHA,records=[row],
                                          controls=rejected,gov_choice=dict(seed_size=975,comparison=stats))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write',action='store_true')
    args = parser.parse_args()
    version = subprocess.check_output(['rustc','+1.95.0','-V'],text=True).strip()
    v.require(version == 'rustc 1.95.0 (59807616e 2026-04-14)', 'compiler')
    data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    v.require(v.sha(data) == v.SHA, 'node digest')
    print(HERE.name,v.SHA,version)
    node = v.Image(data,True)
    (ROOT/'work').mkdir(exist_ok=True)
    results = []
    for i in (1,2):
        with tempfile.TemporaryDirectory(dir=ROOT/'work') as d:
            print('clean build',i)
            results.append(replay(Path(d),node))
    v.require(results[0] == results[1], 'build drift')
    body,doc = results[0]
    for name,payload in [('bodies.bin',body),('records.json',(json.dumps(doc,indent=1, sort_keys=True)+'\n').encode())]:
        path = HERE/name
        if args.write:
            path.write_bytes(payload)
        v.require(path.read_bytes() == payload,'evidence drift')
        print(name,v.sha(payload))
    print('PASS two independent offline builds')


if __name__ == '__main__':
    main()
