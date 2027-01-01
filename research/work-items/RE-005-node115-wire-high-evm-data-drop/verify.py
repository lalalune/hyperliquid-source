"""Check the owned SendToEvmWithData cleanup against the wire-string control."""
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


def build(path, units):
    args = ['cargo', '+1.95.0', 'rustc', '--offline', '--locked', '--release', '--target', v.TARGET,
            '--', '-C', 'link-arg=-Wl,--emit-relocs', f'-Ccodegen-units={units}']
    print(' '.join(args), flush=True)
    env = dict(os.environ, CARGO_HOME=str(path/'home'), CARGO_TARGET_DIR=str(path/'target'),
               CARGO_INCREMENTAL='0')
    proc = subprocess.run(args,cwd=v.workspace(path,HERE),env=env,capture_output=True,text=True)
    if proc.returncode:
        raise SystemExit(proc.stderr)
    return v.Image((path/'target'/v.TARGET/'release'/'wire-high-evm-data').read_bytes())


ACTION = 0x57a9cd0
SEND = 0x57ad040
RECEIVER = 0x442d000
TEMPORARY = 0x44e2cd0
OFFSETS = (20, 41, 62, 83)


def arm(node):
    x = node.body(ACTION)
    v.require(x[12:19] == b'\x48\x81\xe9\x86\0\0\0' and
              x[28:35] == b'\x48\xff\xc8\x48\x83\xf8\x59', 'tag normalization')
    v.require(x[44:47] == b'\x48\x8d\x0d', 'dispatch encoding')
    table = v.dest(x,ACTION,47)
    entry = node.table(table,ACTION,90)[74]
    v.require(entry == 0x1a8 and x[entry:entry+7] == b'\x48\x83\xc3\x08\x48\x89\xdf',
              'arm 75 payload')
    o = 0x57a9e88 - ACTION
    v.require(x[o] == 0xe9 and v.dest(x,ACTION,o+1) == SEND, 'arm 75 tail')
    return dict(caller=ACTION,table=table,index=74,arm=ACTION+entry,tail=ACTION+o)


def check(body,fields):
    v.require(len(body) == 113, 'owned extent')
    v.require([(r['offset'],r['width'],r['kind'],r['addend'],r['symbol']) for r in fields] ==
              [(o,4,9,-4,v.SDALLOC) for o in OFFSETS], 'allocator fields')
    v.require(all(body[o-2:o] == b'\xff\x15' for o in OFFSETS), 'allocator calls')
    v.require(body[87:91] == b'\x48\x8b\x43\x60' and body[95:99] == b'\x48\x8b\x40\x20'
              and body[103:107] == b'\x48\x83\xc3\x78' and body[111:] == b'\xff\xe0',
              'data release slot')


def controls(src, node, s, t):
    rejected = []
    for image, a, name in [(src, s, 'compiled'), (node, t, 'target')]:
        original = image.at
        for offset in (*OFFSETS, 90, 98, 106, 112):
            def changed(p, n, section):
                raw = original(p, n, section)
                if p == a and n == 113:
                    return raw[:offset] + bytes([raw[offset] ^ 1]) + raw[offset+1:]
                return raw
            image.at = changed
            try:
                v.prove(src, node, s, t, False)
            except ValueError:
                rejected.append([name, offset])
            else:
                raise ValueError('accepted changed owned drop')
            finally:
                image.at = original
    return rejected


def replay(path,node):
    src = build(path,16)
    s = src.function('OwnedSendToEvmWithData')
    check(src.body(s),src.fields(s))
    check(node.body(SEND),src.fields(s))
    row = v.prove(src,node,s,SEND,False)
    row.update(source_offset=0,dispatch=arm(node))
    check(node.body(TEMPORARY),src.fields(s))
    temporary = v.prove(src,node,s,TEMPORARY,False)
    calls = [0x442d39a,0x442d3fd]
    caller = node.body(RECEIVER)
    for site in calls:
        i = site - RECEIVER
        v.require(caller[i] == 0xe8 and v.dest(caller,RECEIVER,i+1) == TEMPORARY,
                  'receiver call')
    temporary.update(source_offset=0,caller=RECEIVER,calls=calls,
                     controls=controls(src,node,s,TEMPORARY))
    alloc = v.callee(src,node,src.function(v.SDALLOC),0x635de30)
    v.require(alloc['masks'] == [[36,42],[47,22],[58,42],[161,4]], 'allocator fields')
    rejected = controls(src,node,s,SEND)
    wire = src.function('SendToEvmWithDataAction')
    w = src.body(wire)
    fields = src.fields(wire)
    v.require(len(w) == 111 and len(fields) == 5 and
              all(r['symbol'] == v.SDALLOC for r in fields), 'wire control')
    try:
        v.prove(src,node,wire,SEND,False)
    except ValueError as exc:
        v.require('extent' in str(exc), 'wrong rejection')
    else:
        raise ValueError('accepted string field')
    print(temporary['comparison'],'rejected',temporary['controls'])
    print(row['comparison'])
    print('rejected',rejected,'wire-string control',len(w))
    return src.body(s),dict(work_item=HERE.name,target_sha256=v.SHA,records=[temporary,row],
                            allocator=alloc,controls=rejected,
                            wire=dict(size=len(w),sha256=v.sha(w),fields=fields))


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
