"""Rebuild the four-CGU validator vote drop and reject the 16-CGU twin."""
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
VOTE, OUTCOME = 0x4535cb0, 0x4535540
CALLER, CALL = 0x4530e70, 0x4530e8f


def build(path, units):
    args = ['cargo', '+1.95.0', 'rustc', '--offline', '--locked', '--release', '--target', v.TARGET,
            '--', '-C', 'link-arg=-Wl,--emit-relocs', f'-Ccodegen-units={units}']
    print(' '.join(args), flush=True)
    env = dict(os.environ, CARGO_HOME=str(path/'home'), CARGO_TARGET_DIR=str(path/'target'),
               CARGO_INCREMENTAL='0')
    proc = subprocess.run(args,cwd=v.workspace(path,HERE),env=env,capture_output=True,text=True)
    if proc.returncode:
        raise SystemExit(proc.stderr)
    return v.Image((path/'target'/v.TARGET/'release'/'wire-high-vote-map-drop').read_bytes())


def nested(src, node):
    """Check all second hops inside the partition. No credit for the outcome itself."""
    s = src.function(v.OUTCOME)
    x, y = src.body(s), node.body(OUTCOME)
    v.require(len(x) == len(y) == 990, 'wrong outcome shape')
    v.require(src.unwind(s) == node.unwind(OUTCOME), 'outcome unwind')
    fields = src.fields(s)
    stats = v.equal_code(x,y,fields)
    links = []
    for r in fields:
        o = r['offset']
        u, t = v.dest(x,s,o), v.dest(y,OUTCOME,o)
        info = dict(offset=o, compiled=u, target=t)
        if r['kind'] == 2:
            v.require(o == 58 and x[o-3:o] == b'\x48\x8d\x0d' and
                      u == r['value']+r['addend']+4, 'switch address')
            info['cases'] = src.table(u,s,12)
            v.require(info['cases'] == node.table(t,OUTCOME,12), 'outcome cases')
        elif r['kind'] == 9:
            v.require(x[o-2:o] in (b'\xff\x15',b'\xff\x25',b'\x8b\x2d') and
                      r['addend'] == -4 and src.got[u] == r['value'], 'compiled GOT')
            if r['symbol'] == v.SDALLOC:
                v.require(t == 0x64df4a0 and node.got[t] == 0x635de30, 'allocator')
            else:
                v.require(r['symbol'].endswith('panic_in_cleanup') and
                          t == 0x64df4c0 and node.got[t] == 0x1680cab, 'panic')
        else:
            v.require(r['kind'] == 4 and x[o-1] in (0xe8,0xe9), 'branch encoding')
            if r['symbol'] == '_Unwind_Resume':
                src.resume(u)
                node.resume(t)
            else:
                v.require(u == r['value']+r['addend']+4, 'branch destination')
                if t >= v.FLOOR:
                    info['callee'] = v.callee(src,node,u,t)
                else:
                    info['external'] = 'outside upper partition'
        links.append(info)
    return dict(comparison=stats, fields=fields, destinations=links, unwind=src.unwind(s))


def replay(path,node):
    src = build(path,4)
    s = src.function(v.VOTE)
    row = v.prove(src,node,s,VOTE,True,OUTCOME)
    row.update(source_offset=0,caller=CALLER,site=CALL)
    caller = node.body(CALLER)
    v.require(caller[CALL-CALLER] == 0xe8 and
              v.dest(caller,CALLER,CALL-CALLER+1) == VOTE, 'vote map call')
    checks = v.controls(src,node,VOTE,OUTCOME)
    allocator = v.callee(src,node,src.function(v.SDALLOC),0x635de30)
    v.require(allocator['masks'] == [[36,42],[47,22],[58,42],[161,4]], 'allocator fields')
    result = nested(src,node)
    print('four units',row['comparison'])
    print('rejected',checks)
    wrong = build(path,16)
    alt = wrong.function(v.VOTE)
    alt_body = wrong.body(alt)
    alt_stats = v.equal_code(alt_body,node.body(VOTE),wrong.fields(alt))
    other = v.dest(alt_body,alt,78)
    v.require(other == wrong.function(v.OUTCOME) and len(wrong.body(other)) == 1077,
              'negative outcome size')
    try:
        v.prove(wrong,node,alt,VOTE,True,OUTCOME)
    except ValueError as exc:
        v.require('extent' in str(exc), 'unexpected rejection')
        print('16 units rejected, 1077 versus 990 bytes',alt_stats)
    else:
        raise ValueError('accepted wrong tail')
    return src.body(s),dict(work_item=HERE.name,target_sha256=v.SHA,records=[row],
                            allocator=allocator,outcome=result,controls=checks,
                            rejected=dict(outcome_size=1077,comparison=alt_stats))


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
