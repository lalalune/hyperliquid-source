"""RE-010 #3920. Compare the constructor AND the actual symbol called at +42."""
import io
import json
import struct
import sys
import tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile
import tree as t
from tree import HERE, require, digest


def build(deps, units):
    common = (HERE.parent/'RE-001-node115-alloc-unit-split/src/common.rs').read_text(encoding="utf-8")
    src = (HERE/'collect.rs').read_text(encoding="utf-8").rsplit('}',1)[0]
    src += common[common.index('/// Second'):common.index('/// Ballast')]
    src += common[common.index('macro_rules! x8'):common.index('pub(crate) use')]
    src += 'weight!{' + ''.join(f' w{i} {i};' for i in range(1,15)) + '}\n}\n'
    with tempfile.TemporaryDirectory(dir=t.ROOT/'work') as tmp:
        out = Path(tmp)
        (out/'caps.rs').write_text(src, encoding="utf-8")
        return t.library(out,deps,units,collector=True)


def compare(deps,node,frames,relative,prior):
    funcs, hashes = build(deps,5)
    result = t.trace(node,frames,relative,funcs,0,False,insert=True,collector=True)
    rows = result['matches']
    for key in ('0x23a3e50','0x26c6b90'):
        row = prior['matches'][key]
        for field in ('source','edges','target'):
            require(row[field] == rows[key][field], 'prior '+key+' '+field)
    for s,slot in result['got'].items():
        require(prior['got'][s] == [slot,hex(relative[int(slot,16)])], 'GOT binding')
        result['got'][s] = prior['got'][s]
    require(rows['0x23a3e50']['edges'][0] == [42,4,'0x2344480'], 'constructor call')
    require('SpecFromIterNested' in rows['0x2344480']['symbol'], 'wrong specialization')
    require(rows['0x2344480']['length'] == 561, 'collector extent')
    for key,row in rows.items():
        obj,sec = funcs[row['symbol']][0]
        row['object_hex'] = sec.data().hex()
        row['relocations'] = [[o,k,a,s] for o,k,a,s,_ in t.relas(obj,sec)]
        print(key,row['length'],row['raw_equal'],len(row['edges']),
              'frame sizes',*[len(bytes.fromhex(r)) for r in row['unwind'] if r])
    for key,row in result['gaps'].items():
        print('unmatched',key,row['length'],row['frame']['end']-row['frame']['start'])
    result['input_hashes'] = hashes
    return result


def run(cache):
    data = t.BINARY_PATH.read_bytes()
    require(digest(data)==t.EXPECTED_BINARY_SHA256,'node #115')
    print(t.EXPECTED_BINARY_SHA256)
    node = ELFFile(io.BytesIO(data))
    frames = {r['start']:r for r in t.eh_frame_records(data)[1]}
    relative = {off:add for off,info,add in struct.iter_unpack('<QQq',
                node.get_section_by_name('.rela.dyn').data()) if info == 8}
    prior = json.loads((HERE/'tree.json').read_text(encoding="utf-8"))['sort']['groups'][0]
    deps = cache/'release/deps'
    a,b = [compare(deps,node,frames,relative,prior) for _ in range(2)]
    require(a == b, 'two builds')
    controls = {}
    for n in (4,8):
        funcs,inputs = build(deps,n)
        entries = sorted((sec.data_size,digest(sec.data())) for k,items in funcs.items()
                         if '9from_iter17h' in k for obj,sec in items)
        print('control',n,entries)
        require(inputs == a['input_hashes'] and not any(size==561 for size,h in entries),
                'CGU control')
        if n == 8:
            require((397,a['matches']['0x23a3e50']['source']) in entries, 'same caller')
            name = a['matches']['0x23a3e50']['symbol']
            obj,sec = funcs[name][0]
            off,kind,add,s,_ = t.relas(obj,sec)[0]
            require((off,kind,add)==(42,4,-4) and funcs[s][0][1].data_size == 556,
                    'short collector')
        controls[n] = entries
    return json.dumps(dict(node115=t.EXPECTED_BINARY_SHA256,group=a,controls=controls),
                      sort_keys=True)+'\n'


if __name__ == '__main__':
    result = run(Path(sys.argv[1]).resolve())
    path = HERE/'collect.json'
    if sys.argv[2:] == ['--write']:
        path.write_text(result, encoding="utf-8")
    require(result == path.read_text(encoding="utf-8"),'collector replay')
    print('PASS two builds, omitted RELA, opcode, redirected destination, CGU controls')
