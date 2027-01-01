"""Extract role-specific compiler sections and check both actual Linux links."""
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

from clock_model import (HERE, WORK, ROOTS, Image, cleared, frame, only, operand,
                         require, sha, uc)
sys.path.insert(0, str(WORK/'RE-002-node115-std-census'))
from census import ar_members

ROLES = {
    'timespec': r'8Timespec3now$',
    'utc': r'6chrono6offset3utc3Utc3now17h[0-9a-f]{16}E$',
    'sub': r'8Timespec12sub_timespec$',
    'date': r'6chrono5naive4date9NaiveDate25from_num_days_from_ce_opt17h[0-9a-f]{16}E$',
    'result': r'4core6result13unwrap_failed$',
    'option': r'4core6option13unwrap_failed$',
    'cleanup': r'4core9panicking16panic_in_cleanup$',
    'drop': r'13drop_in_placeNtNtNt\w+_3std2io5error5ErrorEBM_$',
    'debug': r'3std2io5errorNtB2_5ErrorNtNt\w+_4core3fmt5Debug3fmt$',
    'repr': r'3std2io5errorNtNtB5_14repr_bitpacked4ReprNtNt\w+_4core3fmt5Debug3fmt$',
    'system_error': r'3std4timeNtB5_15SystemTimeErrorNtNt\w+_4core3fmt5Debug3fmt$',
}
EXTERNAL = {'__errno_location', 'clock_gettime', '_Unwind_Resume'}
DATA = {
    'utc': ['epoch', 'system_table', 'utc_epoch', 'utc_unwrap'],
    'timespec': ['invalid', 'message', 'io_table', 'time_result',
                 'message', 'io_table', 'time_errno']
}


def name(obj, i):
    label, _, section, _, _ = obj.syms[i]
    return obj.text(label) or obj.section_name(section)


def role(symbol):
    clean = re.sub(r'\.llvm\.[0-9]+$', '', symbol.removeprefix('.text.'))
    if clean in EXTERNAL:
        return clean
    hits = [k for k, pat in ROLES.items() if re.search(pat, clean)]
    return only(hits, symbol) if hits else None


def constant(obj, i):
    _, _, sec, start, _ = obj.syms[i]
    section = obj.section_name(sec).split('.', 1)[-1]
    raw = obj.section(sec)
    require(start == 0 and section.startswith(('rodata.', 'data.rel.ro.')), 'literal section')
    pointers = []
    for at, (kind, index, add) in sorted(obj.relocations(sec).items()):
        require(kind == 1 and raw[at:at+8] == bytes(8), 'constant pointer')
        label = name(obj, index)
        ptr = dict(offset=at, addend=add, symbol=label, kind=kind)
        target = role(label)
        if target:
            require(add == 0, 'interior function pointer')
            ptr['code'] = target
        else:
            _, _, dest, value, _ = obj.syms[index]
            require(at == 0 and obj.section_name(dest).startswith('.rodata'), 'constant slice')
            length = struct.unpack_from('<Q', raw, 8)[0]
            literal = obj.section(dest)[value+add:value+add+length]
            require(len(literal) == length, 'slice extent')
            ptr['literal'] = literal.hex()
        pointers.append(ptr)
    return dict(section=sec, label=name(obj, i), body=raw.hex(), pointers=pointers)


def describe(obj, sec, symbol, n, r, data):
    raw, masks = obj.body(sec, 0, n)
    fields = []
    labels = iter(DATA.get(r, []))
    for k, (kind, i, add) in sorted(obj.relocations(sec).items()):
        label = name(obj, i)
        require(kind in (2, 4, 9) and raw[k:k+4] == bytes(4), f'{r} RELA kind or payload')
        f = dict(offset=k, kind=kind, addend=add, symbol=label)
        if r in ROOTS or r == 'debug':
            require(add == -4, 'unsupported root addend')
            if kind == 2:
                key = next(labels)
                c = constant(obj, i)
                require(data.setdefault(key, c) == c, 'two definitions for one constant')
            else:
                key = role(label)
                require(bool(key), 'unresolved symbol '+label)
            f['role'] = key
        fields.append(f)
    require(next(labels, None) is None, 'missing constant')
    require(list(masks) == [(f['offset'],4) for f in fields], 'object masks')
    return dict(symbol=symbol, size=n, hash=sha(raw), raw=raw.hex(), fields=fields,
                alignment=obj.sh[sec][8], section=sec)


def std_run(compiled):
    """Actual anonymous-section order in the published std rlib."""
    sysroot = subprocess.check_output([
        'rustc', '+1.95.0', '--print', 'target-libdir', '--target', 'x86_64-unknown-linux-gnu'
    ], text=True).strip()
    path = only(sorted(Path(sysroot).glob('libstd-*.rlib')), 'rustc libstd')
    archive = path.read_bytes()
    member, body = only(((k,v) for k,v in ar_members(archive) if k.endswith('.rcgu.o')
                         and b'8Timespec3now' in v), 'Timespec rlib member')
    obj = uc.Object(body)
    names, s, off, n = only((v for v in obj.functions() if any(
        role(sym) == 'timespec' for sym in v[0])), 'published Timespec')
    require(off == 0 and n == len(obj.section(s)), 'rlib section')
    constants = {}
    src = describe(obj, s, names[0], n, 'timespec', constants)
    require(src['raw'] == compiled['code']['timespec']['raw'], 'rlib and ThinLTO text')
    require([(f['offset'], f['kind'], f['role']) for f in src['fields']] ==
            [(f['offset'], f['kind'], f['role']) for f in compiled['code']['timespec']['fields']],
            'rlib and ThinLTO references')
    idx = constants['message']['section']
    run = [s for s in range(1, len(obj.sh)) if obj.section_name(s).startswith('.rodata..Lanon.')]
    pos = run.index(idx)
    nodes = run[pos-2:pos+3]
    require(len(nodes) == 5 and all(obj.sh[s][8] == 1 and not obj.relocations(s)
                                   for s in nodes), 'five unaligned non-pointer literals')
    require(compiled['data']['message']['body'] == obj.section(idx).hex(), 'message origin')
    return dict(rlib=path.name, hash=sha(archive), member=member, member_sha256=sha(body),
                message_section=idx, sections=[dict(section=k, name=obj.section_name(k),
                                                   data=obj.section(k).hex()) for k in nodes])


def verify_link(model, body):
    """Follow the actual fields in a fresh link, never the target."""
    image = Image(body)
    code = model['code']
    constants = model['data']
    addrs = {}
    for k, c in code.items():
        va = image.elf.symbols[c['symbol']]
        require(image.elf.fdes[va]['end']-va == c['size'], k+' linked FDE')
        text = image.read('.text', va, c['size'])
        require(cleared(text, [f['offset'] for f in c['fields']]) == bytes.fromhex(c['raw']),
                k+' linked body')
        addrs[k] = va
    data_addrs = {}
    roots = {}
    for key in (*ROOTS, 'debug'):
        addr, c = addrs[key], code[key]
        raw = image.read('.text', addr, c['size'])
        fields = []
        for f in c['fields']:
            dst = operand(raw, addr, f)
            r = f['role']
            if r in constants:
                v = constants[r]
                require(data_addrs.setdefault(r,dst) == dst, 'literal alias')
                expected = bytes.fromhex(v['body'])
                section = '.data.rel.ro' if v['pointers'] else '.rodata'
                require(image.read(section, dst, len(expected)) == expected, r+' linked data')
                for ptr in v['pointers']:
                    to = image.pointer[dst+ptr['offset']]
                    if 'code' in ptr:
                        require(to == addrs[ptr['code']], 'linked vtable')
                    else:
                        text = bytes.fromhex(ptr['literal'])
                        require(image.read('.rodata',to,len(text)) == text, 'linked path')
            elif r in EXTERNAL:
                if f['kind'] == 4:
                    require(image.plt[r] == dst, 'PLT binding')
                else:
                    require(dst in image.extern[r], 'external binding')
            elif f['kind'] == 9:
                require(dst in image.got[addrs[r]], 'function slot '+r)
            else:
                require(dst == addrs[r], 'direct call '+r)
            fields.append(dict(offset=f['offset'], role=r, operand=hex(dst)))
        roots[key] = dict(body=raw.hex(), fields=fields, frame=frame(image, addr))
    return dict(sha256=sha(body), roots=roots, code={k:hex(v) for k,v in addrs.items()},
                data={k:hex(v) for k,v in data_addrs.items()})



def chrono_layout(objects, model, blob):
    """Two independent order constraints from a real Chrono link."""
    code, const = model['code'], model['data']
    utc, err = code['utc'], code['system_error']
    require(err['member'] == utc['member'], 'Chrono CGU membership')
    obj = uc.Object(objects[utc['member']])
    section = err['section']
    key = only((k for k, (kind, i, add) in obj.relocations(section).items()
                if kind == 2 and obj.syms[i][2] and obj.section_name(obj.syms[i][2]).startswith('.rodata.')),
               'formatter type label')
    kind, index, add = obj.relocations(section)[key]
    role_field = only((f for f in err['fields'] if f['offset']==key), 'formatter field')
    require(role_field['symbol'] == name(obj,index) and add == -4, 'formatter type name')
    first = obj.syms[index][2]
    last = const['epoch']['section']
    run = [s for s in range(first, last+1) if obj.section_name(s).startswith('.rodata.')]
    require(len(run)==3 and all(obj.sh[s][8]==1 and not obj.relocations(s) for s in run),
            'literal section order')
    pieces = [obj.section(s) for s in run]
    require(pieces[0]==b'SystemTimeError' and pieces[1]==b'UTC' and
            pieces[2].hex()==const['epoch']['body'], 'formatter and timezone literals')
    image = Image(blob)
    link = model['link']
    address = int(link['code']['system_error'],16)
    base = operand(image.read('.text',address,err['size']),address,role_field)
    require(image.read('.rodata',base,sum(map(len,pieces)))==b''.join(pieces) and
            base+sum(map(len,pieces[:2]))==int(link['data']['epoch'],16), 'linked literal run')
    order = ['system_table','utc_epoch','utc_unwrap']
    indices = [const[x]['section'] for x in order]
    actual = [s for s in range(indices[0], indices[-1]+1)
              if obj.section_name(s).startswith('.data.rel.ro.')]
    require(indices==actual and all(obj.sh[s][8]==8 for s in indices), 'table section order')
    pos = int(link['data']['system_table'],16)
    for k in order:
        require(int(link['data'][k],16)==pos, 'linked RELRO neighbours')
        pos += len(bytes.fromhex(const[k]['body']))
    return dict(literals=[x.hex() for x in pieces], sections=run, label_offset=key,
                relro=order, linked_label=hex(base))


def capture(objects, body, lock, version):
    require(lock == (HERE/f'chrono{version}.lock').read_bytes(), 'locked graph')
    code, constants = {}, {}
    for path, b in sorted(objects.items()):
        o = uc.Object(b)
        for names, sec, off, n in o.functions():
            for sym in names:
                r = role(sym)
                if not r:
                    continue
                require(off == 0 and len(o.section(sec)) == n and r not in code, r+' extent or repeat')
                c = describe(o, sec, sym, n, r, constants)
                code[r] = dict(c, member=path, member_sha256=sha(b))
    require(code.keys() == ROLES.keys(), 'role set')
    for c in code.values():
        for f in c['fields']:
            r = f.get('role')
            if r in code:
                require(f['symbol'].removeprefix('.text.') == code[r]['symbol'], 'wrong symbol')
    for c in constants.values():
        for ptr in c['pointers']:
            if 'code' in ptr:
                require(ptr['symbol'].removeprefix('.text.') == code[ptr['code']]['symbol'], 'wrong table entry')
    model = dict(code=code, data=constants, lock_sha256=sha(lock))
    model['link'] = verify_link(model, body)
    model['chrono_layout'] = chrono_layout(objects, model, body)
    return model


def portable(model):
    """Object hashes and linker addresses can change between build directories."""
    def norm(c):
        return [(f['offset'], f['kind'], f['addend'], f.get('role')) for f in c['fields']]
    return dict(code={k:(v['raw'],norm(v)) for k,v in model['code'].items()},
                data={k:(v['body'],[(p['offset'],p.get('code'),p.get('literal'))
                                   for p in v['pointers']]) for k,v in model['data'].items()},
                frames={k:v['frame'] for k,v in model['link']['roots'].items()},
                graph=model['lock_sha256'],
                layout={k:v for k,v in model['chrono_layout'].items() if not k.startswith('linked')})


def compare(models, write=False):
    result = dict(builds=models, literal_run=std_run(models['38']))
    dst = HERE/'compiler.json'
    if write:
        dst.write_text(json.dumps(result, indent=2)+'\n')
    other = json.loads(dst.read_bytes())
    require(result['literal_run'] == other['literal_run'], 'published Rust literals')
    for v, model in models.items():
        require(portable(model) == portable(other['builds'][v]), 'compiler record '+v)
        print('chrono 0.4.'+v, 'link', model['link']['sha256'], len(model['code']), 'functions,',
              len(model['data']), 'data roles', 'clock sizes', *(model['code'][r]['size'] for r in ROOTS))



def compact(models, write=False):
    main = json.loads((HERE/'compiler.json').read_bytes())['builds']
    out = {}
    for v in ('38','41'):
        expected, actual = portable(main[v]), portable(models[v])
        a, b = expected['frames']['utc'], actual['frames']['utc']
        before, after = bytes.fromhex(a['cfa_hex']), bytes.fromhex(b['cfa_hex'])
        require(after == before+bytes(4) and sha(after) == b['cfa'] and
                sha(before) == a['cfa'], 'UTC compact CFA padding')
        diff = sorted(k for k in b if a[k] != b[k])
        require(diff == ['cfa','cfa_hex'], 'unexpected frame change')
        out[v] = dict(sha256=models[v]['link']['sha256'], utc=b, extra_nops=4,
                      bodies={k:r['hash'] for k,r in models[v]['code'].items()})
        actual['frames']['utc'] = a
        # Additional retained parser code precedes the literal bundle.
        # Check the same relative indexes and original data in both CGUs.
        for result in (actual,expected):
            indices = result['layout']['sections']
            result['layout']['sections'] = [i-indices[0] for i in indices]
        require(actual == expected, 'compact code, data, layout or other frame changed')
        print('chrono 0.4.'+v,'compact',out[v]['sha256'],'same code and data, 4 more DW_CFA_nop bytes')
    path = HERE/'compact.json'
    if write:
        path.write_text(json.dumps(out,indent=2)+'\n')
    saved = json.loads(path.read_bytes())
    for v in out:
        require({**out[v], 'sha256':None} == {**saved[v],'sha256':None}, 'compact record')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('build', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--compact', action='store_true')
    args = parser.parse_args()
    models = {}
    for v in ('38', '41'):
        folder = args.build/v
        objects = {path.name:path.read_bytes() for path in sorted((folder/'items').glob('*.o'))}
        models[v] = capture(objects, (folder/'probe').read_bytes(), (folder/'Cargo.lock').read_bytes(), v)
    (compact if args.compact else compare)(models, args.write)


if __name__ == '__main__':
    main()
