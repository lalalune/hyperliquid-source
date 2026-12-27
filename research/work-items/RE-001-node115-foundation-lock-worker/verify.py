"""RE-001. The caller-keyed worker check around a tracked lock on node #115."""
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
acquire = runpy.run_path(str(HERE.parent / 'RE-001-node115-foundation-lock-acquire/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require

release, read = acquire['release'], acquire['read']
ROOT = 0x154bec0
WORKER = b'unexpected rayon thread index'
SITES = {
    0x150b7a8: "488d8424000100004889442430488d44240d4889442438488d44240e4889442440488d44240f4889442448488d8424200100004889442450488d8424e40000004889442458488d05c446fe044889442460488d35d046fe044c8d05a9d5ee04488dbc2498000000488d5c24304889dab901000000e89f060400",
    0x150b62e: "488d0d7bd7ee04488d742430ba01000000e87c0a0400",
    0x15449a6: "4c8b6e30498d5d48b10131c0f0410fb04d48",
    0x1544a62: "0f104424280f104c24380f10542448410f115620410f114e10410f1106",
    0x154bf1d: "4084ed0f852301000048c7c078fbffff64488338000f8411010000",
    0x154bf4c: "4c896c24704c896424784489bc2480000000bf01000000e878837304",
    0x154c049: "4889df4c89f6e83c89ffff488d7c2410e852330200eb0b4889df4c89f6e82589ffff",
    0x154c0a3: "488d7c2410e8033302004889dfe89b49ea04",
    0x154c31d: "4084ed0f852301000048c7c078fbffff64488338000f8411010000",
    0x14c2b18: "ba01000000e89e970800",
    0x14c2c13: "ba01000000e8c3980800",
    0x466fe2: WORKER.hex(),
}
# Destinations in relocation order. The two application calls must agree.
DESTS = [0x63fddb8, 0x15d3a10, -0x488, 0x63fddb8, 0x15d3300, 0x5c842e0,
         0x64e0a90, 0x466fe2, 0x14ce760, 0x14ce960, 0x14ce560, 0x64e0a98,
         0x432670, 0x64df4b8, 0x64df4a0, 0x1544990, 0x156f3b0, 0x1544990,
         0x64df4a0, 0x156f3b0, 0x63f0a50, 0x64df4c0]
GOT = {**acquire['GOT'], 0x64df4c0: ('16panic_in_cleanup', 0x1680cab)}
DIRECT = {
    0x15d3a10: 'LocalKey', 0x15d3300: 'LocalKey', 0x5c842e0: 'Timespec3now',
    0x14ce760: 'LimitedDisplay', 0x14ce960: 'LimitedDisplay', 0x14ce560: 'LimitedDisplay',
    0x1544990: 'driver5drive', 0x156f3b0: 'lock_id..Pop',
}


def check_site(a, data):
    require(data.hex() == SITES[a], f'site {a:#x}')


def context(im):
    release['lock']['context'](im)
    for a, h in SITES.items():
        check_site(a, read(im, a, len(h)//2))
    require(im.location(0x63f8db0, im.relative()) == ('base/src/lazy_mutex.rs', 46, 17), 'caller')
    require(im.fde(0x150b81c)[0] == 0x150b310 and im.exact_fde(0x1544990)[1] == 0x1544af2,
            'caller and payload')
    require(im.named['.tbss']['type'] == 8 and im.named['.tbss']['size'] == 0x660, 'worker TLS')
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    checks = {}
    for row in release['callers'](im):
        a = int(row['address'], 16)
        code = list(md.disasm_lite(read(im,a,row['size']), a))
        sites = [pc for i,(pc,_,op,arg) in enumerate(code[:-1])
                 if (op,arg) == ('mov','rax, 0xfffffffffffffb78')
                 and code[i+1][2:] == ('cmp','qword ptr fs:[rax], 0')]
        if not sites:
            require(row['size'] == 1501, 'missing check')
            continue
        require(len(sites) == 1, 'duplicate worker check')
        literals = []
        for pc,size,op,arg in code:
            if op == 'lea' and 'rip' in arg:
                dest = pc+size+struct.unpack('<i',read(im,pc+size-4,4))[0]
                if read(im,dest,len(WORKER)) == WORKER:
                    literals.append(dest)
        require(len(literals) == 1, 'worker message')
        checks[hex(a)] = dict(tls=hex(sites[0]), message=hex(literals[0]),
                              target_sha256=row['target_sha256'])
    require(len(checks) == 145, 'worker count')
    print(f'{len(checks)} worker checks with matching diagnostic literal.')
    return checks


def fields(b,sec):
    result = []
    for p,k,d,_ in b.operands(sec):
        field = dict(offset=p, kind=k, addend=d)
        if k == 22:
            field['relaxation'] = 'gottpoff-ie-le'
        result.append(field)
    return result


def destination(target, field):
    p = field['offset']
    disp, = struct.unpack_from('<i',target,p)
    return disp if field['kind'] == 22 else ROOT+p+4+disp


EXPECTED_VALIDATION_TXT_SHA256 = '1411523521d103d76eeb6a546f9877ea27dc226f2c5d6d1b40e7e527db3c2bec'

def validation_txt_exact_mismatch(value):
    import hashlib
    return None if hashlib.sha256(value).hexdigest() == EXPECTED_VALIDATION_TXT_SHA256 else 'validation.txt'


def verify(im, directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt', 'rb').read()):
        raise AssertionError('validation.txt exact mismatch')
    checks = context(im)
    index, symbols = release['inputs'](directory)
    end = im.exact_fde(ROOT)[1]
    target = read(im,ROOT,end-ROOT)
    tracks = {n:(b,s) for n,(b,s) in index.items() if 'LockId5track17' in n and len(b.data[s])>300}
    require(sorted(len(b.data[s]) for b,s in tracks.values()) == [507,518], 'wrapper extents')
    name, = [n for n,(b,s) in tracks.items() if len(b.data[s]) == len(target)]
    b, sec = tracks[name]
    raw = b.data[sec]
    masks = fields(b,sec)
    metrics = compare(raw,target,masks)
    require(metrics['relocation_qualified'], 'wrapper')
    support, links, chosen = {}, [], {}

    def check_body(a, sym):
        require(chosen.setdefault(a,sym) == sym, 'inconsistent application or helper edge')
        if hex(a) in support:
            return
        owner, section = index[sym]
        code = owner.data[section]
        linked = read(im,a,im.exact_fde(a)[1]-a)
        row = dict(symbol=sym, source_hex=code.hex(), target_sha256=digest(linked),
                   target_bytes=len(linked), relocations=fields(owner,section))
        if a == 0x1544990:
            require(len(code) != len(linked), 'payload is an ABI probe')
        else:
            for field in row['relocations']:
                if field['kind'] == 22:
                    require(struct.unpack_from('<i',linked,field['offset'])[0] == -0x1180,
                            'held stack offset')
            row['comparison'] = compare(code,linked,row['relocations'])
            require(row['comparison']['relocation_qualified'], f'helper {a:#x}')
        support[hex(a)] = row

    for field,operand,expected in zip(masks,b.operands(sec),DESTS,strict=True):
        p,k,d,(label,section,ptr) = operand
        dest = destination(target,field)
        require(d == -4 and dest == expected, 'redirect')
        link = dict(offset=p,symbol=label,destination=dest)
        if k == 22:
            _, tls, start, size = symbols[label]
            require('rayon_core8registry19WORKER_THREAD_STATE' in label and
                    (tls,start,size) == ('.tbss.'+label,0,8) and dest == -0x488, 'worker slot')
        elif k == 9:
            marker,resolved = GOT[dest]
            require(marker in label and im.relative()[dest] == resolved, 'GOT binding')
            link['resolved'] = resolved
            if resolved != 0x635de30:
                check_body(resolved,label)
        elif dest == 0x63f0a50:
            require(k == 4 and label == '_Unwind_Resume' ==
                    release['lock']['liner']['bucket']['plt_import'](im,dest), 'unwind')
        elif dest in DIRECT:
            require(k == (2 if dest in (0x14ce760,0x14ce960,0x14ce560) else 4)
                    and DIRECT[dest] in label,'direct edge')
            check_body(dest,label.removeprefix('.text.'))
        elif dest == 0x63fddb8:
            require(k == 2 and ptr == 0 and len(b.data[section]) == 8, 'accessor cell')
            (ref,) = b.operands(section)
            accessor = ref[3][0]
            require(ref[:3] == (0,1,0) and im.relative()[dest] == 0x154d330, 'accessor')
            check_body(0x154d330,accessor)
            link['resolved'] = 0x154d330
        else:
            literal = {0x466fe2:WORKER, 0x432670:acquire['LITERALS'][0x432670]}[dest]
            require(k == 2 and b.data[section][ptr:ptr+len(literal)] == literal ==
                    read(im,dest,len(literal)), 'literal')
            link['literal_hex'] = literal.hex()
        links.append(link)
    row = dict(start=ROOT,end=end,method='lock scope with Rayon worker diagnostic',dependency=None,
               symbol=name,source_offset=0,source_body_sha256=digest(raw),target_body_sha256=digest(target),
               comparison=metrics,relocations=masks,bindings=links)
    controls(im,raw,target,masks)
    other, = [u.data[s] for n,(u,s) in tracks.items() if n != name]
    print(f"{ROOT:#x} {metrics['raw_equal_bytes']}/{len(raw)} raw, {len(links)} bindings.")
    print(f"{len(support)-1} matching support bodies. Payload unequal. Pair return {len(other)}/501.")
    return dict(target_sha256=SHA256,records=[row],supporting=support,
                context={hex(a):s for a,s in SITES.items()},checks=checks,
                pair_return=dict(address='0x154c0c0',source_hex=other.hex(),target_bytes=501)),raw


def controls(im,raw,target,masks):
    for a,h in SITES.items():
        altered = bytearray(read(im, a, len(h)//2))
        altered[0] ^= 1
        try:
            check_site(a, altered)
        except ValueError as e:
            require(str(e) == f'site {a:#x}', 'wrong context control')
        else:
            raise ValueError('accepted site mutation')
    mod = bytearray(target)
    mod[0] ^= 1
    require(not compare(raw,mod,masks)['relocation_qualified'], 'opcode')
    mod[0] ^= 1
    for field,expected in zip(masks,DESTS,strict=True):
        p = field['offset']
        mod[p] ^= 1
        require(compare(raw,mod,masks)['relocation_qualified'] and
                destination(mod,field) != expected, 'masked redirect')
        mod[p] ^= 1
        if field['kind'] == 22:
            mod[p-2] ^= 1
            try:
                compare(raw,mod,masks)
            except ValueError as e:
                require('Relaxation bytes' in str(e), 'TLS rewrite')
            else:
                raise ValueError('accepted TLS opcode mutation')
            mod[p-2] ^= 1
    print(f'Rejected {len(SITES)} site changes, one opcode, a TLS rewrite and {len(masks)} redirects.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory',type=Path)
    parser.add_argument('--save',action='store_true')
    args = parser.parse_args()
    doc,code = verify(load_image(),args.directory)
    for filename,content in [('records.json',json.dumps(doc,indent=2)+'\n'),('rebuilt.hex',code.hex()+'\n')]:
        path = HERE/filename
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text() == content,f'changed {filename}')
