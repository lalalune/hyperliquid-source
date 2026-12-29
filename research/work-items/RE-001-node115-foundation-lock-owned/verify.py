"""RE-001. Node #115 unwind cleanup of owned lock-operation captures."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent

snapshot = runpy.run_path(str(HERE.parent/'RE-001-node115-foundation-lock-snapshot/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require, summarize

scope, release, worker, acquire = (snapshot[k] for k in ('scope','release','worker','acquire'))
read, fields, destination = (snapshot[k] for k in ('read','fields','destination'))
collector_body = snapshot['collector_body']

# These are application-specific destructors. They are separate from
# the two transfers to the operation in each scope.
CLEANUP = {
    0x29c5860: (0x29ee000, 353),
    0x29c1ee0: (0x29eba30, 506),
    0x29c87b0: (0x29ebee0, 288),
    0x4f1cfb0: (0x4f33ea0, 465),
}
scope['DIRECT'].update({a:(4,'driver..Cleanup') for a,_ in CLEANUP.values()})


def check_source(directory, sliced):
    source = (HERE.parents[2]/'src/node115-base/src/lock_id.rs').read_text()
    needle = '    fn capture(_: bool,'
    require(source.count(needle) == 1, 'unit specialization')
    source = source.replace(needle, '    #[inline(always)]\n'+needle)
    if sliced:
        for prefix in ['let stack = ', 'let stack = HELD.with(|held| ']:
            old = prefix+'held.borrow().clone()'
            require(source.count(old)==1,'stack snapshot')
            source = source.replace(old,prefix+'held.borrow().as_slice().to_vec()')
    require((directory/'lock_id.rs').read_text()==source,'lock source')
    return source


def location(im, dest, obj, section, source):
    if dest in (0x6443cf0,0x649f858):
        return release['location'](im,dest,obj,section)
    (p,k,d,(_,path,base)), = obj.operands(section)
    _,size,line,col = struct.unpack('<QQII',obj.data[section])
    name = obj.data[path][base+d:base+d+size].decode()
    ln,column,token = (scope['LOCATIONS'] | snapshot['LOCATIONS'])[dest]
    loc = im.location(dest,im.relative())
    require((p,k,name) == (0,1,'lock-owned/lock_id.rs') and
            loc == ('base/src/lock_id.rs',ln,column) and
            source.splitlines()[line-1][col-1:].startswith(token),'borrow site')
    return dict(location=loc, source=[name,line,col])


def incoming(im, decoder, records):
    sizes = {r['start']:r['end']-r['start'] for r in records}
    section = im.named['.text']
    start = section['address']
    text = read(im,start,section['size'])
    i = -1
    sites = {}
    while (i := text.find(b'\xe8',i+1)) >= 0 and i+5 <= len(text):
        dest = start+i+5+struct.unpack_from('<i',text,i+1)[0]
        if dest in sizes:
            sites[start+i] = dest
    require(len(sites) == 16 and set(sites.values()) == set(sizes),'incoming coverage')
    results = []
    for pc,dest in sites.items():
        a,end = im.fde(pc)
        raw = read(im,a,end-a)
        ops = list(decoder.disasm_lite(raw,a))
        idx, = [j for j,instr in enumerate(ops) if instr == (pc,5,'call',hex(dest))]
        flag,loc = ('ecx','r8') if sizes[dest] in (2473,2493) else ('edx','rcx')
        width = 5
        seq = ops[idx-width:idx]
        clear, = [j for j,(_,_,op,arg) in enumerate(seq) if (op,arg) == ('xor',f'{flag}, {flag}')]
        load, = [j for j,(_,_,op,arg) in enumerate(seq)
                 if op == 'lea' and arg.startswith(f'{loc}, [rip ')]
        for j,reg in [(clear,flag),(load,loc)]:
            for addr,size,op,arg in seq[j+1:]:
                require(op in ('lea','mov','xor','add') and arg.split(',')[0] not in
                        (reg,reg+'d',reg.replace('e','r'),reg.removesuffix('d')), 'argument overwritten')
        addr,size,_,_ = seq[load]
        ptr = addr+size+struct.unpack_from('<i',raw,addr-a+size-4)[0]
        loc = im.location(ptr,im.relative())
        expected = {
            2493: ('info_server/src/abci_state_info_handler.rs',82,16),
            2473: ('evm_rpc/src/evm_rpc.rs',466,34),
        }.get(sizes[dest], ('node/src/consensus/execution_state.rs',139,30))
        require(loc == expected, 'caller location')
        results.append(dict(caller=hex(a),call=hex(pc),scope=hex(dest),flag=flag,
                            setup=read(im,seq[0][0],pc+5-seq[0][0]).hex(),
                            location_ptr=hex(ptr),location=loc))
    print(f"{len(results)} direct calls in {len(set(r['caller'] for r in results))} FDEs clear the worker exemption.")
    return results


def build_rows(im, directory, sliced, code, pending, collector):
    source = check_source(directory, sliced)
    direct = snapshot['DIRECT'] if sliced else scope['DIRECT']
    literals = snapshot['LITERALS'] if sliced else scope['LITERALS']
    index, symbols = release['inputs'](directory)
    imports = release['lock']['liner']['imports'](im)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    tracks = {}
    for n,(b,s) in index.items():
        if 'LockId5track17' in n and len(b.data[s]) > 2000:
            tracks.setdefault(len(b.data[s]),[]).append(n)
    records, support, candidates = [], {}, {}

    def helper(dest,label):
        sym = label.removeprefix('.text.')
        if hex(dest) not in support:
            support[hex(dest)] = (collector_body if dest == 0x5b6f7f0 else scope['support_body'])(im,dest,sym,index)
        if dest in (0x2343b10,0x5b6f7f0):
            prior = support[hex(dest)]
            if prior["symbol"] != sym:
                owner, part = index[sym]
                base, old = index[prior["symbol"]]
                require(owner.data[part] == base.data[old] and list(owner.operands(part)) == list(base.operands(old)), "collector alias")
                prior.setdefault("aliases",{})[sym] = digest(owner.data[part])
                return
        require(support[hex(dest)]['symbol'] == sym, f'inconsistent helper {dest:#x} {sym}')

    for a in pending:
        end = im.exact_fde(a)[1]
        candidates[hex(a)] = dict(size=end-a, matched=False, collector=collector[hex(a)]['call'])
        if end-a not in tracks or end-a not in ((2429,) if sliced else (2395,2473,2493)):
            continue
        target = read(im,a,end-a)
        matches = []
        for name in sorted(tracks[end-a]):
            b,sec = index[name]
            raw, masks = b.data[sec], fields(b,sec)
            try:
                metrics = compare(raw,target,masks)
            except ValueError as exc:
                require('Relaxation bytes' in str(exc), 'unexpected comparison failure')
                continue
            if metrics['relocation_qualified']:
                matches.append((name,b,sec,raw,masks,metrics))
        if not matches:
            continue
        (name,b,sec,raw,masks,metrics), = matches
        candidates[hex(a)]['matched'] = True
        sites = scope['operation'](im,decoder,a,target)
        links, payload = [], {}
        for field, (p,k,d,(label,section,ptr)) in zip(masks,b.operands(sec),strict=True):
            dest = destination(a,target,field)
            require(d == -4,'addend')
            link = dict(offset=p,symbol=label,destination=dest)
            if p in sites:
                op, addr = sites[p]
                marker = 'driver5drive'
                require(k == 4 and dest == addr and marker in label, 'operation')
                owner, slot = index[label]
                body = read(im,dest,im.exact_fde(dest)[1]-dest)
                payload.setdefault('symbol',label)
                require(payload['symbol'] == label, 'payload symbol')
                payload.update(address=hex(dest), target_sha256=digest(body), size=len(body),
                               probe_hex=owner.data[slot].hex())
                link['transfer'] = op
            elif k == 22:
                scope['tls'](im,dest,label,symbols)
            elif k == 9:
                if label in ('memcpy','bcmp'):
                    require(imports[dest] == label,'import')
                else:
                    marker,resolved = worker['GOT'][dest]
                    require(marker in label and im.relative()[dest] == resolved, 'GOT')
                    link['resolved'] = resolved
                    if resolved not in (0x5ca0d20,0x6355830,0x635de30):
                        helper(resolved,label)
            elif dest == 0x63f0a50:
                require(k == 4 and label == '_Unwind_Resume' ==
                        release['lock']['liner']['bucket']['plt_import'](im,dest), 'unwind')
            elif 'driver..Cleanup' in label:
                expected,size = CLEANUP[a]
                require(k == 4 and dest == expected and im.exact_fde(dest)[1]-dest == size,
                        'capture destructor')
                owner,slot = index[label]
                link.update(cleanup_bytes=size,cleanup_sha256=digest(read(im,dest,size)),
                            probe_hex=owner.data[slot].hex())
            elif dest in direct:
                kind,marker = direct[dest]
                require(k == kind and marker in label, 'direct edge')
                helper(dest,label)
            else:
                require(k == 2, 'data')
                owner, s, start = (b,section,ptr) if section else symbols[label][:3]
                if dest in literals:
                    literal = literals[dest]
                    require(owner.data[s][start:start+len(literal)] == literal ==
                            read(im,dest,len(literal)), 'literal')
                    link['literal_hex'] = literal.hex()
                else:
                    require(start == 0, 'location offset')
                    link.update(location(im,dest,owner,s,source))
            links.append(link)
        require(sum('transfer' in l for l in links) == 2 and
                Counter(l['destination'] for l in links if l['destination']<0)
                == {-0x1180:7,-0x488:1},'payload and TLS')
        records.append(dict(start=a,end=end,method='lock scope with owned capture',
                            snapshot=directory.name,
                            dependency=None,symbol=name,source_offset=len(code),
                            source_body_sha256=digest(raw),target_body_sha256=digest(target),
                            comparison=metrics,relocations=masks,bindings=links,payload=payload,
                            cleanup=cleanup(im,decoder,a,target,links)))
        code.extend(raw)

    print(f"{directory.name} matched {len(records)} of {len(pending)} remaining scopes, {len(support)-1} matching support bodies.")
    return records, support, candidates


def cleanup(im, decoder, a, target, links):
    ops = list(decoder.disasm_lite(target,a))
    branch, = [i for i,(_,_,op,arg) in enumerate(ops[:16]) if op=='cmp'
               and arg in ('byte ptr [rsi + 0x20], 0','byte ptr [rdi + 0x20], 0')]
    require(ops[branch+1][2]=='je', 'detection branch')
    if a in CLEANUP:
        drop, = [l for l in links if 'cleanup_bytes' in l]
        site = drop['offset']-1
        idx, = [i for i,x in enumerate(ops) if x[0] == a+site]
        require(ops[idx][2:] == ('call',hex(CLEANUP[a][0])) and
                ops[idx-1][2:] == ('mov','rdi, '+{2473:'rbx',2395:'r13',2429:'rbp'}[len(target)]) and
                ops[idx+1][2:] == ('mov','rdi, r14') and ops[idx+2][2:] == ('call','0x63f0a50'), 'aggregate cleanup')
    else:
        site = ops[-10][0]-a
        require(len(target)==2493 and [x[2] for x in ops[-10:]] ==
                ['mov','test','jne','mov','call','mov','xor','call','mov','call']
                and ops[-10][3]=='rsi, qword ptr [rbx]' and ops[-9][3]=='rsi, rsi'
                and ops[-8][3]==hex(ops[-5][0]) and ops[-5][3]=='rdi, qword ptr [rbx + 8]'
                and ops[-4][3]=='edx, edx' and ops[-6][3]==ops[-1][3]=='0x63f0a50'
                and any(l['offset']==ops[-3][0]-a+2 and l['destination']==0x64df4a0
                        and l['resolved']==0x635de30 for l in links), 'owned byte buffer')
    return dict(test_offset=ops[branch][0]-a, cleanup_offset=site, tail=target[site:].hex())


EXPECTED_VALIDATION_TXT_SHA256 = '9a22815059488a041095da5045b1c7fc61bbf8869381238490d811cc8e59db6c'

def validation_txt_exact_mismatch(value):
    import hashlib
    return None if hashlib.sha256(value).hexdigest() == EXPECTED_VALIDATION_TXT_SHA256 else 'validation.txt'


def verify(im, directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt', 'rb').read()):
        raise AssertionError('validation.txt exact mismatch')
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    checks = worker['context'](im)
    collector = {r['address']:r for r in acquire['callers'](im)}
    prior = set()
    for sub in ('scopes','snapshot','results'):
        path = HERE.parent/('RE-001-node115-foundation-lock-'+sub)/'records.json'
        prior.update(r['start'] for r in json.loads(path.read_text())['records'])
    require(len(prior)==99,'prior scopes')
    large = [int(key,16) for key in checks if im.exact_fde(int(key,16))[1]-int(key,16)>2000]
    require(len(large) == 140 and all(hex(a) in collector for a in large), 'large scopes')
    pending = sorted(set(large)-prior)
    code = bytearray()
    vector, helpers, candidates = build_rows(im,directory/'vector',False,code,pending,collector)
    sliced, more, other = build_rows(im,directory/'slice',True,code,pending,collector)
    records = vector+sliced
    require(len(candidates)==41 and candidates.keys()==other.keys(), 'open scopes')
    for r in sliced:
        candidates[hex(r['start'])] = other[hex(r['start'])]
    require(Counter(r['end']-r['start'] for r in records) == {2493:12,2473:2,2395:1,2429:1},
            'owned scope counts')
    print(summarize([r['comparison'] for r in records]))
    print('Each collector 509/525 bytes, separate acquisition rebuilds checked.')
    previous = HERE.parent/'RE-001-node115-foundation-lock-scopes/records.json'
    negative = json.loads(previous.read_text())['negative']
    require(set(negative)=={hex(r['start']) for r in records if r['start'] not in CLEANUP},'prior coverage')
    for r in records:
        a, offset = r['start'],r['source_offset']
        src = code[offset:offset+r['end']-a]
        target = bytearray(read(im,a,len(src)))
        if hex(a) in negative:
            old = negative[hex(a)]
            result = compare(bytes.fromhex(old['source_hex']),target,old['relocations'])
            require(result['non_relocation_difference_offsets']==[31,32] and
                    target[31:33]==bytes([0,0x74]),'original owned negative')
        pos = r['cleanup']['test_offset']+3
        target[pos] ^= 1
        require(not compare(src,target,r['relocations'])['relocation_qualified'],'detection flag')
        target[pos] ^= 1
        target[r['cleanup']['cleanup_offset']] ^= 1
        require(not compare(src,target,r['relocations'])['relocation_qualified'],'cleanup control')
    print('Rechecked 12 prior negatives and rejected 16 flag and 16 cleanup changes.')
    scope['controls'](im,records,code,decoder)
    return dict(target_sha256=SHA256,records=records,supporting=dict(vector=helpers,slice=more),
                incoming=incoming(im,decoder,records),candidates=candidates),code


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
