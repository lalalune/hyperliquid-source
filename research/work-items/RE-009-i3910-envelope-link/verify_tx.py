"""Recompute the target comparison and blind predictions without running either binary."""
from collections import Counter
from copy import deepcopy
from pathlib import Path
import argparse
import gzip
import json
import shlex
import struct

from capture_tx import (ALL, ARMS, B, D, EDGES, EXPERIMENTS, HERE, LABELS, NODE, TX,
                        c, leaf_frame, require, sha)
from predict_tx import model, one, predict, runtime, jump, Outside, cases, tag_edges, diagnostic
import verify_lld as body

EXTENTS = dict(plain2=1008, plain3=1056, direct3=1056, vec2=314, vec3=330)
SITES = (15,14,7,6,10,4,4,0,0)


def files(path):
    for line in path.read_text().splitlines():
        expected, name = line.split('  ')
        require(sha(Path(name).read_bytes()) == expected,'changed input '+name)


def check_logs(folder, key, packet):
    def read(name):
        raw = (folder/'logs'/(key+'.'+name)).read_bytes()
        return gzip.decompress(raw) if name.endswith('.gz') else raw
    for name in ('compiler.log','archive.cmd','application.cmd'):
        require(sha(read('compiler.log.gz' if name == 'compiler.log' else name)) == packet['logs'][name],
                'compiler capture')
    arch = shlex.split(read('archive.cmd').decode())
    app = shlex.split(read('application.cmd').decode())
    require(all(v in arch for v in ['codegen-units=32','opt-level=3','-Cllvm-args=-inline-threshold=251',
                                   '-Cpasses=function(dce),thinlto-pre-link<O3>']), 'archive profile')
    require(all(v in app for v in ['-Clto=off','-Clinker-plugin-lto','-Copt-level=2',
               '-Clink-arg=--lto-newpm-passes='+body.PROFILES['joint'], '-Clink-arg=-Wl,--no-relax',
               '-Clink-arg=-Wl,--mllvm=-x86-relax-relocations=false',
               '-Clink-arg=-Wl,--mllvm=-inline-memaccess-cost=5',
               '-Clink-arg=-Wl,--mllvm=-inline-call-penalty=20',
               '-Clink-arg=-Wl,--mllvm=-inline-cold-callsite-threshold=46']), 'application profile')
    require([arg for arg in app if arg.startswith('-Clink-arg=-Wl,--lto-O')] ==
            ['-Clink-arg=-Wl,--lto-O'+key[-1]], 'linker profile')
    lines = read('link.map.gz').decode().splitlines()
    for item in packet['links']:
        body.verify_map(lines,item)
    if key=='vec3':
        link = packet['links'][4]
        dest = int(link['fields'][0]['to'],16)
        table = link['et_rel']['table']['section']
        require(any(line.strip().startswith(f'{dest:x} ') and line.rstrip().endswith(':('+table+')')
                    and link['map_member'] in line for line in lines), 'missing jump table map entry')


def prediction(t,folder,packet):
    compiler = c.read(folder,'compiler')
    reference = c.read(D,'compiler')
    require(compiler == model(packet['links']), 'detached compiler model mismatch')
    for label in LABELS:
        item = compiler[label]
        previous = reference[label]
        require(item['body'] == previous['body'], 'different prior unplaced model')
        require([r[:3] for r in item['fields']] == [[o,k,d] for o,_,k,d in previous['fields']],
                'prior relocation roles')
    proof, raw = predict(t,compiler,reference['diagnostic'])
    require(proof == c.read(folder,'prediction') and raw == (folder/'placed.bin').read_bytes(), 'prediction replay')
    require(raw[:330] == (D/'placed.bin').read_bytes()[:330], 'independent TX placement differs')
    prior_tx = c.read(D,'records')['records'][0]
    require(prior_tx['start']==TX and prior_tx['target_sha256']==sha(raw[:330]), 'prior transaction')
    _, placed, _ = body.known()
    for start,record in zip(ALL[4:],proof['records'],strict=True):
        o,n = record['source_offset'],record['size']
        require(hex(start)==record['start'], 'outside caller assigned another variant')
        placed[start] = raw[o:o+n]
        require(sha(placed[start])==record['placed_sha256'], 'placed digest')
        require(placed[start]==t.read(start,n), 'target placement')
    print('outside callers',len(proof['callers']), 'unique owner',proof['owner'],
          'complete predictions',len(raw),'bytes',sha(raw))
    return placed


def direct(row,source,child,at):
    if at not in (0x49,0x6f):
        body.parent.direct(row,source,child,at)
        return
    field = body.get(row,at)
    fact = body.get(source,at)
    rel, = [r for r in source['et_rel']['relas'] if r[0]==at]
    require(rel[1:3]==[4,-4] and rel[3] in child['et_rel']['names'], 'tail object symbol')
    code = bytes.fromhex(source['code'])
    va = c.scan.operand(int(source['start'],16),code,at,0)
    require(code[at-1]==0xe9 and hex(va)==fact['to']==child['start'], 'tail destination')
    reached = bytes.fromhex(child['code'])
    raw = bytes.fromhex(child['object'])
    ref = field['compiled']
    require(sha(reached)==fact['linked_sha256'] and len(reached)==ref['size'], 'tail body')
    require(c.scan.mask(reached,ref['fields'])==raw and sha(raw)==ref['sha256'], 'tail fields')
    require(ref['fields']==[r[0] for r in child['et_rel']['relas']], 'tail object fields')


def dispatch(t,row,link):
    field = body.get(row,0x10)
    detail = body.get(link,0x10)
    table = link['et_rel']['table']
    labels = field['compiled']['arms']
    require(labels==[29,102,64,77] and field['class']=='table', 'dispatch labels')
    require(table['data']==bytes(16).hex() and table['section']==link['et_rel']['relas'][0][3],
            'ET_REL table bytes')
    require(table['relas']==[[i*4,2,off+i*4,link['et_rel']['section']] for i,off in enumerate(labels)],
            'table PC32 labels')
    va = int(detail['to'],16)
    raw = bytes.fromhex(detail['data'])
    require([va+v-int(link['start'],16) for v in struct.unpack('<4i',raw)] == labels, 'PIE switch')
    addr = int(field['to'],16)
    require([addr+v-TX for v in struct.unpack('<4i',t.read(addr,16))] == labels, 'target switch')


def leaf(t,row,link,pred):
    c.verify.check(t,row)
    n = row['bytes']
    start = int(row['start'],16)
    obj = link['et_rel']
    require(row['symbol'] in map(c.refs.plain,obj['names']), 'leaf name')
    require(link['frame']==link['unwind']==obj['frame']==leaf_frame(t.elf.frame(start)), 'leaf CIE or CFA')
    raw = bytes.fromhex(link['object'])
    live = bytes.fromhex(link['code'])
    require(raw.hex()==obj['bytes'] and sha(raw)==row['sha256'], 'leaf object')
    fields = row['fields']
    offsets = [r['offset'] for r in fields]
    require(len(fields)==3 and all(f['compiled']=={'undefined':'_rjem_sdallocx'} for f in fields), 'leaf allocator')
    require(obj['relas']==[[off,9,-4,'_rjem_sdallocx'] for off in offsets], 'allocator GOTPCREL')
    require(len(raw)==len(live)==n and c.scan.mask(live,offsets)==raw, 'leaf caller')
    require(pred==t.read(start,n) and c.scan.mask(pred,offsets)==raw, 'leaf prediction')
    for f in fields:
        off=f['offset']
        require(c.scan.field_name(t,c.scan.operand(start,pred,off,0))==f['to'], 'leaf target')
    return sum(a==b for a,b in zip(raw,pred)), sum(a==b for a,b in zip(live,pred))


def check_bindings(packet,bindings):
    observed = set()
    for row,link in zip(packet['rows'],packet['links'],strict=True):
        code = bytes.fromhex(link['code'])
        start = int(link['start'],16)
        for field,item in zip(row['fields'],link['fields'],strict=True):
            off = field['offset']
            address = hex(c.scan.operand(start,code,off,field['delta']))
            require(item['offset']==off and address==item['operand_target'], 'operand')
            if field['kind']==9 or (field['kind']==4 and item['to']!=address):
                ref = bindings[address]
                n = 8 if field['kind']==9 else 16
                require(ref['section']==('.got' if n==8 else '.plt') and ref['dest']==item['to'] and
                        len(bytes.fromhex(ref['raw']))==n, 'GOT or PLT')
                observed.add(address)
            else:
                require(item['to']==address,'direct binding')
    require(observed==set(bindings),'extraneous GOT/PLT record')


def inspect(t,key,item,placements,old,bindings,quiet=False):
    rows,links = item['rows'],item['links']
    full = key=='vec3'
    require(len(rows)==len(links)==(9 if full else 4),'scope')
    check_bindings(item,bindings)
    total = Counter()
    for i,(row,link) in enumerate(zip(rows,links,strict=True)):
        start = ALL[i]
        obj = link['et_rel']
        require(row['start']==hex(start) and row['harness']==HERE.name+'/'+key and 'body' not in row, 'identity')
        require(link['image_sha256']==links[0]['image_sha256'], 'mixed images')
        require(item['objects'][obj['member'].removesuffix('.o')]==obj['sha256'], 'cache identity')
        missing = [f['offset'] for f in row['fields'] if f['class'] not in c.refs.SAME]
        require(missing==([0x31,0x161] if i==3 and not full else []), 'unexpected dissent')
        if i<4:
            require(row['symbol']==old[i]['symbol'], 'changed role')
            changed = [a['offset'] for a,b in zip(row['fields'],old[i]['fields'],strict=True) if a!=b]
            require(changed==([0x31,0x161] if i==3 and key!='plain2' else []),'lost or changed old reference')
        if i<7:
            expected = c.unwind(t.elf.frame(start))
            require(obj['frame']==link['unwind'], 'object vs live unwind')
            require(len(link['unwind']['sites'])==SITES[i], 'site count')
            if link['unwind']==expected:
                c.object_fields(t,row,link)
                raw,live = c.scan.check_one(t,row,link,old[i] if i<4 else row,placements[start])
            else:
                # A rejected control may append exactly four DW_CFA_nop instructions.
                # Verify and report these before comparing its text. The winning case permits none.
                require(not full and i==2 and link['unwind']==dict(expected,cfa=expected['cfa']+'00000000'),
                        'raw unwind mismatch')
                frame = c.base.frame(t,start)
                require(link['frame']==dict(frame,cfa=sha(bytes.fromhex(link['unwind']['cfa']))),'padding evidence')
                if not quiet:
                    print(key,'control only',hex(start),'4 extra CFA nop bytes')
                checked = dict(link,unwind=expected,frame=frame,et_rel=dict(obj,frame=expected))
                c.object_fields(t,row,checked)
                raw,live = c.scan.check_one(t,row,checked,old[i],placements[start])
        else:
            raw,live = leaf(t,row,link,placements[start])
        if i==4:
            dispatch(t,row,link)
        fields = len(row['fields'])
        total.update(bytes=row['bytes'],fields=fields,matched=fields-len(missing),ET_REL=raw,PIE=live,sites=SITES[i])
        if not quiet:
            print(key,hex(start),'->',link['start'],'object',raw,'PIE',live,
                  'placed',len(placements[start]),'sites',SITES[i],'refs',f'{fields-len(missing)}/{fields}')
    for parent,child,offset in ((0,1,0x4f9),(0,2,0x4c5),(1,3,0x2b),(1,3,0x233)):
        direct(rows[parent],links[parent],links[child],offset)
    require(links[1]['et_rel']['sha256']==links[3]['et_rel']['sha256'], 'pair and block members')
    require(len(links[2]['et_rel']['names'])==9, 'projection aliases')
    left,right = [body.get(links[3],p) for p in (0x31,0x161)]
    require(left['to']==right['to'], 'two block calls')
    require(body.get(rows[3],0x31)['compiled']['size']==EXTENTS[key], 'reached envelope')
    if not full:
        neg = bytes.fromhex(left['rejected_code'])
        require(left['rejected_code']==right['rejected_code'] and len(neg)==EXTENTS[key], 'negative extent')
    else:
        require(len({link['map_member'] for link in links[4:]})==1, 'split variant member')
        for child,(src,offsets) in enumerate(EDGES,4):
            for off in offsets:
                direct(rows[src],links[src],links[child],off)
        require(total['bytes']==4312 and total['fields']==total['matched']==137,'positive scope')
    if not quiet:
        print(key,'envelope',left['to'],EXTENTS[key],dict(total))


def legacy(t,placed,check):
    source = c.read(HERE,'prior')
    if check:
        for file,digest in source['sha256'].items():
            require(sha(Path(file).read_bytes())==digest,'wave6 evidence digest')
    for va,row in zip(ARMS[:2],source['prior'],strict=True):
        previous = bytes.fromhex(row['body'])
        registration = row['row']
        s = registration['source']
        require(registration['start']==va and registration['end']==va+241, 'prior registration')
        require(sha(previous)==s['body_sha256'] and sha(placed[va])==registration['target_body_sha256'],
                'prior or placed hash')
        fields = [r['offset'] for r in row['relocations']]
        require(len(fields)==9 and all(r['width']==4 for r in row['relocations']), 'nine open wave6 operands')
        require(c.scan.mask(placed[va],fields)==previous,'prior unmasked bytes')
        if check:
            code = Path(s['path']).read_bytes()
            require(code[s['offset']:s['offset']+s['length']]==previous,'prior slice')
            v = registration['relocations']
            ref = json.loads(Path(v['path']).read_text())
            for key in v['pointer']:
                ref = ref[key]
            require(ref==row['relocations'],'prior field list')
        original = t.read(va,len(previous))
        print(registration['id'],'prior',sum(a==b for a,b in zip(previous,original)), 'placed',len(placed[va]),
              'cleared',len(fields),'fields')


def controls(t,folder,data,placed,old,bindings):
    count = Counter()
    def reject(label,action):
        try:
            action()
        except (ValueError,AssertionError,KeyError,struct.error):
            count[label]+=1
            return
        raise ValueError('accepted '+label)

    def flip(raw,off):
        b=bytearray.fromhex(raw)
        b[off]^=1
        return b.hex()

    good = data['vec3']
    def run(item,known=placed):
        inspect(t,'vec3',item,known,old,bindings['vec3'],True)

    for i,(row,link) in enumerate(zip(good['rows'],good['links'],strict=True)):
        for f in row['fields']:
            at = f['offset']
            item = deepcopy(good)
            item['links'][i]['code'] = flip(link['code'],at)
            reject('PIE operand',lambda:run(item))
            changed = dict(placed)
            start = int(row['start'],16)
            changed[start] = bytes.fromhex(flip(placed[start].hex(),at))
            reject('prediction operand',lambda:run(good,changed))
        bad = deepcopy(good)
        bad['links'][i]['code'] = flip(link['code'],0)
        reject('opcode',lambda:run(bad))
        bad = deepcopy(good)
        bad['links'][i]['et_rel']['relas'][0][2]-=1
        reject('addend',lambda:run(bad))
        for part in ('cie','cfa','lsda'):
            bad = deepcopy(good)
            raw = link['unwind'][part]
            bad['links'][i]['unwind'][part] = '00' if raw is None else flip(raw,0)
            reject(part,lambda:run(bad))
        for j in range(SITES[i]):
            bad = deepcopy(good)
            bad['links'][i]['et_rel']['frame']['sites'][j][1]+=1
            reject('LSDA site',lambda:run(bad))
    for j in range(4):
        bad = deepcopy(good)
        d = body.get(bad['links'][4],16)
        d['data'] = flip(d['data'],4*j)
        reject('PIE table',lambda:run(bad))
        bad = deepcopy(good)
        bad['links'][4]['et_rel']['table']['relas'][j][2]+=1
        reject('object PC32',lambda:run(bad))
    bad = deepcopy(good)
    bad['links'][5],bad['links'][6] = bad['links'][6],bad['links'][5]
    reject('reversed variants',lambda:run(bad))
    bad = deepcopy(good)
    bad['links'][3] = deepcopy(data['vec2']['links'][3])
    reject('mixed executables',lambda:run(bad))
    bad = deepcopy(good)
    bad['rows'][3]['fields'][0] = data['vec2']['rows'][3]['fields'][0]
    reject('short envelope',lambda:run(bad))
    # Failure controls on the external data, before comparison against hidden bytes.
    v = Outside(t,0xcc)
    compiler = c.read(folder,'compiler')
    proof = c.read(folder,'prediction')
    owner = int(proof['owner'],16)
    lines = v.calls(owner)
    for role in proof['tags']['arms']:
        loc = int(role['counterpart'],16)
        damaged = [r for r in lines if r[0]!=loc]
        reject('missing decoder',lambda:tag_edges(v,owner,damaged,cases(compiler)))
    for j in range(4):
        table = deepcopy(compiler['tx'])
        table['table']['relas'][j][2]+=1
        reject('outside switch search',lambda:jump(v,table))
    diag = c.read(D,'compiler')['diagnostic']
    fmt = one(value for name,value in runtime(v,compiler,cases(compiler))[0].items() if name.endswith('9panic_fmt'))
    reject('wrong location',lambda:diagnostic(v,owner,lines,dict(diag,line=diag['line']+1),fmt))
    reject('wrong GOT',lambda:diagnostic(v,owner,lines,diag,fmt+8))
    require(count['PIE operand']==count['prediction operand']==137 and count['LSDA site']==60,'control coverage')
    print('rejected',sum(count.values()),dict(count))


def main():
    cli=argparse.ArgumentParser(allow_abbrev=False)
    cli.add_argument('folder',nargs='?',type=Path,default=HERE)
    cli.add_argument('--legacy',action='store_true',help='read prior source and comparison directly from wave6')
    cli.add_argument('--positive-only',action='store_true',help='check a separate positive rerun')
    args=cli.parse_args()
    folder=args.folder
    files(HERE/'inputs.sha256')
    t=c.refs.Target()
    require(sha(t.elf.data)==NODE,'node digest')
    print('Linux x86-64 node #115',NODE)
    data, bindings = c.read(folder,'links'), c.read(folder,'bindings')
    require(tuple(data)==(('vec3',) if args.positive_only else EXPERIMENTS), 'matrix')
    require(len({p['links'][0]['image_sha256'] for p in data.values()})==len(data), 'distinct images')
    require(c.read(folder,'records')==data['vec3']['rows'],'single export')
    old = c.read(B,'records')
    placed = prediction(t,folder,data['vec3'])
    for key,item in data.items():
        print(key,item['links'][0]['image_sha256'],len(item['objects']),'members')
        check_logs(folder,key,item)
        inspect(t,key,item,placed,old,bindings[key])
    legacy(t,placed,args.legacy)
    if not args.positive_only:
        controls(t,folder,data,placed,old,bindings)
    print(c.verify.summary(data['vec3']['rows']))


if __name__=='__main__':
    main()
