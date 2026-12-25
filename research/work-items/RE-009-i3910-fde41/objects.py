"""Re-extract the raw Rust sections before any linked image or classifier is opened."""
from pathlib import Path
import sys
import re

from redact import (ROOTS,FOUR,LIST,FMT,FMT2,DROP,SHELL,TRY,ERROR,SMALL,DEBUG,
                    HERE,canon,check,inputs,sha,one)
sys.path.insert(0,'tools')
import unwind_compare_115 as u

ROLES={FOUR:'files',LIST:'list',FMT:'format',FMT2:'format',DEBUG:'error',DROP:'drop',
       SHELL:'shell',TRY:'integer',ERROR:'fmt_error'}
ROLES.update({p:('debug' if i in (1,4,6) else 'display') for i,p in enumerate(SMALL)})
TAGS=['shell','integer','fmt_error']


def encode(obj):
    if isinstance(obj,bytes):
        return obj.hex()
    if isinstance(obj,dict):
        return {k:encode(v) for k,v in obj.items()}
    return obj


def function(o,idx,at,n,name):
    frame=o.frame(idx,at)
    check(frame and frame['range']==n,"object CFI")
    fields=[dict(offset=k-at,kind=kind,addend=add,symbol=o.symbol(sym))
            for k,(kind,sym,add) in sorted(o.relocations(idx).items()) if at<=k<at+n]
    return dict(symbol=name,raw=o.section(idx)[at:at+n].hex(),frame=encode(frame),fields=fields)


def extract(folder):
    objects=[u.Object(p.read_bytes()) for p in sorted(Path(folder).glob('probe.probe.*.rcgu.o'))]
    check(len(objects)==8,"post-ThinLTO object count")
    tagged=[]
    for o in objects:
        for k,(_,kind,idx,at,n) in enumerate(o.syms):
            if n==48 and kind==1 and '5probe4TAGS' in o.symbol(k):
                tagged.append(o.section(idx)[at:at+n])
    data=one(tagged,"independent TypeId witness")
    tags={data[i*16:i*16+16].hex():k for i,k in enumerate(TAGS)}
    check(len(tags)==3,"nominal labels")
    roles={}
    for o in objects:
        for names,idx,at,n in o.functions():
            name=names[0]
            role=None
            for pattern,key in (('probe..Options','files'),('5probe4list','list'),
                              ('5probe5debug','debug'),('5probe7display','display'),
                              ('5probe5error','error'),('anyhow9__private10format_err','format')):
                if pattern in name:
                    role=key
            if 'drop_in_place' in name and 'vec..Vec' in name and 'alloc..sync..Arc' in name:
                role='drop'
            if '5error15object_downcast' in name:
                kind,sym,add=o.relocations(idx)[at+8]
                _,_,r,v,_=o.syms[sym]
                check((kind,add)==(2,-4),"constant pool fixup")
                v=o.section(r)[v:v+16].hex()
                role=tags.get(v)
            if role is None:
                continue
            check(role not in roles,"duplicate compiled role")
            row=function(o,idx,at,n,name)
            if role in TAGS:
                row['type_id']=v
            roles[role]=row
    check(set(roles)==set(ROLES.values()),"missing retained function")
    return roles


def validate(records,profile):
    c=inputs()
    check(set(records)==set(ROLES.values()),"extra compiled role")
    for pc,key in ROLES.items():
        r=records[key]
        code=bytes.fromhex(r['raw'])
        if key=='drop' and profile=='file':
            check(len(code)==243 and len(r['fields'])==6 and
                  [f['offset']for f in r['fields'] if 'drop_slow' in f['symbol']]==[96,231],
                  "missing direct-call control")
            continue
        check(code==c[pc]['raw'],"compiler bytes "+hex(pc))
        check([[f[k]for k in ('offset','kind','addend')]for f in r['fields']]==c[pc]['fields'],
              "compiler relocation triples")
    check('Formatter3pad' in records['display']['fields'][0]['symbol'] and
          'Debug3fmt' in records['debug']['fields'][0]['symbol'] and
          '9DebugList5entry' in records['list']['fields'][2]['symbol'] and
          '12format_inner' in records['format']['fields'][0]['symbol'],
          "formatting roles")
    check([f['symbol']for f in records['files']['fields']]==['close']*4,"close fields")
    check('QuoteError' not in records['integer']['symbol'] and
          len(set(records[role]['type_id'] for role in TAGS))==3,"TypeId roles")


def compare(portable,fresh):
    # File names and symbol hashes can depend on the build folder. The instruction
    # bytes, metadata, relocation triples, constant values and roles cannot.
    def trim(pack):
        return {key:dict(row,symbol=re.sub(r'17h[0-9a-f]{16}E.*','',row['symbol']),
                         fields=[[f['offset'],f['kind'],f['addend']]for f in row['fields']])
                for key,row in pack.items()}
    check(canon(trim(portable))==canon(trim(fresh)),"fresh object mismatch")


if __name__=='__main__':
    import json
    folder,profile=sys.argv[1:3]
    rows=extract(folder)
    validate(rows,profile)
    if len(sys.argv)>3:
        compare(json.loads((HERE/(profile+'-objects.json')).read_bytes()),rows)
        print("PASS fresh post-ThinLTO",profile)
    else:
        sys.stdout.buffer.write(canon(rows))
