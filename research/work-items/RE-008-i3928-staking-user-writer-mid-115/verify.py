"""Investigate #115 mid-VA user writer. Deliberately withhold match credit."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import tempfile
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
def load(name, packet):
    s=importlib.util.spec_from_file_location(name,HERE.parent/packet/'verify.py')
    m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
base=load('writer_base','RE-008-node115-staking-identity-batch-1')
old=load('writer_build','RE-008-i3928-staking-user-times')
old.HERE=HERE
START,END=0x3c38c90,0x3c38dea
CALLS={'write_map_len':0x3d4f6d0,'write_array_len':0x3d50270,'write_str':0x41c6110,
       'write_uint':0x3d517e0,'serialize_newtype_struct':0x41a0380}
require=base.require

def verify(rebuild=False,write=False):
    node=base.Node()
    require(node.fdes({START})=={START:END-START},'complete target FDE')
    target=node.read(START,END-START)
    metadata=HERE/'records.json'
    if rebuild:
        with tempfile.TemporaryDirectory() as td:
            body,rels=old.build(Path(td)/'a')['user']
            body2,rels2=old.build(Path(td)/'b')['user']
            require((body,rels)==(body2,rels2),'repeated clean rebuild')
            negative,neg_rels=old.build(Path(td)/'negative',True)['user']
            require(any(r.get('literal')=='L' for r in neg_rels),'compiled literal variant')
            print('Compiled counterexample changes l to L:',base.digest(negative))
    else:
        body=(HERE/'candidate.bin').read_bytes()
        rels=json.loads(metadata.read_text())['relocations']
    result=base.compare(body,target,rels)
    require(result['relocation_qualified'],'unexpected non-relocation drift')
    mappings={};bindings=[];helpers=[]
    known= json.loads((HERE.parent/'RE-008-i3928-staking-user-times/records.json').read_text())['records'][1]['relocations']
    for r in rels:
        off=r['offset']; dest=START+off+4+struct.unpack_from('<i',target,off)[0]
        require(body[off:off+4]==bytes(4),'unplaced compiler operand')
        require(mappings.setdefault(r['symbol'],dest)==dest,'one symbol destination')
        if r['kind']==2:
            lit=r['literal'].encode();require(node.read(dest,len(lit))==lit,'literal equality')
            bindings.append(dict(offset=off,destination=dest,literal=r['literal']))
        else:
            role,=[k for k in CALLS if k+'17h' in r['symbol']]
            require(dest==CALLS[role],'observed call target')
            bindings.append(dict(offset=off,destination=dest,role=role))
            prior,=[x for x in known if x['offset']==off]
            helpers.append((role,prior['destination'],dest))
    require(len(set(mappings.values()))==len(mappings),'one-to-one mapping')
    extents=node.fdes({a for _,a,b in helpers}|{b for _,a,b in helpers})
    helper_records=[]
    for role,low,mid in sorted(set(helpers)):
        a=node.read(low,extents[low]);b=node.read(mid,extents[mid])
        helper_records.append(dict(role=role,reference_start=low,target_start=mid,
            reference_length=len(a),target_length=len(b),reference_sha256=base.digest(a),
            target_sha256=base.digest(b),raw_equal=a==b))
    require(any(not r['raw_equal'] for r in helper_records),'helper divergence must remain explicit')
    for i in range(len(target)):
        bad=bytearray(target);bad[i]^=1
        masked={j for r in rels for j in range(r['offset'],r['offset']+4)}
        if i not in masked:
            require(not base.compare(body,bytes(bad),rels)['relocation_qualified'],'nonreloc corruption')
    report=dict(target_sha256=base.TARGET,start=START,end=END,
        source_sha256=base.digest((HERE/'src/lib.rs').read_bytes()),flags=old.FLAGS,
        source_body_sha256=base.digest(body),target_body_sha256=base.digest(target),
        relocations=rels,bindings=bindings,comparison=result,helpers=helper_records,
        accepted_match=False,reason='Writer monomorphization and callee equivalence unresolved; no registry credit')
    print(json.dumps(report,indent=2, sort_keys=True))
    if write:
        (HERE/'candidate.bin').write_bytes(body)
        metadata.write_text(json.dumps(report,indent=2, sort_keys=True)+'\n')
    require((HERE/'candidate.bin').read_bytes()==body and json.loads(metadata.read_text())==report,'saved evidence')
    print('PASS: static observations reproducible; matched FDE credit = 0')
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--rebuild',action='store_true');p.add_argument('--write',action='store_true')
    a=p.parse_args();verify(a.rebuild or a.write,a.write)
