#!/usr/bin/env python3
"""Run at repo root. Add --native OUT to check a Linux native.sh rebuild."""
from argparse import ArgumentParser
import json
from pathlib import Path

from sections import HERE, digest, encode, require, capture
from trace44 import TARGET, PRIOR, MODEL, inspect
from fixtures import fixtures
from outcomes import check, controls

INPUTS='86f186dfda5c3499950ea5568e07445279fbc14c26a113ead68fc70507c5f25a'
CASES='162b9eac9b088a668421374e258373051dfaf4426ba001e09b6a95352498bb01'
PLACEMENTS='a563534046712e9372d358830ab8f9868250ff4c30d89857ae1edf0a80d02565'
RECORDS='dfdbb11e9e78f8474978aa989842fa0e42bdc80532aeb8c27b0336a552764522'
NATIVE='7429443d92cf04e443cb08f2291aa4d5a84f88f083e0485420f57abbd6051c8c'
LOG=HERE/'logs'
WORK=PRIOR.parent


def source_pins():
    raw=(HERE/'sources.sha256').read_bytes()
    require(digest(raw)==INPUTS,'source index')
    for line in raw.decode().splitlines():
        expected,path=line.split('  ',1)
        require(digest(Path(path).read_bytes())==expected,'input '+path)
    require(digest((HERE/'placements.tsv').read_bytes())==PLACEMENTS,'locations')
    audit=(WORK/'RE-009-i3910-option-audit/native.log').read_text(encoding="utf-8")
    for family in ('Exchange','Rpc','EvmState'):
        require(f'persisted {family} only=default mode=snappy bottom=inherit per-level=omitted'
                in audit,'default '+family)
    lock=Path('src/node115-db/Cargo.lock').read_text(encoding="utf-8")
    checkpoint=Path('src/node115-db/rocksdb-checkpoint/Cargo.lock').read_text(encoding="utf-8")
    require('zstd' not in lock.lower() and 'name = "zstd-sys"\nversion = "2.2.0+zstd.1.6.0"'
            in checkpoint,'dependency boundary')


def native_logs(admitted,work):
    data=(LOG/'native.log').read_bytes()
    require(digest(data)==NATIVE,'native log')
    lines=data.decode().splitlines()
    for name in ('native.sh','fixtures.py','reference.cc','blocks.cc','ffi.rs','cases.txt'):
        require(digest((HERE/name).read_bytes())+'  '+name in lines,'native input '+name)
    archives=[s for s in (WORK/'RE-009-i3910-blocks41/native.log').read_text(encoding="utf-8").splitlines()
              if s.endswith('.a')]
    require(len(archives)==6 and all(s in lines for s in archives),'common archives')
    for version in range(1,8):
        for kind,code in [('compressed',64),('partial-frame',72)]:
            require(lines.count(f'static v{version} {kind} code={code}')==2,'static context')
        if version>=6:
            for size in (23,25):
                require(lines.count(f'size v{version} fcs={size} inner=24 outer-code=20')==2,
                        'inner and outer disagree')
    require(lines.count('direct legacy comparisons 238 size mismatches 4')==2,'direct counts')
    require(lines.count('synthetic cases 314')==2,'native counts')
    require('PASS Rust FFI zstd-sys 10600 accepted=192 rejected=122' in lines,'Rust')
    generated=''.join(' '.join(map(str,t))+'\n'for t in fixtures()).encode()
    require(digest(generated)+'  inputs.txt'in lines,'wire generator')
    for v in (10506,10600):
        name=f'{v}-blocks.log'
        raw=(LOG/name).read_bytes()
        writer=[f'writer tag={tag} prepared={flag} versions=0..5 prefix=8020 magic=28b52ffd'
                for tag in (7,64) for flag in (0,1)]
        summary=f'PASS RocksDB {v} legacy=2304 modern=24 errors-skipped=122'
        require(raw.decode().splitlines()==writer+admitted+[summary],'admitted '+name)
        for expected in (f'zstd {v}',summary,f'{CASES}  {v}.txt',digest(raw)+'  '+name):
            require(expected in lines,'log '+expected)
        if work:
            require((work/name).read_bytes()==raw,'fresh '+name)
            require((work/f'{v}.txt').read_bytes()==(HERE/'cases.txt').read_bytes(),'fresh cases')
    if work:
        require((work/'inputs.txt').read_bytes()==generated,'fresh inputs')
        require(digest(encode(capture(work)))==MODEL,'recompiled sections')
        # Replay semantic lines. A different build location can affect
        # full-object hashes outside the assessed sections.
        new=(work/'native.log').read_text(encoding="utf-8").splitlines()
        keys=('static v','size v','PASS ','direct legacy','synthetic cases','writer ','zstd ',
              'Dict writer','CDict writer')
        require([s for s in lines if s.startswith(keys)]==[s for s in new if s.startswith(keys)],
                'fresh native results')
        print('PASS fresh public-code sections and native results',
              'same complete log',data==(work/'native.log').read_bytes())


def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument('--native',type=Path)
    args=p.parse_args()
    source_pins()
    raw=(HERE/'cases.txt').read_bytes()
    require(digest(raw)==CASES,'fixture digest')
    cases=raw.decode().splitlines()
    accepted,errors,by_version=check(cases)
    controls(cases)
    native_logs(accepted,args.native)
    doc,trace=inspect()
    saved=(HERE/'records.json').read_bytes()
    require(digest(saved)==RECORDS and json.loads(saved)==doc,'target replay')
    require(trace==(LOG/'branches.log').read_bytes(),'branch trace')
    stats=doc['graph']['stats']
    require(len(doc['code'])==122 and len(doc['overlap'])==16 and
            len(doc['transfers'])==368 and len(doc['indirect'])==6,'graph count')
    require(sum(r['bodies']for u,r in doc['graph']['units'].items() if u.startswith('zstd_v'))==113,
            'legacy code')
    print('PASS Linux x86-64 #115',TARGET,'static only')
    print('PASS zstd43 ingress, 122 selected FDEs (16 overlap), 368 direct transfers, 6 indirect sites')
    print('PASS 113 legacy functions and 5 header/size functions',stats)
    print('PASS 4 rejected graph/branch controls',doc['rejected'])
    print('PASS v07 Huffman decision',doc['huffman'])
    print('PASS synthetic frames 314, accepted 192',by_version,'codec errors 122',errors)
    print('PASS 9 rejected fixture mutations, direct legacy comparisons 238, 4 length rejections per codec')
    print('PASS both codecs 2304 admitted serialized legacy reads + 24 modern roundtrips each')
    print('PASS Rust checkpoint zstd-sys FFI log, 192 successes and 122 expected errors')
    print('PASS records',RECORDS)


if __name__=='__main__':
    main()
