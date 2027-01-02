"""Verify #115 dictionary selection, compiler records and complete synthetic tables."""
from argparse import ArgumentParser
from pathlib import Path
import json
from trace_zd44 import G,H,require,digest,trace,encode
from fixture_zd44 import D,codec,tables
import trace44 as meta

SOURCE='d8cddc3d752107c58e2109eb3d05b3b2555b53f761e3a19ad8d9f2c79c738a52'
REPEAT='506caae673e937eda94c14236c98451573b0725f8b6ff094cd25a94a8a9c1291'
BASE='c295616751a1ad74f1c2441cd8f9eb0902e19035'


def check_inputs(native):
    harness=(G/'native-inputs.sha256').read_bytes()
    require(digest(harness)=='3b43359d1aa8553d4dcd341d5fb2dc40f1aabd4fff995da72fbe95bd2d884511','native input pins')
    for row in harness.decode().splitlines():
        expected,name=row.split('  ')
        require(digest((G/name).read_bytes())==expected,'native input '+name)
    index=(G/'inputs.sha256').read_bytes()
    require(digest(index)==SOURCE,'input list')
    sources=index.decode().splitlines()
    for pair in sources:
        want,filename=pair.split('  ')
        require(digest(Path(filename).read_bytes())==want,filename)
    previous=(H.parent/'RE-009-i3910-option-audit/native.log').read_text().splitlines()
    for family in ('Exchange','Rpc','EvmState'):
        require(f'persisted {family} only=default mode=snappy bottom=inherit per-level=omitted wal=off stats=false'
                in previous,'options '+family)
    log=(G/'rebuild.log').read_bytes()
    require(digest(log)==REPEAT,'native results')
    lines=log.decode().splitlines()
    outputs={k:v for v,k in [line.split('  ') for line in lines[4:18]]}
    require(len(outputs)==14 and sorted('equal '+k for k in outputs)==sorted(lines[18:]),'second run')
    for name,sha in outputs.items():
        require(digest((G/name).read_bytes())==sha,'evidence '+name)
        if native:
            require((G/name).read_bytes()==(native/name).read_bytes(),'fresh replay '+name)
    shared=(D/'reference.cc').read_bytes().split(b'static void negatives',1)[0]
    require(digest(shared)=='98096d9abdcc35ebfff6fc32651b074c51409ba8f72f5c907758ed65d98170ad','shared probe')
    dependencies=(D/'logs/native.log').read_text().splitlines()
    links=(G/'native.log').read_text().splitlines()[1:7]
    require(all(x in dependencies for x in links[:5]) and
            links[5]=='0d8f5a6157ff2460f72c9b77e32e045ed1738f12fc5d60833e528d303fe8b40c  libzstd.a'
            and links[5] in (G/'codec.log').read_text().splitlines(),'pinned archives')
    fallback=(G/'fallback.log').read_text().splitlines()
    require(len(fallback)==28,'fallback log shape')
    for tag in (7,64):
        for cap,selector in [(0,'1 0 0 0 0'),(64,'0 64 0 1 70'),(512,'1 512 1 0 72')]:
            require(f'fallback {tag} {selector} 0 1 0' in fallback and
                    f'absent {tag} {cap} 132 565' in fallback,'empty dictionary path')
        for cache in (0,1):
            require(fallback.count(f'read 5 {tag} 0 {cache} 0:0:0 0:0:0 0:0:0')==3,'absent cache')
    return len(sources),outputs


def main():
    args=ArgumentParser(description=__doc__, allow_abbrev=False)
    args.add_argument('--record',action='store_true',help='update only this packet’s records.json')
    args.add_argument('--native',type=Path,help='Linux output from linux.sh')
    opts=args.parse_args()
    count,outputs=check_inputs(opts.native)
    if opts.native: print('PASS',len(outputs),'fresh native outputs byte-for-byte')
    print('PASS',count,'input hashes and two runs of',len(outputs),'native outputs')
    print('PASS 6 dictionary-free writer controls and 5 native source hashes')
    prior=meta.inspect()
    require(json.loads(encode(prior))==json.loads((D/'records.json').read_bytes())['static'],
            'prior table and decoder edges')
    upstream=json.loads((H/'records.json').read_bytes())
    static=trace()
    overlap=dict(bodies=sorted(static['bodies'].keys()&(prior['bodies'].keys()|upstream['bodies'].keys())),
                 calls=sorted(static['edges'].keys()&(prior['direct'].keys()|upstream['calls'].keys())))
    print('PASS #115 Linux x86-64 static ELF',static['target'])
    print('PASS dictionary metadata and reader replay',digest((D/'records.json').read_bytes()))
    print('PASS',len(static['bodies']),'FDEs',sum(v['size'] for v in static['bodies'].values()),'bytes',
          len(static['edges']),'direct edges',len(static['instructions']),'instructions')
    print('Shared with dicttable44 or zstd43',len(overlap['bodies']),'FDEs',len(overlap['calls']),'calls')
    z=static['fresh']
    print('PASS',z['sections'],'fresh Zstd sections',z['bytes'],'bytes',sum(z['rela'].values()),'fixups',
          'and one-bit controls')
    c=codec()
    print('PASS',sum(c['outcomes'].values()),'bounded codec cases by error code',dict(sorted(c['outcomes'].items())))
    s=tables()
    print('PASS',len(s['tables']),'synthetic SSTs',s['bytes'],'bytes',s['blocks'],'frames and index entries')
    print('PASS',sum(s['controls'].values()),'resealed dictionary controls',dict(s['controls']))
    print('PASS changed frame ID rejected before and after recomputing its trailer')
    raw=encode(dict(base=BASE,target=static['target'],inputs=SOURCE,repeat=REPEAT,outputs=outputs,
                    overlap=overlap,static=static,codec=c,files=s))
    saved=G/'records.json'
    if opts.record: saved.write_bytes(raw)
    require(saved.read_bytes()==raw,'record drift')
    print('PASS records.json',digest(raw))


if __name__=='__main__':
    main()
