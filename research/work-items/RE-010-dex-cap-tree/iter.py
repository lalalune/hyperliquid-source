"""RE-010 #3920. A separate CGU layout for both cap update iterators."""
from tree import (BINARY_PATH, ELFFile, EXPECTED_BINARY_SHA256, HERE, ROOT, STARTS,
                  bp, digest, eh_frame_records, io, joint, json, relas, require,
                  read, sources, struct, sys, tempfile, trace, Path)

MATCH = """match &updates {
        map::L1Map::Small(rows) => map::Iter::Small(rows.iter()),
        map::L1Map::Large(tree) => map::Iter::Large(tree.iter()),
    }.into_iter()"""


def run(cache):
    data = BINARY_PATH.read_bytes()
    require(digest(data) == EXPECTED_BINARY_SHA256, 'node #115')
    node = ELFFile(io.BytesIO(data))
    frames = {r['start']:r for r in eh_frame_records(data)[1]}
    relative = {off:add for off,info,add in struct.iter_unpack('<QQq',
                node.get_section_by_name('.rela.dyn').data()) if info == 8}
    previous = json.loads((HERE/'tree.json').read_bytes())
    print(EXPECTED_BINARY_SHA256)
    results = []
    for explicit in (False,True,True):
        with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
            out = Path(tmp)
            hashes = sources(out)
            src = out/'caps.rs'
            if explicit:
                before = 'updates.iter().into_iter()'
                require(src.read_text().count(before)==1,'borrow expression')
                src.write_text(src.read_text().replace(before,MATCH))
            functions = joint.compile_units(out,cache/'release/deps',3)
            (obj,body), = next(v for k,v in functions.items() if k.startswith('_ZN4caps5apply17h'))
            raw = body.data()
            refs = relas(obj,body)
            require(len(raw)==834 and len(refs)==15,'cap caller')
            fields = [dict(offset=o,kind=k,addend=a,width=4) for o,k,a,s,t in refs]
            if not explicit:
                masks = {n for o,*_ in refs for n in range(o,o+4)}
                control = {}
                for va in STARTS:
                    target = read(node,va,len(raw),'.text')
                    require(not bp.compare(raw,target,fields)['relocation_qualified'],'method control')
                    diff = [[n,x,y] for n,(x,y) in enumerate(zip(raw,target)) if n not in masks and x!=y]
                    require(len(diff)==7, 'register allocation control')
                    control[hex(va)] = dict(source=digest(raw), differences=diff)
                    print('method',hex(va),diff)
                continue
            groups = []
            for i,va in enumerate(STARTS):
                g = trace(node,frames,relative,functions,i,False,iterator=True)
                base = previous['groups'][i]
                require(digest(raw)==base['matches'][hex(va)]['source'],'caller hash')
                for symbol,slot in g['got'].items():
                    require(slot == base['got'][symbol][0]
                            and relative[int(slot,16)]==int(base['got'][symbol][1],16),'GOT')
                groups.append(g)
            results.append(dict(inputs=hashes+[digest(src.read_bytes())], groups=groups))
    first,second = results
    require(first==second,'repeat')
    for g in first['groups']:
        for kind in ('matches','gaps'):
            for va,row in g[kind].items():
                print(kind, va, row['length'], row['frame']['end']-row['frame']['start'],
                      row['raw_equal'],len(row['edges']) if 'edges' in row else '-')
    return json.dumps(dict(node115=EXPECTED_BINARY_SHA256,method=control,**first),sort_keys=True)+'\n'


if __name__ == '__main__':
    result = run(Path(sys.argv[1]).resolve())
    path = HERE/'iter.json'
    if sys.argv[2:] == ['--write']:
        path.write_text(result)
    require(result==path.read_text(),'iterator trace replay')
    print('PASS two explicit builds and negative method control')
