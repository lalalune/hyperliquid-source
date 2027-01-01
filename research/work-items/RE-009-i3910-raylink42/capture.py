"""Extract the independent object controls. No target image is opened."""
from model import (P, BOUND, MAP, uc, Path, require, sha, roots, object_model,
                   check_file, field, dump, only, struct)
import argparse


def functions(paths):
    for path in sorted(paths):
        o = uc.Object(path.read_bytes())
        for names,s,i,n in o.functions():
            for name in names:
                if name.startswith(('visit_0x','map_','row')):
                    require(i==0 and len(o.section(s))==n, 'STT_FUNC extent '+name)
                    yield name,o,s,o.section(s)


def relocations(o,s):
    return [dict(offset=k, width=4, kind=kind, addend=add)
            for k,(kind,j,add) in sorted(o.relocations(s).items())]


def extract(folder):
    codes = roots()
    results = {}
    for mode in ('normal','swapped'):
        rows = {}
        for name,o,s,b in functions([folder/(mode+'.o')]):
            a = int(name[6:],16)
            rel = relocations(o,s)
            model = codes[a]
            same = b.hex()==model['body'] and rel==[field(r) for r in model['fields']]
            require(same==(mode=='normal'), 'receiver permutation '+name)
            item = dict(n=len(b),sha256=sha(b))
            if same:
                descriptors = []
                for k,(kind,j,add) in sorted(o.relocations(s).items()):
                    if kind==2:
                        d = o.syms[j][2]
                        require(len(o.section(d))==40 and sorted(o.relocations(d))==[24,32],
                                'independent descriptor structure')
                        n,align = struct.unpack_from('<QQ',o.section(d),8)
                        require(n and align==1 and add==-4, 'opaque byte-array payload')
                        descriptors.append([k,d,n])
                    else:
                        require(kind==4 and ('drop_in_place' in o.symbol(j) or
                                             o.symbol(j)=='_Unwind_Resume'), 'receiver role')
                ids = [d for k,d,n in descriptors]
                require(ids == list(range(ids[0],ids[0]+2*len(ids),2)), 'nonconsecutive sections')
                item['descriptors'] = descriptors
            rows[a]=item
        require(set(rows)==set(BOUND), 'receiver coverage')
        results[mode]={hex(a):rows[a] for a in BOUND}
        print(mode,len(rows),'receivers',sum(r['n'] for r in rows.values()),'bytes',
              'all match' if mode=='normal' else 'all rejected')
    by_id = {j:a for a,j in MAP.items()}
    links = {}
    for name,o,s,b in functions(sorted((folder/'maps').glob('*.o'))):
        if not name.startswith('map_') or int(name[4:]) not in by_id:
            continue
        a = by_id[int(name[4:])]
        m = codes[a]
        require(b.hex()==m['body'] and relocations(o,s)==[field(r) for r in m['fields']],
                'fresh ThinLTO map '+name)
        keys = {'step':'9tree_next','group':'5group','grow_one':'8grow_one','malloc':'malloc',
                'sdallocx':'sdallocx','handle_error':'12handle_error','resume':'_Unwind_Resume'}
        descriptions = []
        for f in m['fields']:
            kind,j,add = o.relocations(s)[f['offset']]
            if kind==2:
                d = o.syms[j][2]
                require(list(struct.unpack_from('<QQ',o.section(d),8))==f['leaf'][1:],
                        'map object widths')
                descriptions.append([f['offset'],f['leaf'][1:]])
            else:
                require(keys[f['role']] in o.symbol(j), 'map identity')
        links[a]=dict(name=name,compiler=sha(b),descriptors=descriptions)
    require(set(links)==set(MAP), 'map coverage')
    results['maps']={hex(a):links[a] for a in MAP}
    print('ThinLTO',len(links),'maps, typed symbols and layout checked')
    for mode in ('steps','retained'):
        items = {}
        for name,o,s,b in functions([folder/(mode+'.o')]):
            a = by_id[int(name[3:])]
            rel = relocations(o,s)
            require([f['kind'] for f in rel]==[2,9,2,9], 'step exception fields')
            items[a] = object_model(b,rel)
        require(set(items)==set(MAP), 'step control coverage')
        results[mode]={hex(a):items[a] for a in MAP}
        print(mode, [len(items[a]['body'])//2 for a in MAP])
    return results


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('folder',type=Path)
    parser.add_argument('--save',action='store_true')
    args = parser.parse_args()
    check_file('compiler.json',dump(extract(args.folder)),args.save)
