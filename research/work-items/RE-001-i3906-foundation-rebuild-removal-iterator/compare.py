"""Complete-section comparison of a map parent and its actual iterator child. MIT."""
import hashlib
import json
from pathlib import Path
import runpy
import struct
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from bole_rate115 import load_image, SHA256
B = runpy.run_path(str(ROOT / 'research/work-items/RE-001-node115-foundation-map-call-bindings/verify.py'))['Build']

def sha(data): return hashlib.sha256(data).hexdigest()
def compare(code, fields, target):
    result = {'source_bytes':len(code), 'target_bytes':len(target),
              'source_sha256':sha(code), 'target_sha256':sha(target)}
    if len(code) != len(target):
        return result | {'result':'extent-mismatch'}
    mask = set()
    for f in fields:
        if not (f['kind'] in (2,4,9) and f['addend'] == -4):
            raise AssertionError()
        if not (0 <= f['offset'] <= len(code)-4):
            raise AssertionError()
        mask.update(range(f['offset'],f['offset']+4))
    differences = [i for i,(a,b) in enumerate(zip(code,target)) if a != b]
    outside = [i for i in differences if i not in mask]
    return result | {'result':'match' if not outside else 'instruction-mismatch',
        'raw_equal_bytes':len(code)-len(differences), 'raw_difference_offsets':differences,
        'non_relocation_difference_offsets':outside, 'relocation_bytes':len(mask)}

def extract(directory):
    objects = {}
    for path in sorted(directory.glob('rmprobe.rmprobe.*rcgu.o')):
        raw=path.read_bytes()
        b = B(raw)
        b.packet_object_sha256=sha(raw)
        for symbol in b.functions:
            if not (symbol not in objects):
                raise AssertionError(symbol)
            objects[symbol] = b
    root, = [s for s in objects if s.startswith('_ZN12node115_base6l1_map18L1Map') and '6remove17h' in s]
    def get(symbol):
        b = objects[symbol]
        body, fields = b.functions[symbol]
        section, off = [(sec,off) for name,sec,off in b.symbols if name==symbol][0]
        if not (off == 0 and body == b.data[section]):
            raise AssertionError()
        rels = [dict(offset=p,kind=k,addend=a,symbol=s) for p,k,a,(s,_,_) in b.operands(section)]
        if not (fields == [{k:r[k] for k in ('offset','kind','addend')} for r in rels]):
            raise AssertionError()
        locations=[]
        if '10dying_next' in symbol:
            for p,k,a,(name,sec,value) in b.operands(section):
                if k != 2: continue
                raw=b.data[sec][value:value+24]
                n,line,col=struct.unpack_from('<QII',raw,8)
                (off,kind,addend,(label,pathsec,pathoff)),=list(b.operands(sec))
                if not ((off,kind)==(value,1)):
                    raise AssertionError()
                pathoff += addend
                if not (0 <= pathoff <= len(b.data[pathsec])-n):
                    raise AssertionError()
                path=b.data[pathsec][pathoff:pathoff+n].decode()
                if not (path.startswith('/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/')):
                    raise AssertionError()
                locations.append(dict(offset=p,path=path.split('/library/',1)[1],line=line,column=col))
        return dict(symbol=symbol,code=body.hex(),relocations=rels,source_locations=locations,object_sha256=b.packet_object_sha256)
    parent = get(root)
    children = [r['symbol'].removeprefix('.text.') for r in parent['relocations'] if '10dying_next' in r['symbol']]
    if not (len(children) <= 1):
        raise AssertionError()
    result={'parent':parent} | ({'iterator':get(children[0])} if children else {})
    for role,marker in [('tree','6remove17h'),('search','16binary_search_by'),('collect','9from_iter'),('wrap','9wrap_copy')]:
        matches=[r['symbol'].removeprefix('.text.') for r in parent['relocations'] if marker in r['symbol']]
        if len(matches)==1 and matches[0] in objects: result[role]=get(matches[0])
    return result

def report(directory):
    im = load_image()
    rows = {}
    for variant in sorted(p for p in directory.iterdir() if p.is_dir()):
        if not list(variant.glob('rmprobe.rmprobe.*rcgu.o')): continue
        source = extract(variant)
        row = {}
        for role, addr in [('parent',0x4ddd300),('iterator',0x51db960),('tree',0x51d6730),('search',0x57f47c0),('collect',0x5b86cf0),('wrap',0x580cf10)]:
            if role not in source: continue
            a,z = im.exact_fde(addr)
            target = im.blob[im.offset(a):im.offset(a)+z-a]
            record = source[role]
            row[role] = record | {'target_start':a,'target_end':z,
                'comparison':compare(bytes.fromhex(record['code']),record['relocations'],target)}
            if row[role]['comparison']['result']=='match':
                edges=[]
                for r in record['relocations']:
                    p=r['offset']; dest=a+p+4+struct.unpack_from('<i',target,p)[0]
                    e=r | {'destination':dest}
                    if r['kind']==9:
                        e['relocated_destination']=im.relative().get(dest)
                    if r['kind']==2 and role=='iterator':
                        e['location']=list(im.location(dest,im.relative()))
                    edges.append(e)
                row[role]['target_edges']=edges
        for role in ('tree','search','collect','wrap'):
            if role in row: row[role].pop('code')
        rows[variant.name]=row
    return {'target_sha256':SHA256,'builds':rows}

if __name__=='__main__':
    result=report(Path(sys.argv[1]))
    Path(sys.argv[2]).write_text(json.dumps(result,indent=2)+'\n')
    for name,row in result['builds'].items():
        print(name,[(k,v['comparison']['source_bytes'],v['comparison']['result'],len(v['comparison'].get('non_relocation_difference_offsets',[]))) for k,v in row.items()])
