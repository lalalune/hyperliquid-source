"""RE-005 #3912. Check error constructors and panic locations in four JSON visitors."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
TAGS = HERE.parent/'RE-005-action-json-tags-2416260'
COPY = HERE.parent/'RE-002-node115-json-reader-error-copies-link'
sys.path.insert(0,str(TAGS))
from tags import GROUPS, PEERS, ROWS, compare, digest, encode, link, original, require, rust, scope

UNIT = 0x1e3e7c0
ERRORS = (0x1d75420,0x1d77b20)


def extract(directory, inputs):
    functions = {}
    for p in sorted((directory/rust.TRIPLE/'release/deps').glob('direct-*.o')):
        if p.read_bytes()[:4]!=b'\x7fELF':
            continue
        for name,b,refs in rust.read_object(p)[0]:
            if any(s in name for s in ('10peek_error','5error17','12unit_variant','12variant_seed',
                                        *('..'+ty+'$GT$11deserialize' for ty,_ in GROUPS.values()))):
                functions.setdefault(name,[]).append((p,b,refs))

    def definition(s,source):
        (p,b,refs), = functions[s]
        require(scope(p)[s]==scope(source)[s]=={1},'symbol binding')
        return p,b,refs

    def calls(refs,part):
        return [(f['offset'],v) for f,(k,v) in refs if k=='symbol' and part in v and
                f==dict(offset=f['offset'],width=4,kind=4,addend=-4)]

    groups = {}
    for h,(ty,_) in GROUPS.items():
        group = inputs['groups'][str(h)]
        (name,p,b,refs), = [(s,p,b,fs) for s,rows in functions.items() for p,b,fs in rows
                             if '..'+ty+'$GT$11deserialize' in s and '.direct.' in p.name
                             and b==original(ROWS[h])]
        require([f for f,_ in refs]==group['parent']['fields'], 'parent')
        (first,peek), = calls(refs,'10peek_error')
        (second,error), = calls(refs,'$5error17')
        units = calls(refs,'12unit_variant')
        symbol, = {s for _,s in units}
        path,code,fields = definition(symbol,p)
        require(calls(fields,'10peek_error')==[(99,peek)] and calls(fields,'$5error17')==[(227,error)],
                'unit_variant symbol disagreement')
        print(hex(h),digest(p.read_bytes()),name,digest(path.read_bytes()),symbol)
        negative = []
        for s in (peek,error):
            source,body,_ = definition(s,p)
            print('direct',digest(source.read_bytes()),s,len(body),digest(body))
            negative.append([rust.short(s),len(body),digest(body)])
        seeds = []
        for off,s in calls(refs,'12variant_seed'):
            source,body,fields2 = definition(s,p)
            prior = group[str(off)]
            require(body.hex()==prior['code'] and [f for f,_ in fields2]==prior['fields'], 'seed drift')
            (o,callee), = calls(fields2,'10peek_error')
            require(callee==peek and scope(source)[callee]=={1},'different reader')
            print('seed',off,digest(source.read_bytes()),s,o)
            seeds.append([off,o])
        require([off for off,_ in seeds]==[128,219], 'seed count')
        groups[h] = dict(unit=[o for o,_ in units], code=code.hex(), fields=[f for f,_ in fields],
                         calls=[first,second], seeds=seeds, negative=negative)
    return dict(target_sha256=rust.SHA,groups=groups)


def run(inputs,objects):
    im = rust.Image(rust.NODE.read_bytes())
    copy = json.loads((COPY/'linked-comparison.json').read_bytes())
    code = (COPY/'linked-code.bin').read_bytes()
    source = (COPY/'source-code.bin').read_bytes()
    require(digest(code)==copy['linked_sha256'] and digest(source)==copy['source_sha256'],'RE-002 archives')
    prior = json.loads((TAGS/'comparison.json').read_bytes())
    peers = json.loads((PEERS/'comparison.json').read_bytes())
    placed = (PEERS/'placed.bin').read_bytes()
    for packet in (inputs,objects,copy,prior,peers):
        require(packet['target_sha256']==rust.SHA,'target')
    records = []
    for a in GROUPS:
        g = objects['groups'][str(a)]
        data = inputs['groups'][str(a)]
        p = prior['predictions'][str(a)]
        r = p['diagnostic']
        old, = [row for row in peers['records'] if row['start']==a]
        off = old['source_offset']
        before = placed[off:off+im.ends[a]-a]
        require(digest(before)==old['source_body_sha256']==r['prior_sha256'], 'peer code')
        resolved = {int(k):v for k,v in r['resolved'].items()}
        body,record = link(im,a,before,old['relocations'],resolved)
        require(digest(body)==r['source_body_sha256'] and record['relocations']==r['relocations'],'tag input')
        unit, = {old['resolved'][str(o)] for o in g['unit']}
        unit_code = bytes.fromhex(g['code'])
        hits = [h for h,e in sorted(im.ends.items()) if 0x1400000<=h<0x2624460 and e-h==len(unit_code)
                and compare(unit_code,im.body(h),g['fields'])['relocation_qualified']]
        require(unit==UNIT and unit in hits and len(hits)==5, 'unit witness')
        seeds = [(resolved[k],o) for k,o in g['seeds']]
        peek, = {im.operand(h,o) for h,o in seeds}
        require(im.operand(unit,99)==peek,'peek disagreement')
        error = im.operand(unit,227)
        require((peek,error)==ERRORS,'constructors')
        for addr,(name,n,sha) in zip((peek,error),g['negative'],strict=True):
            c, = [x for x in copy['records'] if x['start']==addr]
            b = im.body(addr)
            require(rust.short(c['source_symbol'])==name and n==207 and n!=len(b)
                    and c['end']==im.ends[addr] and c['sha256']==digest(b)
                    and code[c['offset']:c['offset']+len(b)]==b, 'RE-002 constructor')
            src = source[c['source_offset']:c['source_offset']+len(b)]
            require(digest(src)==c['source_sha256'],'RE-002 source')
        # Use only the previously bound tag reader to select the local constant area.
        bases = []
        for role,h in [('visitor',p['visitor'][1])] if 'visitor' in p else [('128',resolved[128]),('219',resolved[219])]:
            pos,words = data[role]['strings']
            base = im.operand(h,pos)
            for i,v in enumerate(words):
                slot = base+16*i
                text = bytes.fromhex(v)
                require(im.at(slot+8,8)==struct.pack('<Q',len(text)) and
                        im.at(im.pointers[slot],len(text))==text,'tag slice')
            bases.append(base)
        base, = set(bases)
        dest = dict(zip(g['calls'],(peek,error),strict=True))
        bad = dict(zip(g['calls'],(0x1d75490,0x1d77ad0),strict=True))
        choices = {}
        for o,file,line,col in data['locations']:
            suffix = ('serde_json/src/'+file).encode()
            matches = []
            for ptr,v in im.pointers.items():
                if not (0x300000<=v<0x1400000):
                    continue
                if len(im.at(ptr,24))!=24:
                    continue
                n,l,c = struct.unpack('<QII',im.at(ptr+8,16))
                if (l,c)==(line,col) and len(suffix)<=n<512 and im.at(v,n).endswith(suffix):
                    matches.append(ptr)
            options = sorted(v for v in matches if v>base)
            dest[o],bad[o] = options[:2]
            choices[file] = sorted(matches)
        require(set(dest)=={f['offset'] for f in r['relocations']},'fields')
        final,metric = link(im,a,body,r['relocations'],dest,kinds=(2,4))
        require(final==im.body(a) and not metric['relocations'],'residual')
        for o,other in bad.items():
            wrong = bytearray(final)
            struct.pack_into('<i',wrong,o,other-a-o-4)
            require(wrong!=im.body(a),'alternative')
        print(hex(a), 'unit',hex(unit),'seeds',[(hex(h),o) for h,o in seeds], 'tags',hex(base),
              [(k,len(v)) for k,v in choices.items()],[(o,hex(v)) for o,v in dest.items()],
              metric['before']['raw_equal_bytes'],len(body))
        records.append(dict(unit_candidates=hits, seeds=seeds, base=base, locations=choices,
                            alternatives=bad, diagnostic=metric))
    return dict(target_sha256=rust.SHA,records=records)


if __name__=='__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--objects',type=Path)
    parser.add_argument('--write',action='store_true')
    args = parser.parse_args()
    inputs = json.loads((TAGS/'older.json').read_bytes())
    path = HERE/'objects.json'
    if args.objects:
        raw = encode(extract(args.objects,inputs))
        if args.write:
            path.write_bytes(raw)
        require(path.read_bytes()==raw,'object drift')
    result = encode(run(inputs,json.loads(path.read_bytes())))
    print(rust.SHA,digest(path.read_bytes()),digest(result))
    path = HERE/'comparison.json'
    if args.write:
        path.write_bytes(result)
    require(result==path.read_bytes(),'comparison drift')
