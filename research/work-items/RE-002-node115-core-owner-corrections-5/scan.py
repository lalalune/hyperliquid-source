import json,glob,re,sys

def _strict_object_pairs_264_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


rows=[]
for f in glob.glob('research/byte-windows/*.json'):
    try: d=json.load(open(f), object_pairs_hook=_strict_object_pairs_264_2334)
    except Exception: continue
    for w in d.get('windows',[]):
        if w.get('target')!='node115': continue
        rows.append((f.split('/')[-1],w))
dropre=re.compile(r'(_ZN4core3ptr\d+drop_in_place|4core3ptr13drop_in_place|core::ptr::drop_in_place)')
bad1=[];bad2=[]
for f,w in rows:
    lab=w.get('label','');dep=w.get('dependency')
    m=dropre.search(lab)
    if m and dep in ('rust-alloc','rust-std') and lab.find(m.group(0))<40: bad1.append((f,w['id'],dep,hex(w['start']),w['end']-w['start'],lab[:110]))
    if dep=='rust-core' and re.match(r'^(alloc|std)::|^_ZN5alloc|^_ZN3std',lab): bad2.append((f,w['id'],hex(w['start']),lab[:110]))
print('drop-glue tagged alloc/std:',len(bad1))
for b in bad1[:40]: print(*b)
print('rust-core with alloc/std item label:',len(bad2))
for b in bad2[:20]: print(*b)
