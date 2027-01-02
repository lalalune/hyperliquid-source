"""Match a source frame by its .eh_frame PC relocation to the function section."""
import json
import re
import subprocess
import sys
from compare import HERE, SIZES, T, R, select
import frames


def frame(pair):
    obj,fn=pair
    (sec,)=[i for i,s in enumerate(obj.sections) if s.name=='.eh_frame']
    (off,)=[x-8 for x,(k,s,d) in obj.relocs[sec].items()
            if k==2 and s['st_shndx']==fn[3] and s['st_value']+d==fn[4]]
    path=obj.sections[sec].stream.name
    raw=subprocess.check_output(['readelf','-W','--debug-dump=frames-interp',path],text=True)
    cies={}
    for block in raw.split('\n\n'):
        lines=[' '.join(x.split()) for x in block.strip().splitlines()]
        if not lines:
            continue
        m=re.match(r'([0-9a-f]+) \w+ \w+ CIE (.*)',lines[0])
        if m:
            cies[m[1]]=[m[2]]+lines[1:]
        m=re.match(r'(\w+) \w+ \w+ FDE cie=(\w+) pc=(\w+)\.\.(\w+)',lines[0])
        if m and int(m[1],16)==off:
            start,end=int(m[3],16),int(m[4],16)
            if not (start==fn[4] and end-start==len(fn[1])):
                raise AssertionError()
            rows=[]
            for line in lines[1:]:
                pc,rest=line.split(' ',1)
                rows.append(line if pc=='LOC' else hex(int(pc,16)-start)+' '+rest)
            return dict(cie=cies[m[2]],length=end-start,rows=rows)
    raise ValueError(off)


def programs(label):
    pairs=select(label)
    pairs[T]=pairs[R]
    return {a:frame(pairs[a]) for a in SIZES}


target=frames.read('artifacts/node/115/hl-node',SIZES)
source=programs('tracker3-repeat')
if not (source==programs('tracker3-second')):
    raise AssertionError()
for a in SIZES:
    print(hex(a),source[a]==target[a],source[a]['cie'][0],target[a]['cie'][0])
if not (source==target):
    raise AssertionError()
doc=dict(target_sha256=frames.base.SHA,programs={hex(a):target[a] for a in SIZES})
path=HERE/'unwind.json'
content=json.dumps(doc,indent=2,sort_keys=True)+'\n'
if '--write' in sys.argv:
    path.write_text(content)
if not (path.read_text()==content):
    raise AssertionError()
