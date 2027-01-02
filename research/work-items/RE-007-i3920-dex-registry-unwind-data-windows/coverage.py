import json,struct,bisect,sys,collections
from elftools.elf.elffile import ELFFile

def _strict_object_pairs_265_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


f=open('artifacts/node/115/hl-node','rb'); e=ELFFile(f)
h=e.get_section_by_name('.eh_frame_hdr'); hd=h.data(); ha=h['sh_addr']
ef=e.get_section_by_name('.eh_frame'); ea=ef['sh_addr']; ed=ef.data()
n=struct.unpack_from('<I',hd,8)[0]
fde={}
for i in range(n):
  pc,fa=struct.unpack_from('<ii',hd,12+8*i); pc+=ha; fa+=ha
  ln=struct.unpack_from('<I',ed,fa-ea)[0]; fde[pc]=(fa,fa+4+ln)
dw=json.load(open('research/data-windows.json'), object_pairs_hook=_strict_object_pairs_265_0004)
ws=list(dw.get('data_windows',[]))
for p in dw['shards']: ws+=json.load(open(p), object_pairs_hook=_strict_object_pairs_265_0004).get('data_windows',[])
iv=sorted((w['address'],w['address']+w['size'],w.get('component'),w.get('dependency')) for w in ws if w.get('target','node115')=='node115' and w.get('section')=='.eh_frame')
S=[a for a,*_ in iv]
def cov(a,b):
  i=bisect.bisect_right(S,a)-1
  return iv[i] if i>=0 and iv[i][0]<=a and iv[i][1]>=b else None
reg=json.load(open('research/byte-windows.json'), object_pairs_hook=_strict_object_pairs_265_0004)
bw=list(reg.get('windows',[]))
for s in reg['shards']: bw+=json.load(open(s), object_pairs_hook=_strict_object_pairs_265_0004)['windows']
me=sys.argv[1] if len(sys.argv)>1 else 'dex-registry'
L=[w for w in bw if w.get('component')==me and w.get('target','node115')=='node115']
cnt=collections.Counter(); own=collections.Counter(); open_=[]
for w in L:
  k='dep' if w.get('dependency') else 'fp'
  if w['start'] not in fde: cnt[k+' nofde']+=1; continue
  c=cov(*fde[w['start']])
  if c: cnt[k+' covered']+=1; own[(k,c[2],c[3])]+=1
  else: cnt[k+' open']+=1; open_.append((w['start'],w['end'],k,fde[w['start']],w['id']))
print('eh_frame data windows',len(iv)); print(dict(cnt)); print(own.most_common(8))
json.dump([[hex(a),hex(b),k,hex(f0),f1-f0,i] for a,b,k,(f0,f1),i in open_],open(sys.argv[2] if len(sys.argv)>2 else '/dev/null','w'))
