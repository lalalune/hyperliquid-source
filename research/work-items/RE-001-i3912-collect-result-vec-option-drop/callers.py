import sys,subprocess,numpy as np
B='artifacts/node/115/hl-node'
out=subprocess.check_output(['readelf','-SW',B]).decode()
secs=[]
for l in out.splitlines():
    p=l.replace('[ ','[').split()
    if len(p)>6 and p[0].startswith('[') and p[1] in ('.text',):
        secs.append((int(p[3],16),int(p[4],16),int(p[5],16)))
va,off,sz=secs[0]
d=np.fromfile(B,dtype=np.uint8,count=sz,offset=off)
r=(d[1:-3].astype(np.int64)|(d[2:-2].astype(np.int64)<<8)|(d[3:-1].astype(np.int64)<<16)|(d[4:].astype(np.int64)<<24))
r=np.where(r>=1<<31,r-(1<<32),r)
for a in sys.argv[1:]:
    T=int(a,16)
    idx=np.nonzero(r==(T-(va+np.arange(len(r))+5)))[0]
    for i in idx:
        op=d[i]
        if op in (0xe8,0xe9): print(a,hex(va+i),'call' if op==0xe8 else 'jmp')
