import json,subprocess
from info import *
ALL={}
import glob
def add(p):
    d=json.load(open(p)); L=d.get('windows',d) if isinstance(d,dict) else d
    for w in L:
        if isinstance(w,dict) and w.get('target')=='node115': ALL[w['start']]=(p,w)
add('research/byte-windows.json')
for p in sorted(glob.glob('research/byte-windows/*.json')): add(p)
for a in [0x3c1ae50,0x3c1a250,0x3c1a3f0,0x3c15ba0,0x3c16680,0x3c193d0,0x2beafb0,0x54c2af0,0x54c4510,0x549fe10,0x5072220,0x5499f70,0x549ac10,0x548df30,0x2f932a0,0x180e2c0,0x47e5be0,0x2f8e920,0x5612500,0x3c1dc70,0x548dce0,0x54990e0,0x52f88e0,0x55fd910,0x44896f0]:
    r=ALL.get(a)
    if not r: print(hex(a),END[a]-a,'NOT REGISTERED'); continue
    p,w=r; print(hex(a),END[a]-a,'window',w['end']-w['start'],w['component'],w.get('dependency') or '',w['id'],w['evidence'].split('/')[2],'| packet relocations' if w.get('relocations') else '| no relocations')
