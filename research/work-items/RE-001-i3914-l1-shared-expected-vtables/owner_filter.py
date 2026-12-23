'''Count node vtables whose slot loads one of the 18 texts but whose slot is not a registered first-party l1-shared window.'''
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import vtables as V, ownership
img=ownership.Image(ownership.TARGET.read_bytes())
mine=V.ours(); texts={tuple(o['texts']) for o in mine}
own=V.slot_owners(); n=0
for r in V.node_rows(img):
    got=V.shape(r['read'](r['fn'],25),r['fn'],r['read'])
    if got and tuple(got[1]) in texts and own.get(r['fn'])!='l1-shared':
        n+=1; print('skipped', hex(r['va']), hex(r['fn']), own.get(r['fn'],'unregistered'), got[1][0].decode())
print('skipped vtables with an l1-shared text but slot not an l1-shared window:', n)
