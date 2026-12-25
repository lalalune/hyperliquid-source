import difflib,sys
sys.path.insert(0,'research/work-items/RE-001-node115-foundation-p07-dupkey-rmp-nonceset')
from near import tb,mn,load
for d in sys.argv[1:]:
  b=load(d)
  for a,n in ((0x4ee2410,1127),(0x4ee2880,1102)):
    tm=mn(tb(a,n),a)
    best=max(((difflib.SequenceMatcher(None,tm,e[4],autojunk=False).ratio(),e[2],'SeqDeserializer' if 'SeqDeserializer' in e[0] else 'rmp SeqAccess') for e in b if abs(e[2]-n)<=60 and 'FeeUserState' in e[0] and 'visit_seq' in e[0]))
    print(d.split('/')[-1],hex(a),n,'best',best[1],'%.3f'%best[0],best[2])
