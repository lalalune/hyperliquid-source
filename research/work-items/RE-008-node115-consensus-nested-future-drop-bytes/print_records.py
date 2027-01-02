"""Print records.json controls, callers and relocation destinations, and the copy sizes of the x drop symbol in the control builds (run after rebuild.py --build, from the repository root)."""
import json,subprocess,re

def _strict_object_pairs_265_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


P='research/work-items/RE-008-node115-consensus-nested-future-drop-bytes/'
d=json.load(open(P+'records.json'), object_pairs_hook=_strict_object_pairs_265_0004)
for r in d['records']:
    print(hex(r['start']),hex(r['end']),r['source_symbol'])
    print(' fde',json.dumps(r['fde'])); print(' callers',[hex(c['pc']) for c in r['direct_callers']])
    for c in r['controls']: print(' control',c['name'],'present',c['present'],'length',c.get('source_length'),'qualified',(c.get('comparison') or {}).get('relocation_qualified'))
    for x,s in zip(r['target_relocation_destinations'],r['source_relocation_symbols']): print(' reloc +%d'%x['offset'],'source',s,('target direct %s' % hex(x['direct_call'])) if 'direct_call' in x else ('target data %s bytes %s' % (hex(x['data_ref']), x['target_bytes'])) if 'data_ref' in x else ('target slot %s dyn %s' % (hex(x['got_slot']), x['dynamic_relocations'])))
for u in (4,16):
    nm=subprocess.run(['nm','-S','work/re008-nested-future-drop/cgu%d/release/nested-future-drop'%u],capture_output=True,text=True).stdout
    for l in nm.splitlines():
        if 'drop_in_place$LT$nested_future_drop..x$LT$nested_future_drop..fut' in l: print(' cgu%d copy size'%u,int(l.split()[1],16),l.split()[-1][40:75], l.split()[-1][-20:])
