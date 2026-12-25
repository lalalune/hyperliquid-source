"""Unmodified RE-009 reference checker, including the nonmatching nested targets."""
from pathlib import Path
import json
import sys

from redact import HERE,ROOTS,FMT,FMT2,DROP,SHELL,canon,check
from objects import ROLES
sys.path.insert(0,'research/work-items/RE-009-i3910-storage-reference-check')
import verify
import refs

FORMATS=['msg2','msg4','retained']
PROFILES=['profile','shared',*FORMATS]


def references(t,profile,folder):
    wanted=[FMT,FMT2] if profile in FORMATS else ROOTS
    rows=refs.windows(folder,t,wanted,None)
    for r in rows:
        del r['body'] # The checker's target operand overlay is not a prediction.
        r['harness']='fde41-'+profile
    return rows


def pick(rows,objects,profile):
    chosen=[]
    pcs=sorted(ROOTS) if profile not in FORMATS else [FMT,FMT2]
    for pc in pcs:
        obj=objects[ROLES[pc]]
        pair=[r for r in rows if r['start']==hex(pc)]
        if profile not in FORMATS:
            pair=[r for r in pair if obj['symbol'].startswith(r['symbol'])]
            if 'type_id' in obj:
                pair=[r for r in pair if r['fields'][0]['compiled']['data']==obj['type_id']]
        check(len(pair)==1,"typed disambiguation "+hex(pc))
        chosen+=pair
    return chosen


def replay(t,all_rows):
    check(set(all_rows)==set(PROFILES),"reference trials")
    for profile in PROFILES:
        primary=profile not in FORMATS
        rows=all_rows[profile]
        check(len(rows)==(59 if primary else 2),"reference variants")
        for r in rows:
            check('body' not in r and r['harness']=='fde41-'+profile,"reference provenance")
            verify.check(t,r)
        objects=json.loads((HERE/(profile+'-objects.json')).read_bytes()) if primary else \
                json.loads((HERE/'profile-objects.json').read_bytes())
        chosen=pick(rows,objects,profile)
        wrong={(int(r['start'],16),f['offset'],f['class'])for r in chosen for f in r['fields']
               if f['class'] not in refs.SAME}
        required={(FMT,34,'callees'),(FMT,54,'callees')}
        if primary:
            required.add((DROP,52,'other'))
        if profile=='shared':
            required.add((SHELL,8,'other'))
        if profile in ('msg4','retained'):
            required={(FMT,54,'callees'),(FMT2,34,'callees'),(FMT2,54,'callees')}
        check(wrong==required,"reference control "+profile)
        print(profile,verify.summary(chosen))
        if profile=='profile':
            selected=chosen
    return selected


if __name__=='__main__':
    t=refs.Target()
    if len(sys.argv)>1:
        trial,folder=sys.argv[1:]
        rows=references(t,trial,folder)
        for r in rows:
            verify.check(t,r)
        expected=json.loads((HERE/'alternatives.json').read_bytes())[trial]
        check(canon(rows)==canon(expected),"fresh references "+trial)
        print("PASS fresh references",trial,len(rows))
    else:
        all_rows=json.loads((HERE/'alternatives.json').read_bytes())
        check(canon(replay(t,all_rows))==(HERE/'records.json').read_bytes(),"typed records")
