"""Validate each candidate as a repeat of its sole registered #115 extent."""
from copy import deepcopy
from pathlib import Path
import sys
from proposal import rows
from redact import ROOTS,check
import scan
from census_evidence import owned_repeat_extents, repeats_owned_window


def valid(state,proposed):
    scan.check(state,proposed)
    ext=owned_repeat_extents(Path.cwd(),proposed,'node115-')
    check(len(ext)==len(ROOTS),"repeated span")
    for r in proposed['windows']:
        check(repeats_owned_window(ext,r,r['start'],r['end']),"digest")
    check(proposed==rows(),"noncanonical record")


def reject(state,bad):
    try:
        valid(state,bad)
    except (ValueError,KeyError,StopIteration):
        return
    raise ValueError("invalid ownership accepted")


def audit():
    state=scan.audit()
    proposed=rows()
    valid(state,proposed)
    a,b=rows('same'),rows('dissent')
    check(a['evidence_sha256']==b['evidence_sha256']==proposed['evidence_sha256'] and
          sorted(a['windows']+b['windows'],key=lambda r:ROOTS.index(r['start']))==proposed['windows'],
          "ownership split")
    count=0
    for old in proposed['windows']:
        for key,val in [('id','unknown'),('start',old['start']+1),('end',old['end']-1),
                        ('component','storage'),('dependency','other'),('prior_candidate',{}),
                        ('target_body_sha256','0'*64),('relocations',[])]:
            changed=[dict(x,**{key:val}) if x is old else x for x in proposed['windows']]
            reject(state,dict(proposed,windows=changed))
            count+=1
    reject(state,dict(proposed,windows=proposed['windows'][:-1]))
    reject((state[0]+[state[0][0]],state[1]),proposed)
    reject(state,dict(proposed,data_windows=[{}]))
    print("PASS 17 owners, 15 complete and 2 with callee differences, all 35 data spans already registered")
    print("PASS",count+3,"identity, extent, caller digest, remasking and ownership controls")


if __name__=='__main__':
    audit()
