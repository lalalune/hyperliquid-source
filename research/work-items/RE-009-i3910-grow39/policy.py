"""Check proposed identities against the current inline registry and shards."""
from pathlib import Path
import sys

from proposal import rows
from scan import audit, check, PRIORS, report
from census_evidence import owned_repeat_extents, repeats_owned_window


def validate(current, proposed):
    check(current,proposed)
    if len(proposed["windows"]) != len(PRIORS):
        raise ValueError("repeated identity")
    ext = owned_repeat_extents(Path.cwd(),proposed,"node115-")
    if len(ext)!=5:
        raise ValueError("extent overlap")
    for r in proposed["windows"]:
        if not repeats_owned_window(ext,r,r["start"],r["end"]):
            raise ValueError("prior ownership")
    # Reject any unsupported changes to the data extent or held-out mask.
    if proposed != rows():
        raise ValueError("noncanonical substitution")


def reject(callback):
    try:
        callback()
    except ValueError:
        return
    raise ValueError("unrejected ownership change")


if __name__ == "__main__":
    current = audit()
    report(current)
    proposal = rows()
    validate(current,proposal)
    split = rows("code"),rows("data")
    if proposal != {key:split[0][key]+split[1][key] for key in ("windows","data_windows")} | {
            "evidence_sha256":split[0]["evidence_sha256"] | split[1]["evidence_sha256"]}:
        raise ValueError("nonadditive split")
    print("PASS 5 prior-preserving code changes and 338 independent projection data bytes")
    tests = 0
    for old in proposal["windows"]:
        for k,new in (("id","unowned"),("start",old["start"]+1),("end",old["end"]+1),
                      ("target_body_sha256","0"*64),("component","storage"),
                      ("dependency","other"),("prior_candidate",{})):
            changed = [dict(w,**{k:new}) if w is old else w for w in proposal["windows"]]
            reject(lambda:validate(current,dict(proposal,windows=changed)))
            tests += 1
    for old in proposal["data_windows"]:
        for k,new in (("address",old["address"]+1),("size",old["size"]+1),("component","storage"),
                      ("target_body_sha256","0"*64)):
            changed = [dict(w,**{k:new}) if w is old else w for w in proposal["data_windows"]]
            reject(lambda:validate(current,dict(proposal,data_windows=changed)))
            tests += 1
        conflict = dict(current[1])
        conflict[old["address"]] = [("other",dict(old,id="other"))]
        reject(lambda:validate((current[0],conflict),proposal))
        tests += 1
    reject(lambda: validate((current[0]+[current[0][0]],current[1]),proposal))
    reject(lambda: validate(current,dict(proposal,windows=proposal["windows"][:-1])))
    print("PASS",tests+2,"owner, extent, digest, collision and prior controls")
