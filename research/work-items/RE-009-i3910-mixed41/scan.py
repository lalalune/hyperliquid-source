"""Overlap and identity audit, reading both inline lists and shards one at a time."""
from pathlib import Path
import json
import os
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0,"tools")
from byte_progress import loads_evidence

REGISTRIES = ("research/byte-windows.json","research/data-windows.json")
PRIORS = json.loads((HERE/"previous.json").read_bytes())
INTERVALS = [(r["start"],r["end"]) for r in PRIORS]
IDS = {r["id"] for r in PRIORS}
# Audit follows RE-009-i3910-rayon40/scan.py (MIT), scoped to this baseline.
COMPILER = json.loads((HERE/"compiler.json").read_bytes())
SHARDS = [COMPILER[hex(r['start'])]['shard'] for r in PRIORS]


def metadata():
    result = {}
    from redact import INFO,DEC,STAGE,TID,PEER,SER,LTH,CLONE,ABCI
    sizes={ABCI:{34:8,78:1,123:16,135:8,153:8,211:2,283:24,516:2,544:1},INFO:{40:20,56:4,87:12,128:20,165:16},DEC:{43:32,99:30},STAGE:{12:48,23:48},
           TID:{9:48},PEER:{53:15},SER:{202:40,209:24},LTH:{62:32},CLONE:{668:9,675:24,700:24}}
    for key,row in json.loads((HERE/"prediction.json").read_bytes())["plan"].items():
        q=int(key,16)
        for f in row["fields"]:
            k=f['offset']
            if k in sizes.get(q,{}):
                start=f['destination']
                result[start]=(start+sizes[q][k],key,'field-'+str(k))
    plans=json.loads((HERE/"prediction.json").read_bytes())["plan"]
    for name,p in plans[hex(STAGE)]["proof"]["names"].items():
        result[p]=(p+len(name),hex(STAGE),name)
    for path,p in [('slice/mod.rs',0x43f20f),('vec.rs',0x446f0f)]:
        result[p]=(p+len('/home/ubuntu/hl/code_Mainnet/z_vendor/rayon/src/'+path),hex(CLONE),path)
    return result


DATA = metadata()
from proposal import rows
CANDIDATES={r['address']:r for r in rows()['data_windows']}
DATA_IDS={r['id']:a for a,r in CANDIDATES.items()}


def audit(rev=None):
    env = dict(os.environ, GIT_NO_LAZY_FETCH="1")
    if rev:
        if not re.fullmatch("[0-9a-f]{40}",rev):
            raise ValueError("specify a full local commit")
        process = subprocess.Popen(["git","cat-file","--batch"],stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE,env=env)
    def read(key):
        path = ROOT/key
        if path.is_absolute() and not path.resolve().is_relative_to(ROOT):
            raise ValueError("external evidence")
        if not rev:
            return path.read_bytes()
        process.stdin.write((rev+":"+key+"\n").encode())
        process.stdin.flush()
        oid,kind,n = process.stdout.readline().split()
        if kind != b"blob":
            raise ValueError("missing git blob")
        buf = process.stdout.read(int(n))
        if process.stdout.read(1) != b"\n":
            raise ValueError("missing git delimiter")
        return buf

    records, overlaps = [], {a:[] for a in DATA}
    for root in REGISTRIES:
        main = loads_evidence(read(root))
        names = main.get("shards",[])
        if len(set(names)) != len(names):
            raise ValueError("duplicate shard")
        for name in [root]+names:
            shard = main if name==root else loads_evidence(read(name))
            if name!=root and shard.get("shards"):
                raise ValueError("nested registry")
            for row in shard.get("windows",[]):
                if row.get("target") != "node115":
                    continue
                if row["id"] in IDS or row["id"] in DATA_IDS or any(row["start"]<end and row["end"]>start for start,end in INTERVALS):
                    records.append((name,row))
            for row in shard.get("data_windows",[]):
                if row.get("target") != "node115":
                    continue
                a = row["address"]
                if row["id"] in IDS or DATA_IDS.get(row["id"],a) != a:
                    raise ValueError("duplicate or shifted data ID")
                for start,(end,_,_) in DATA.items():
                    if a<end and a+row["size"]>start:
                        overlaps[start].append((name,row))
    if rev:
        process.stdin.close()
        if process.wait() != 0:
            raise ValueError("git batch failed")
    return records, overlaps


def check(result, changes=None):
    records, overlaps = result
    if len(records) != len(PRIORS):
        raise ValueError("unexpected code overlap")
    changed = {}
    if changes:
        for row in changes["windows"]:
            old, = [r for r in PRIORS if r["start"] == row["start"]]
            if row["prior_candidate"] != old:
                raise ValueError("changed prior")
            for k in ("id","start","end","target","component","dependency","target_body_sha256"):
                if row.get(k) != old.get(k):
                    raise ValueError("identity "+k)
            changed[row["id"]] = row
        if set(changed)!=IDS:
            raise ValueError("missing ID")
    for old,shard in zip(PRIORS,SHARDS,strict=True):
        name, active = next((a,r) for a,r in records if r["id"]==old["id"])
        expected_name = shard
        if name!=expected_name or active not in (old,changed.get(old["id"])):
            raise ValueError("changed active row "+old["id"])
    for addr,r in CANDIDATES.items():
        if DATA[addr][0]!=addr+r['size']:
            raise ValueError('wrong data extent')
        if overlaps[addr] and (not changes or [active for name,active in overlaps[addr]]!=[r]):
            raise ValueError("data overlap "+hex(addr))


def report(result):
    records,overlaps = result
    for name,row in sorted(records,key=lambda x:x[1]["start"]):
        original = any(row == r for r in PRIORS)
        print(hex(row["start"]), row["component"], row.get("dependency","first-party"),name,
              "prior" if original else "updated")
    for start,(end,role,key) in DATA.items():
        print(role,key,hex(start),end-start," ".join(r["id"] for name,r in overlaps[start]) or "unclaimed")


if __name__=="__main__":
    for rev in sys.argv[1:] or [None]:
        print(rev or "working tree")
        output = audit(rev)
        report(output)
        if rev:
            check(output)
            print("PASS 13 prior rows")
        else:
            from proposal import rows
            check(output,rows())
            print("PASS 13 active identities")
