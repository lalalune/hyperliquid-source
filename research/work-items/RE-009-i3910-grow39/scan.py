"""Overlap and identity audit, reading both inline lists and shards one at a time."""
from hashlib import sha256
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
SHARDS = ("dep-rust-alloc-02","dep-rust-alloc-02","harness-rematch-05",None,"harness-rematch-05")


def metadata():
    result = {}
    for row in json.loads((HERE/"prediction.json").read_bytes())["plans"].values():
        m = row["metadata"]
        for key, loc, code in [("index","row","search_hex"), ("fde","frame","fde_hex"),
                               ("lsda","lsda_options","lsda_hex")]:
            if m[code]:
                start = m[loc] if key != "lsda" else m[loc][0]
                size = len(bytes.fromhex(m[code]))
                result[start] = (start+size,row["key"],key)
    marker = json.loads((HERE/"prediction.json").read_bytes())["marker"]
    start = marker["switch_address"]
    result[start] = (start+900,"marker","jump table")
    start = marker["table"]
    result[start] = (start+48,"marker","PadAdapter")
    return result


DATA = metadata()
DATA_IDS = {f"node115-projection-{key}-{a:x}":a
            for a,(_,role,key) in DATA.items() if role in ("dirs","files")}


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
        expected_name = "research/byte-windows/"+shard+".json" if shard else REGISTRIES[0]
        if name!=expected_name or active not in (old,changed.get(old["id"])):
            raise ValueError("changed active row "+old["id"])
    for start, (_,role,_) in DATA.items():
        if role not in ("dirs","files"):
            if not overlaps[start]:
                raise ValueError("missing older ownership")
            continue
        if overlaps[start]:
            expected = {r["address"]:r for r in changes["data_windows"]} if changes else {}
            if len(overlaps[start])!=1 or expected.get(start) != overlaps[start][0][1]:
                raise ValueError("overlap with proposed metadata")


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
            print("PASS 5 prior rows, 8 existing metadata intervals, 6 disjoint projection intervals")
        else:
            from proposal import rows
            check(output,rows())
            print("PASS 5 code owners and projection metadata")
