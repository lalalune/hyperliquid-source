"""Recover the #3914 dated gap sets in an offline full-history checkout.

Registry records are checked against the artifact and read one shard at a time.
"""
import csv
import gzip
import json
import subprocess
from collections import Counter, defaultdict

from verify import CURRENT, HIST, REVIEW, INV, OWNER, check, digest, tab


def snapshot(commit, wanted):
    records = {}
    # Use the committed registry, never the moving state of the working tree.
    with subprocess.Popen(["git", "--no-lazy-fetch", "cat-file", "--batch"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        def read(path):
            proc.stdin.write(f"{commit}:{path}\n".encode())
            proc.stdin.flush()
            header = proc.stdout.readline().split()
            check(header[1] == b"blob", "need local history for " + commit + ":" + path)
            data = proc.stdout.read(int(header[2]))
            check(proc.stdout.read(1) == b"\n", "git batch read")
            return json.loads(data)
        root = read("research/byte-windows.json")
        for path in [None, *root["shards"]]:
            for w in (root if path is None else read(path))["windows"]:
                start = w["start"]
                if w["target"] != "node115" or start not in wanted:
                    continue
                check(start not in records, "duplicate window")
                check(w.get("comparison_mode","offset-aligned") == "offset-aligned", "different extent")
                records[start] = [w["end"],w["component"],w.get("dependency"),
                                  w["id"],"offset-aligned",w["target_body_sha256"]]
        proc.stdin.close()
        check(proc.wait() == 0, "git batch")
    return records


def graph(image):
    with INV.open() as fh:
        inventory = {int(r["start_va"],16): int(r["end_va"],16)
                     for r in csv.DictReader(fh,delimiter="\t")}
    check(len(inventory) == 229 and sum(e-s for s,e in inventory.items()) == 267474, "inventory")
    edges = defaultdict(list)
    for s,e in sorted(inventory.items()):
        check(image.frames[s][0] == e, "inventory FDE")
        for a,n,op,arg in image.decode(s):
            if op == "call" and arg.startswith("0x") and int(arg,16) in image.frames:
                check(image.code(a,a+n)[0] == 0xe8 and n == 5, "non-E8")
                edges[int(arg,16)].append((s,a))
    return inventory, edges


def archive(image, snapshots=snapshot):
    inventory, edges = graph(image)
    wanted = set(inventory) | set(edges)
    old, review, current = (snapshots(rev,wanted) for rev in [HIST,REVIEW,CURRENT])
    for dataset in [old,review,current]:
        for start,(end,_,_,_,mode,sha) in dataset.items():
            check(image.frames[start][0] == end and mode == "offset-aligned", "registry extent")
            check(digest(image.code(start,end)) == sha, "registry target hash")
    return tab([dict(start=hex(start), mapped=int(start in old), reviewed=int(start in review),
                     component=current[start][1] if start in current else "",
                     dependency=(current[start][2] or "") if start in current else "",
                     window=current[start][3] if start in current else "")
                for start in sorted(wanted)])


def reconcile(image, registry):
    inventory, edges = graph(image)
    rows = {int(r["start"],16):r for r in csv.DictReader(registry.splitlines(),delimiter="\t")}
    check(set(rows) == set(inventory) | set(edges), "registry scope")
    with gzip.open(OWNER,"rt") as fh:
        owners = {int(r["start_va"],16):r for r in csv.DictReader(fh,delimiter="\t")
                  if int(r["start_va"],16) in rows}
    result = []
    counts = {}
    for name, old, missing, count in [
        ("inventory",set(inventory),"reviewed",83),
        ("outbound",set(edges)-set(inventory),"mapped",179),
    ]:
        pending = [v for v in sorted(old) if rows[v][missing] == "0"]
        check(len(pending)==count, "historical gap")
        grouped = Counter()
        size = Counter()
        for start in pending:
            row = rows[start]
            end = image.frames[start][0]
            owner = owners[start]
            check(int(owner["end_va"],16)==end, "owner extent")
            status = "missing" if not row["window"] else ("dependency" if row["dependency"] else "first-party")
            grouped[status]+=1
            size[status]+=end-start
            result.append(dict(group=name,start=hex(start),length=end-start,
                               target_sha256=digest(image.code(start,end)),
                               registry=status,component=row["component"],dependency=row["dependency"],
                               window=row["window"],owner_grade=owner["class"],owner=owner["owner"],
                               rule=owner["rule"],sites=",".join(hex(caller)+"/"+hex(site)
                                                              for caller,site in edges.get(start,()))))
        counts[name] = dict(starts=grouped,bytes=size)
    counts["direct_sites"] = sum(map(len,edges.values()))
    counts["distinct_outbound"] = len(set(edges)-set(inventory))
    counts["outbound_missing_at_review"] = sum(rows[v]["reviewed"]=="0" for v in set(edges)-set(inventory))
    counts["missing_by_owner_grade"] = Counter(r["owner_grade"] for r in result if r["registry"]=="missing")
    return tab(result), counts
