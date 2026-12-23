# SPDX-License-Identifier: MIT
"""Check the named #3915 starts against the review commit, one shard at a time."""
import json
import subprocess
from verify import FOCUS, HERE, SHA, STARTS, check

REV = "979e2fa219541d989738686f494d3d5c00d0d557"


def read(proc, path):
    proc.stdin.write(f"{REV}:{path}\n".encode())
    proc.stdin.flush()
    oid,kind,n = proc.stdout.readline().split()
    check(kind==b"blob" and len(oid)==40, "missing registry")
    payload = proc.stdout.read(int(n))
    check(proc.stdout.read(1)==b"\n", "invalid batch response")
    return json.loads(payload)


def main():
    data = json.loads((HERE/"evidence.json").read_text())
    check(data["sha256"] == SHA, "target mismatch")
    starts = set(STARTS) | FOCUS
    found = []
    with subprocess.Popen(["git","cat-file","--batch"],stdin=subprocess.PIPE,stdout=subprocess.PIPE) as git:
        root = read(git,"research/byte-windows.json")
        check(SHA in json.dumps(root["targets"]), "registry does not name pinned target")
        for path in [None]+root["shards"]:
            source = read(git,path) if path else root
            for row in source["windows"]:
                if row["target"]=="node115" and row["start"] in starts:
                    record = data["records"][hex(row["start"])]
                    check(row["target_body_sha256"]==record["sha256"]
                          and row["end"]==int(record["end"],16),"different extent or digest")
                    found.append((row["start"], row["id"], row["component"],
                                  row.get("dependency","first-party"),
                                  row.get("comparison_mode","aligned")))
        git.stdin.close()
        check(git.wait()==0,"git cat-file failed")
    print("RE-006 #3915 node #115", SHA, REV)
    print("checklist", len(STARTS), "same-start window rows", sum(r[0] in STARTS for r in found))
    print("additional inspected helpers",len(starts-set(STARTS)))
    for start in sorted(starts-set(STARTS)):
        print(hex(start),[row[1:] for row in sorted(found) if row[0]==start])


if __name__=="__main__":
    main()
