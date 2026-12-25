#!/usr/bin/env python3
"""Optional read-only registration cross-check. Static role decisions never read these rows."""
import argparse
import csv
import json
from pathlib import Path
import subprocess
from verify import AUDIT, DEX, HERE, SHA, inputs, need, table


def project(revision, audit):
    with (HERE/"decisions.tsv").open() as src:
        selected = {int(row["start"], 16): row for row in csv.DictReader(src, delimiter="\t")}
    _, _, old, _, _ = inputs(audit)
    proc = None
    if revision:
        revision = subprocess.check_output(["git", "rev-parse", "--verify", revision+"^{commit}"], text=True).strip()
        proc = subprocess.Popen(["git", "cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def document(name):
        if not proc:
            return json.loads(Path(name).read_bytes())
        proc.stdin.write((revision+":"+name+"\n").encode())
        proc.stdin.flush()
        header = proc.stdout.readline().split()
        need(len(header) == 3 and header[1] == b"blob", "missing "+name)
        raw = proc.stdout.read(int(header[2]))
        need(proc.stdout.read(1) == b"\n", "bad Git record")
        return json.loads(raw)

    found, active = {}, set()
    try:
        root = document("research/byte-windows.json")
        need(root["targets"]["node115"]["sha256"] == SHA, "registry target")
        for filename in [""]+root["shards"]:
            shard = document(filename) if filename else root
            for row in shard["windows"]:
                if row["target"] != "node115":
                    continue
                s = row["start"]
                if row["component"] == DEX and not row.get("dependency"):
                    need(s not in active, "DEX duplicate")
                    active.add(s)
                if s in selected:
                    need(s not in found and row["end"] == int(selected[s]["end"], 16) and
                         row["target_body_sha256"] == selected[s]["sha256"], f"registry mismatch {s:#x}")
                    found[s] = row
    finally:
        if proc:
            proc.stdin.close()
            proc.stdout.close()
            proc.wait()
    print("registry", revision or "working-tree", "DEX", len(active), "added", len(active-old),
          "removed", len(old-active), "reviewed", len(selected), "present", len(found))
    rows = []
    for s in sorted(selected):
        rec = selected[s]
        live = found.get(s, {})
        rows.append((hex(s), rec["owner"], live.get("component", "-"), live.get("dependency", "-"),
                     live.get("id", "-")))
    return table("start proposed_role registered_component dependency window_id", rows)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--revision", help="optional local Git revision, otherwise use working files")
    ap.add_argument("--audit", type=Path, default=AUDIT)
    args = ap.parse_args()
    print(project(args.revision, args.audit), end="")
