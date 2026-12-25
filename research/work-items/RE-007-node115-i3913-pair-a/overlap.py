# SPDX-License-Identifier: MIT
"""Optional offline historical check, with one registry shard in memory at a time."""
import json
import subprocess
import sys


def git(*args):
    return subprocess.check_output(["git", *args])


def check(blob):
    obj = json.loads(git("cat-file", "blob", blob))
    for w in obj["windows"]:
        if w["start"] < 0x3c1df4e and w["end"] > 0x3c1dc70:
            raise SystemExit("overlap: " + w["id"])
    return obj.get("shards", [])


checked = set()
for ref in sys.argv[1:] or ["HEAD"]:
    rev = git("rev-parse", "--verify", ref+"^{commit}").decode().strip()
    paths = check(rev+":research/byte-windows.json")
    files = git("ls-tree", "-r", rev, "--", *paths)
    blobs = {line.split()[3]: line.split()[2] for line in files.decode().splitlines()}
    for path in paths:
        if blobs[path] not in checked:
            check(blobs[path])
            checked.add(blobs[path])
    print(rev, "root +", len(paths), "shards, no overlap", flush=True)
