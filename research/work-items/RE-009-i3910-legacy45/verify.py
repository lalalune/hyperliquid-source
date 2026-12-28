#!/usr/bin/env python3
"""Run after applying the source and integration patch. No node execution."""
from pathlib import Path
import hashlib
import sys
import subprocess
import tempfile

root = Path(__file__).resolve().parent
prior = Path.cwd() / "research/work-items/RE-009-i3910-legacy44"
sys.path.insert(0, str(prior))
from more import more


def check(ok, why):
    if not ok:
        raise ValueError(why)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def index(name, base):
    for line in (root / name).read_text(encoding="utf-8").splitlines():
        sha, name = line.split("  ", 1)
        check(digest(base/name) == sha, name)


index("MANIFEST.sha256", root)
index("sources.sha256", Path.cwd())
with tempfile.TemporaryDirectory() as tmp:
    for line in (root/"before.sha256").read_text(encoding="utf-8").splitlines():
        path = Path(line.split("  ",1)[1])
        dest = Path(tmp)/path
        dest.parent.mkdir(parents=True,exist_ok=True)
        dest.write_bytes(path.read_bytes())
    subprocess.run(["git","apply","-R",str(root/"integration.patch")],cwd=tmp,check=True)
    index("before.sha256",Path(tmp))
check(digest(prior/"cases.txt")=="162b9eac9b088a668421374e258373051dfaf4426ba001e09b6a95352498bb01","prior cases")
check(digest(prior/"records.json")=="dfdbb11e9e78f8474978aa989842fa0e42bdc80532aeb8c27b0336a552764522","prior target graph")
rows = [s.split() for s in (root/"extra.txt").read_text(encoding="utf-8").splitlines()]
check([f[1:6] for f in rows] == [list(map(str,s)) for s in more()], "wire inputs")
check(len(rows)==226 and sum(r[6]=="ok" for r in rows)==141,"result counts")
for r in rows:
    check(len(r)==12 and (r[6]=="ok")==(r[7]=="0"),"row")
    check(r[8]=="-" or len(bytes.fromhex(r[8])) <= int(r[5]),"capacity")
print("PASS pinned prior and source, reversed patch, 226 inputs, 141 accepted / 85 errors")
