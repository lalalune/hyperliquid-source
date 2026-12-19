"""Compare every compiled HashSignatureTracker byte-string visit_seq of one build with the windows of this packet.

python3 -B control.py BUILD   prints, per model and window, whether the model matches outside relocations and how many bytes are equal
"""
from pathlib import Path
import sys

from target import HERE, Target, base
from replay import ROLE

target = Target()
starts = [int(x, 16) for x in (HERE / "starts.txt").read_text().split()]
for m in base.extract(Path(sys.argv[1])):
    role = ROLE.match(m["role"])
    if not role or role[1] != "HashSignatureTracker":
        continue
    body = bytes.fromhex(m["body"])
    for start in starts:
        code = target.code(start)
        ok = len(body) == len(code) and base.match(m, code, start, target.image) is not None
        print(f"{start:#x} model {role[2]} size {len(body)} target {len(code)} match {ok} equal_bytes {sum(a == b for a, b in zip(code, body))}")
