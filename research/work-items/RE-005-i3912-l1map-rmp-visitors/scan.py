"""Count the two forms of the empty row vector in #115 .text: capacity stored as the constant 0 or from a register."""
import collections
import importlib.util
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("visitors", HERE / "visitors.py")
visitors = importlib.util.module_from_spec(spec)
spec.loader.exec_module(visitors)
t = visitors.census.Target()
address, offset, size, _ = t.sec[".text"]
code = t.raw[offset:offset + size]
count = collections.Counter()
for m in re.finditer(rb"\x48\xc7\x44\x24(.)\x08\0\0\0\x48\xc7\x44\x24(.)\0\0\0\0", code, re.S):
    at, pointer, length = m.start(), m[1][0], m[2][0]
    if length != pointer + 8:
        continue
    if code[at - 9:at] == b"\x48\xc7\x44\x24" + bytes([(pointer - 8) % 256]) + bytes(4):
        form = "constant"
    elif code[at - 5] in (0x48, 0x4c) and code[at - 4] == 0x89 and code[at - 2] == 0x24 and code[at - 1] == pointer - 8:
        form = "register"
    else:
        continue
    count[form, (address + at) >> 20] += 1
for form in ("register", "constant"):
    rows = {hex(k[1]): n for k, n in sorted(count.items()) if k[0] == form}
    print(form, sum(rows.values()), rows)
