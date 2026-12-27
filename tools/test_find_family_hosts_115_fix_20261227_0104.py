import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from find_family_hosts_115 import SharedControl, Status, Value, value_byte03

s = Status(256, 257, None, 258)
assert (s.code, s.subcode, s.severity) == (0, 1, 2), s
assert s.is_ok()
v = Value(code=0x100000001, has_value=256, field28=0x100000002,
          flag2c=257, field30=(1 << 64) + 3)
assert (v.code, v.has_value, v.field28, v.flag2c, v.field30) == (1, 0, 2, 1, 3), vars(v)
assert value_byte03(Value(code=0xFF000000)) == 0xFF
c = SharedControl(); c.use_count = 0x100000001; c.weak_count = 2
assert c.counts == 1 | (2 << 32), hex(c.counts)
print("ok")
