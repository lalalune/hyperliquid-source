#!/usr/bin/env python3
"""splice.py PROBE SPLIT OUT: copy PROBE (the median-rate probe.rs) to OUT with its split stand-in
replaced by the text of SPLIT and Sample imported. MIT."""
import sys
s = open(sys.argv[1]).read()
body = open(sys.argv[2]).read()
body = body[body.index("fn split("):]
i = s.index("fn split("); j = s.index("\n}\n", i) + 3
old = "use node115_base::time::NaiveDateTime;"
assert s.count(old) == 1
s = s[:i] + body.rstrip() + "\n" + s[j:]
open(sys.argv[3], "w").write(s.replace(old, "use node115_base::time::{NaiveDateTime, Sample};"))
