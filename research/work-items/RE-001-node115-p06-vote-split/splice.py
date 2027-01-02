#!/usr/bin/env python3
"""splice.py PROBE SPLIT OUT [CONTROL]: copy PROBE (the median-rate probe.rs) to OUT with its split stand-in
replaced by SPLIT (split.rs), the consumer adapted to the (address, (rate, time)) row, Sample imported and
split10 retained. CONTROL edits split10 only:
  plain       iterate L1Map::iter() directly (no large_next wrapper)
  kept-first  declare the kept Vec before the expired Vec
  ref-rows    push (*a, *v) built from the references instead of owned copies
MIT."""
import sys
NL = chr(10)
s = open(sys.argv[1]).read()
body = open(sys.argv[2]).read()
body = body[body.index("fn split("):]
control = sys.argv[4] if len(sys.argv) > 4 else ""
i = s.index("fn split("); j = s.index(NL + "}" + NL, i) + 3
s = s[:i] + body.rstrip() + NL + s[j:]
edits = [
    ("use node115_base::time::NaiveDateTime;", "use node115_base::time::{NaiveDateTime, Sample};"),
    ("for ((a, _), _) in expired {" + NL + "                    state.votes.remove(&a.0);",
     "for (a, _) in expired {" + NL + "                    state.votes.remove(&a);"),
    (".map(|((a, r), _)| (a.0, r))", ".map(|(a, (r, _))| (a, r))"),
    ("    std::hint::black_box(median_rate as *const ());" + NL,
     "    std::hint::black_box(median_rate as *const ());" + NL + "    std::hint::black_box(split10 as *const ());" + NL),
]
k = s.index("pub fn split10")
tail = s[k:]
if control == "plain":
    a = tail.index("    let votes = match votes {"); b = tail.index("    };", a) + 7
    tail = tail[:a] + tail[b:].replace("for (a, v) in votes {", "for (a, v) in votes.iter() {", 1)
elif control == "kept-first":
    old = "    let mut expired = Vec::new();" + NL + "    let mut kept = Vec::new();" + NL
    if not (tail.count(old) == 1):
        raise AssertionError()
    tail = tail.replace(old, "    let mut kept = Vec::new();" + NL + "    let mut expired = Vec::new();" + NL)
elif control == "ref-rows":
    old = "        let (a, v) = (*a, *v);" + NL
    if not (tail.count(old) == 1):
        raise AssertionError()
    tail = tail.replace(old, "").replace("push((a, v))", "push((*a, *v))").replace("Sample(v.1)", "Sample(v.1)")
elif control:
    sys.exit("unknown control " + control)
s = s[:k] + tail
for old, new in edits:
    if not (s.count(old) == 1):
        raise AssertionError(old)
    s = s.replace(old, new)
open(sys.argv[3], "w").write(s)
