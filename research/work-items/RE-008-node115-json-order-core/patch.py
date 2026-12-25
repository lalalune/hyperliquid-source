#!/usr/bin/env python3
"""patch.py SRC: give each market its own set of order-book records in the staged JSON harness.

The harness writes the records once, generic over a `Market` trait. Here the same text becomes a macro that is
expanded once per market, so that no record has a type parameter.
"""
import re
import sys
from pathlib import Path

src = Path(sys.argv[1])
text = (src / "book.rs").read_text()
cut = text.index("fn both<T")
lines, calls = text[:cut].split("\n"), text[cut:]


def depth(chunk):
    return sum(x.count("{") - x.count("}") for x in chunk)


records, rest, i = [], [], 0
while i < len(lines):
    j = i + 1
    if "<M: Market>" in lines[i] and re.search(r"pub (struct|enum) |^impl", lines[i]):
        while depth(lines[i:j]) > 0:
            j += 1
        records += lines[i:j]
    elif not re.match(r"pub trait Market|pub struct (Perp|Spot)Market|impl Market for", lines[i]):
        rest += lines[i:j]
    i = j
body = re.sub(r"#\[serde\(bound\([^\]]*\)\)\] ?", "", "\n".join(records))
body = body.replace("<M: Market>", "").replace("<M>", "")
body, uses = re.subn(r"M::(Asset|Sz|Px)\b", r"$\1", body)
assert uses and "M::" not in body and "PerpMarket" not in "\n".join(rest)


def names(s, prefix=""):
    s = re.sub(prefix + r"(\w+)<(?:book::)?PerpMarket>", prefix + r"perp::\1", s)
    return re.sub(prefix + r"(\w+)<(?:book::)?SpotMarket>", prefix + r"spot::\1", s)


(src / "book.rs").write_text("\n".join(rest) + """
/// The records of one market. Every market has its own types.
macro_rules! market {
    ($name:ident, $Asset:ty, $Sz:ty, $Px:ty) => { pub mod $name { use super::*;
""" + body + """
    } };
}
market!(perp, Perp, Sz, Px);
market!(spot, Spot, spot_qty::Sz, spot_qty::Px);
""" + names(calls))
for other in ("access.rs", "trackers.rs"):
    old = (src / other).read_text()
    new = names(old, "book::")
    assert new != old and "Market>" not in new
    (src / other).write_text(new)
