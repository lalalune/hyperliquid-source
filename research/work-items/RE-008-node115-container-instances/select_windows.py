#!/usr/bin/env python3
"""Run the RE-008-alt-state-decoders census on this packet with two more attribution rules.

Both rules name published crates, never first-party code:
- `InvalidRequest` is the jsonrpsee-types 0.26 record; the operands must spell its name.
- `serde_json` sequence and map access methods are generic instances of that crate.
Usage: select_windows.py OBJDIR
"""
import importlib.util, re, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('census', PACKET.parent / 'RE-008-alt-state-decoders/census.py')
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
census.HERE = PACKET
base = census.attribution


def attribution(symbol, plan, text):
    if re.search(r'deserialize_struct::<<fam_a_decode::family::InvalidRequest as ', symbol):
        named = any(x.startswith(b'struct InvalidRequest') for x in text)
        return ('foundation', 'vendored-crates') if named else (None, None)
    if re.match(r'<serde_json::de::(Seq|Map)Access<', symbol):
        return 'foundation', 'vendored-crates'
    return base(symbol, plan, text)


census.attribution = attribution
# Another lane holds the InvalidRequest, Vec<PerpDex> and BTreeSet<Oid> readers; this packet only reports them.
HELD = {0x1f91a70, 0x26892a0, 0x38a7ee0, 0x4820aa0, 0x58c99e0}
occupied = census.occupied


def available():
    hit = occupied()
    return lambda a, e: a in HELD or hit(a, e)


census.occupied = available
if __name__ == '__main__':
    census.write(sys.argv[1])
