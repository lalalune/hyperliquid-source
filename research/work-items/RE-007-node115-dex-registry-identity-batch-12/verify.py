#!/usr/bin/env python3
"""Select and check the HIP-3 decoder windows with census.py of RE-008-alt-state-decoders.

verify.py                      recheck the saved packet against #115
verify.py --rebuild OBJDIR     also compare with fresh harness objects
verify.py --write OBJDIR       select windows again (maintainer step)

census.py credits a window to dex-registry when one of the record's own names is among its equal constants. Here the
generated readers of `dex` records also count when a credited window calls that exact address for the same symbol.
Library code is kept only under that same condition, so a generic body that fits several addresses is not credited.
"""
import argparse, importlib.util, json, re, struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/byte_progress.py').is_file())
spec = importlib.util.spec_from_file_location('census', ROOT / 'research/work-items/RE-008-alt-state-decoders/census.py')
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
census.HERE = HERE
OWN = re.compile(r'<alt_state_decode::dex::\w+ as serde_core::de::Deserialize>::deserialize::__(Field)?Visitor')
READER = re.compile(r'(__(Field)?Visitor as serde_core::de::Visitor>::visit_\w+|::any_inner|>::deserialize_struct|>::struct_variant)::<')


ENUM = re.compile(r'<alt_state_decode::dex::\w+ as serde_core::de::Deserialize>::deserialize::<&mut serde_json::')


def is_reader(symbol):
    """A reader generated for a dex record, not a library generic that merely mentions one."""
    if ENUM.match(symbol):
        return True
    m = OWN.search(symbol)
    return bool(m and READER.search(symbol) and not re.search(r'TupleVisitor|Rows<|Pairs<|OptionVisitor|PhantomData', symbol[:m.start()]))


def calls(t, obj, fn, start):
    """(offset, target address, our symbol) for every operand that names a function, also through a section symbol."""
    local = {(i, o): name for name, _, _, i, o in obj.funcs}
    for off, kind, sym, addend in fn[2]:
        ref = obj.referent(sym, addend + 4)
        name = local.get(ref[:2]) if ref else sym.name
        if name:
            dest = start + off + 4 + struct.unpack('<i', t.read(start + off, 4))[0]
            yield off, t.rel.get(dest) if kind in census.GOT else dest, name


def reached(t, objdir, plan):
    """{(address, mangled symbol): 'caller+offset'} closed over credited windows."""
    found = census.candidates(t, objdir, plan['crate'])
    flat = sorted({f[0] for rows in found.values() for _, f in rows})
    names = dict(zip(flat, census.demangle(flat)))
    queue, out = [], {}
    for a, rows in found.items():
        for obj, fn in rows:
            if 'dex::' not in names[fn[0]]:
                continue
            _, bad, text = census.operand_check(t, obj, fn, a)
            if not bad and census.attribution(names[fn[0]], plan, text)[0] == 'dex-registry':
                queue.append((a, obj, fn))
    while queue:
        a, obj, fn = queue.pop()
        for off, dest, symbol in calls(t, obj, fn, a):
            if (dest, symbol) in out or dest not in found:
                continue
            for other, g in found[dest]:
                if g[0] == symbol and not census.operand_check(t, other, g, dest)[1]:
                    out[dest, symbol] = f'{a:#x}+{off:#x}'
                    queue.append((dest, other, g))
                    break
    return out


def write(objdir):
    plan = json.loads((HERE / 'plan.json').read_text(encoding="utf-8"))
    t = census.Target()
    link = reached(t, objdir, plan)
    check, attribute, current = census.operand_check, census.attribution, []

    def operand_check(t, obj, fn, start):
        current[:] = [start, fn[0]]
        return check(t, obj, fn, start)

    def attribution(symbol, plan, text):
        result = attribute(symbol, plan, text)
        if result[0] != 'dex-registry' and is_reader(symbol) and tuple(current) in link:
            return 'dex-registry', None
        # Library code counts only where a credited reader calls that exact address for the same symbol.
        return result if result[0] == 'dex-registry' or tuple(current) in link else (None, None)
    census.operand_check, census.attribution = operand_check, attribution
    census.write(objdir)
    census.operand_check, census.attribution = check, attribute
    doc = json.loads((HERE / 'census.json').read_text(encoding="utf-8"))
    by = {}
    for (a, _), where in link.items():
        by.setdefault(a, where)
    for w in doc['windows']:
        if w['start'] in by:
            w['called_from'] = by[w['start']]
    (HERE / 'census.json').write_text(json.dumps(doc, separators=(',', ':')) + '\n', encoding="utf-8")


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--write', metavar='OBJDIR')
    p.add_argument('--rebuild', metavar='OBJDIR')
    a = p.parse_args()
    if a.write:
        write(a.write)
    d = census.verify(a.rebuild)
    print('verified', d['windows_total'], 'windows', d['bytes_total'], 'bytes', d['raw_equal_bytes'], 'raw-equal')
