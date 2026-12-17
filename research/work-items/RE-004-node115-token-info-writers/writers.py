"""Census of the record writers in this packet. The comparison code is that of RE-008-alt-state-decoders/census.py.

writers.py --write OBJDIR | --register | --verify [--rebuild OBJDIR] | --links OBJDIR | --near OBJDIR
"""
import argparse, collections, json, re, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-008-alt-state-decoders'))
import census as C

C.HERE = HERE


def attribution(symbol, plan, text):
    """(component, dependency). Every writer rebuilt here is a monomorph for a record of the spot token (TokenInfo and the
    types it holds): its field keys and record layout come from these types, so it is credited to the record's component."""
    if plan['crate'] + '::' in symbol:
        return plan['component'], None
    if symbol.endswith('::serialize_field::<core::option::Option<alloc::string::String>>'):
        return plan['component'], None   # TokenInfo.full_name; test_full_name_key checks the key in each body
    return None, None


C.attribution = attribution


def links(objdir):
    """Each call target in #115 next to the callee of the rebuilt body, for every saved window."""
    t = C.Target()
    label = {w['start']: w['label'] for w in C.byte_progress.load_registry(C.ROOT)['windows'] if w.get('target') == 'node115'}
    doc = json.loads((HERE / 'census.json').read_text())
    fresh = C.candidates(t, objdir, doc['crate'])
    pairs = collections.defaultdict(collections.Counter)
    for w in doc['windows']:
        a = w['start']
        obj, fn = next((o, f) for o, f in fresh[a] if C.demangle([f[0]])[0][:400] == w['symbol'])
        for off, kind, sym, addend in fn[2]:
            dest = a + off + 4 + struct.unpack('<i', t.read(a + off, 4))[0] - 4 - addend
            if kind in C.GOT:
                dest = t.rel.get(dest)
            if dest in t.fde:
                pairs[C.demangle([sym.name])[0][:170] or 'local'][dest] += 1
    for name in sorted(pairs):
        print(name)
        for dest, n in sorted(pairs[name].items()):
            print(f'    {dest:#x} {t.fde[dest] - dest} B x{n}  {label.get(dest, "not registered")[:130]}')


NEAR = (
    (0x274b060, r'^<token_info::exch::Annotation as .*FallibleWriter|^<token_info::Annotation as .*FallibleWriter'),
    (0x3be1ca0, r'^<token_info::exch::Annotation as .*FallibleWriter|^<token_info::Annotation as .*FallibleWriter'),
    (0x5177db0, r'^<token_info::exch::Annotation as .*FallibleWriter|^<token_info::Annotation as .*FallibleWriter'),
)

def near(objdir):
    """Writers that do not match: both sizes, and the differing instructions when the lengths agree."""
    import capstone
    t, md = C.Target(), capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for a, pat in NEAR:
        obj, fn = next((o, f) for o in map(C.Obj, C.objects(objdir, 'token_info')) for f in o.funcs
                       if re.search(pat, C.demangle([f[0]])[0]))
        body, target = fn[1], t.read(a, t.fde[a] - a)
        print(f'{a:#x} #115 {len(target)} B, rebuilt {len(body)} B')
        if len(body) == len(target):
            masked = {o + i for o, *_ in fn[2] for i in range(4)}
            for x, y in zip(md.disasm(body, 0), md.disasm(target, 0)):
                if x.address != y.address or any(body[i] != target[i] for i in range(x.address, x.address + x.size) if i not in masked):
                    print(f'    +{x.address:#x} rebuilt {x.mnemonic} {x.op_str} | #115 {y.mnemonic} {y.op_str}')


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--write', metavar='OBJDIR')
    p.add_argument('--register', action='store_true')
    p.add_argument('--verify', action='store_true')
    p.add_argument('--rebuild', metavar='OBJDIR')
    p.add_argument('--links', metavar='OBJDIR')
    p.add_argument('--near', metavar='OBJDIR')
    a = p.parse_args()
    if a.write:
        C.write(a.write)
    if a.register:
        C.register()
    if a.verify:
        d = C.verify(a.rebuild)
        print('verified', d['windows_total'], 'windows', d['bytes_total'], 'bytes', d['raw_equal_bytes'], 'raw-equal')
    if a.links:
        links(a.links)
    if a.near:
        near(a.near)
