"""Export both scanner contexts and their actual post-ThinLTO callees without the capture."""
from pathlib import Path
from struct import unpack_from
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-009-i3910-home-placement'))
from extract import LITERALS, ROLES, check, elf, frame, function, relas, symbols

CALLERS = {'scan': ('4scan', 2960), 'inline': ('5exact', 3467), 'select': ('5exact', 518)}


def unwind(file, name):
    # Leaf functions may have zR CIEs without an LSDA or personality.
    if file.get_section_by_name('.gcc_except_table.' + name):
        return frame(file, name)
    data = file.get_section_by_name('.eh_frame').data()
    pos, = (p - 8 for p, k, a, n, *_ in relas(file, '.eh_frame')
            if (k, a, n) == (2, 0, '.text.' + name))
    cie = pos + 4 - unpack_from('<I', data, pos + 4)[0]

    def record(p):
        n = unpack_from('<I', data, p)[0] + 4
        check(0 <= p and 4 < n <= len(data) - p, 'frame extent')
        return data[p:p+n].hex()

    check(data[pos+16] == 0, 'unexpected frame augmentation')
    return dict(cie=record(cie), fde=record(pos), lsda='')


def section(paths, name, roles=None):
    file, body, refs = function(paths, name)
    raw = body.data()
    fields = []
    for p, k, a, n, *_ in refs:
        check(k in (2, 4, 9) and raw[p:p+4] == bytes(4), name)
        fields.append([p, k, a, roles[n] if roles else n])
    return dict(symbol=name, raw=raw.hex(), fields=fields, **unwind(file, name))


def caller(paths, key):
    fragment, size = CALLERS[key]
    name, = (n for n in paths if '15checkpoint_scan' + fragment + '17h' in n
             and function(paths, n)[1]['sh_size'] == size)
    file, text, fields = function(paths, name)
    names = dict(zip(dict.fromkeys(f[3] for f in fields), ROLES[key].split(), strict=True))
    row = section(paths, name, names)
    row['symbols'] = syms = {}
    for p, k, a, label, sec, at in fields:
        role = names[label]
        if role in syms:
            continue
        sym = syms[role] = dict(name=label)
        if role in LITERALS:
            raw = sec.data()[at:]
            if sec.name == '.rodata.str1.1':
                raw = raw[:raw.index(0) + 1]
            sym['literal'] = raw.hex()
        elif sec and sec.name.startswith('.data'):
            sym['data'] = sec.data()[at:].hex()
        target = label.removeprefix('.text.')
        if target in paths:
            candidates = paths[name] if sec else paths[target]
            sym['function'] = section({target: candidates}, target)
    return row


def strings(directory, names):
    """Resolve the cross-object core punctuation, padding vtable and method symbols."""
    payloads = {}
    for path in sorted(directory.glob('*.rcgu.o')):
        file = elf(path)
        table = file.get_section_by_name('.symtab')
        for sym in table.iter_symbols():
            if sym.name not in names or sym['st_shndx'] == 'SHN_UNDEF':
                continue
            sec = file.get_section(sym['st_shndx'])
            at, size = sym['st_value'], sym['st_size']
            check(sym.name not in payloads and size > 0, 'ambiguous data symbol')
            data = sec.data()[at:at + size]
            fields = [[p-at, k, a, n] for p, k, a, n, *_ in relas(file, sec.name)
                      if at <= p < at + size]
            payloads[sym.name] = dict(raw=data.hex(), fields=fields)
    check(set(payloads) == names, 'missing formatter constant')
    return payloads


def formatting(paths, directory, set_symbol):
    fmt = section(paths, set_symbol)
    entry, = (n for _, k, _, n in fmt['fields'] if k == 4)
    check('DebugSet7entries17h' in entry, 'set call')
    writer = section(paths, entry)
    calls = {n for _, k, _, n in writer['fields'] if k == 4}
    check(len(calls) == 2, 'entry writer call targets')
    quote, = (n for n in calls if 'fmt..Debug' in n)
    step, = (n for n in calls if 'btree..map..Iter' in n)
    symbols = {n for row in (fmt, writer) for _, k, _, n in row['fields'] if k == 2}
    constants = strings(directory, symbols)
    methods = {n: section(paths, n) for s in constants.values() for _, _, _, n in s['fields']}
    check(len(methods) == 3, 'padding method count')
    return dict(set=fmt, entries=writer, quote=section(paths, quote),
                step=section(paths, step), constants=constants, methods=methods)


def collect(directory):
    folder = directory / 'objects'
    paths = symbols(folder)
    calls = {key: caller(paths, key) for key in CALLERS}
    helpers = {}
    for row in calls.values():
        for role, sym in row['symbols'].items():
            if 'function' not in sym:
                continue
            helper = sym.pop('function')
            check(helpers.setdefault(role, helper) == helper, 'different codegen copies ' + role)
    check(helpers.pop('scan') == {k: v for k, v in calls['scan'].items() if k != 'symbols'} |
          {'fields': [[p, k, a, calls['scan']['symbols'][role]['name']]
                      for p, k, a, role in calls['scan']['fields']]}, 'outlined scan address')
    fmt = formatting(paths, folder, helpers.pop('set')['symbol'])
    return dict(callers=calls, helpers=helpers, formatting=fmt)


if __name__ == '__main__':
    records = collect(Path(sys.argv[1]))
    print(json.dumps(records, sort_keys=True, separators=(',', ':')))
