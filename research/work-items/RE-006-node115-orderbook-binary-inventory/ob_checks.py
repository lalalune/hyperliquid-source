"""Checks behind `decide.py --check` and `measure.py --check`. Every control changes one input and must change the answer."""
import collections, copy, json, sys

import decide as I


def need(ok, what):
    print(('ok    ' if ok else 'FAIL  ') + what, flush=True)
    if not ok:
        raise SystemExit(1)


def glue(b, a, md, rules, depth=0):
    """'' if the body is drop glue: one argument, no stores beyond a few, no line, name or text, and every callee releases memory, raises or is glue too."""
    # sdallocx, panic_in_cleanup, unwrap_failed (inside the BTree iterator of the standard library), _Unwind_Resume
    if a in (0x635de30, 0x1680cab, 0x1680c10, 0x63f0a50):
        return ''
    if a not in b.size or depth > 9:
        return 'calls %#x' % a
    if b.names[a] or b.types[a] or b.texts[a] or b.first_party(a):
        return '%#x holds a name, text or line' % a
    if not depth and (why := rules.glue_error(md, b.image.read('.text', a, b.size[a]), a)):
        return why
    to = [b.image.relative.get(x[2]) if b.image.inside('.got', x[2], 8) else x[2] for x in b.row[a].calls]
    return next((why for t in to if t != a and (why := glue(b, t, md, rules, depth + 1) if t else 'import')), '')


def decisions():
    b = I.features.Binary()
    import capstone, importlib.util
    at = importlib.util.spec_from_file_location('ownership_rules_check', I.RULES / 'check.py')
    rules = importlib.util.module_from_spec(at)
    at.loader.exec_module(rules)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    need(not any(glue(b, a, md, rules) for a in I.spec.GLUE), '%d leads are drop glue by the body' % len(I.spec.GLUE))
    need(glue(b, 0x5a10870, md, rules), 'control: the TWAP start 0x5a10870, which calls one of them, is not drop glue')
    sys.path.insert(0, str(I.W / 'RE-004-node115-fees-independent-review/scripts'))
    from elfown import Elf
    other = Elf(str(I.features.scan.TARGET))
    need(sorted(f[:2] for f in other.fdes() if other.where(f[0]) == '.text') == [(r.start, r.end) for r in b.rows],
         '%d function extents equal the independent .eh_frame reader of the fees review' % len(b.rows))
    need(all(r.decoded for r in b.rows), 'every function decodes to its last byte')
    saved = I.table(I.HERE / 'inventory.tsv')
    owners = {int(r['start'], 16): r['owner_on_main'] for r in saved if r['owner_on_main']}

    class Known(dict):
        """The table keeps the owners of its own rows only. Any other function has a window, or it would be in the table."""
        def __contains__(self, a):
            return super().__contains__(a) or a not in rows
    rows = {int(r['start'], 16): r for r in saved}
    d = I.Decider(b, Known(owners))
    now, keep = d.table(), [[r[k] for k in I.KEY] for r in saved]
    # `counted_by` follows the lists of other components, and those change: a difference there is reported, not refused.
    lists = I.KEY.index('counted_by')
    drop = lambda t: [r[:lists] + r[lists + 1:] for r in t]  # noqa: E731
    need(drop(now) == drop(keep), '%d decisions are reproduced from the binary, the published tables and the recorded owners' % len(now))
    moved = [r[0] for r, k in zip(now, keep) if r[lists] != k[lists]]
    print('note  other landed lists count %d functions differently than when the tables were made: %s' % (len(moved), ' '.join(moved[:12]) or 'none'))
    summary = json.loads((I.HERE / 'summary.json').read_text())
    summary.pop('registry_commit')
    need(I.summarize(saved) == summary, 'summary.json follows from inventory.tsv')
    for name, t in I.outputs(saved).items():
        need(t == (I.HERE / name).read_text(), name + ' follows from inventory.tsv')
    need(all(r['decision'] != I.ME or r['strength'] in ('strong', 'probable') for r in saved), 'no weak row is decided as orderbook')
    need(all(r['owner_on_main'] == I.ME for r in saved if r['decision'] == 'held'), 'every held function is registered under orderbook')
    need(all(not r['owner_on_main'] for r in saved if r['decision'] in ('lead', 'undecided')), 'every lead and every undecided function has no exact owner on main')

    # Corruption controls
    changed = copy.copy(b)
    changed.types = {a: () for a in b.types}
    e = I.Decider(changed, Known(owners))
    lost = [a for a in d.signs if d.signs[a][3].startswith('derive text') and e.owner(a) != d.owner(a)]
    need(len(lost) > 100, 'control: without derive texts %d signs are lost' % len(lost))
    changed = copy.copy(b)
    changed.locations = {a: () for a in b.locations}
    own = [a for a, s in d.signs.items() if s[1] == 'R5a']
    e = I.Decider(changed, Known(owners))
    need(own and all(e.signs.get(a, ('', ''))[1] != 'R5a' for a in own), 'control: without Locations none of the %d functions with an own source line is found by it' % len(own))
    travel = [a for a in b.starts if {x[:2] for x in b.first_party(a)} & I.spec.TRAVEL and not {x for x in d.files(a) if x[0].startswith(I.spec.FILES)} - I.spec.TRAVEL]
    need(travel and all(d.signs.get(a, ('', ''))[1] != 'R5a' for a in travel), 'control: the travelling lines alone decide none of %d functions' % len(travel))
    one = [dict(r) for r in saved]
    next(r for r in one if I.counted(r))['decision'] = 'library'
    need(I.summarize(one) != summary, 'control: one changed decision changes the count')
    need(drop(now[1:]) != drop(keep), 'control: a dropped row is noticed')


def measured():
    import measure as M
    if I.Path(M.__file__).resolve().parent != I.HERE:
        raise SystemExit('measure.py of another packet was loaded')
    b, starts = I.features.Binary(), M.owned()
    for a in starts:
        mine = {to for _, to, _ in M.decode(b, a)}
        scan = {x[2] for x in b.row[a].calls} | {x[2] for x in b.row[a].refs}
        if scan != mine:
            need(False, 'the two decodes of %#x find the same addresses: %s' % (a, ' '.join('%#x' % x for x in sorted(scan ^ mine)[:5])))
    need(True, 'the two decodes of the %d functions find the same addresses' % len(starts))
    places = M.Places(b)
    found = M.references(b, starts, places)
    rows = [r for r in I.table(I.HERE / 'inventory.tsv') if I.counted(r)]
    data, calls, unwind, fields = (M.rows_of(n) for n in ('data.tsv', 'calls.tsv', 'unwind.tsv', 'fields.tsv'))
    need([[' '.join(v.split()) for v in r[:5]] for r in M.data_table(b, found[0], M.Cover([]))] == [r[:5] for r in data], '%d addresses in %s are reproduced' % (len(data), ', '.join(M.PARTS)))
    need([r[:4] for r in M.call_table(found[1], found[4], {})] == [r[:4] for r in calls], '%d called or referenced functions are reproduced' % len(calls))
    again = collections.defaultdict(list)
    for r in fields:
        again[int(r[0], 16)].append((int(r[1]), int(r[2]), r[3], r[4]))
    need([r[:8] for r in M.field_table(b, places, again, {}, M.Cover([]))] == [r[:8] for r in fields], 'the destinations of %d open fields are reproduced; %d sit on no operand' % (len(fields), sum(not r[6] for r in fields)))
    want = json.loads((I.HERE / 'measure.json').read_text())
    need(M.numbers(rows, unwind, data, calls, fields, M.extras(found, data)) == want, 'measure.json follows from the tables and the binary')
    live = {w[2]: w for w in M.windows()}
    bad = [r[1] for r in data if r[5] and not (r[5] in live and live[r[5]][0] <= int(r[1], 16) < live[r[5]][0] + live[r[5]][1])]
    need(not bad, 'every recorded data window is registered in this checkout and holds its address')
    fresh = {r[0]: r[3] for r in M.unwind_table(rows)}
    need(all(fresh[r[0]] in M.GOOD for r in unwind if r[3] in M.GOOD), 'every recorded unwind verdict `equal` or `padding` holds in this checkout')
    need(set(fresh) == {r[0] for r in unwind}, 'every counted function has an unwind row')

    # Corruption controls
    fewer = M.references(b, starts[1:], places)
    need([r[:4] for r in M.call_table(fewer[1], fewer[4], {})] != [r[:4] for r in calls], 'control: one missing function changes the call table')
    cut = [list(r) for r in data]
    cut[next(i for i, r in enumerate(cut) if r[5])][5] = ''
    need(M.numbers(rows, unwind, cut, calls, fields, M.extras(found, cut)) != want, 'control: one missing data window changes the totals')
    worse = [list(r) for r in unwind]
    worse[next(i for i, r in enumerate(worse) if r[3] == 'equal')][3] = 'no verdict'
    need(M.numbers(rows, worse, data, calls, fields, M.extras(found, data)) != want, 'control: one changed unwind verdict changes the totals')
