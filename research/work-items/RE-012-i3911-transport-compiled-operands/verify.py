#!/usr/bin/env python3
"""What compiled code shows about the operands of the transport functions of node #115 (#3911).

  verify.py          check bindings.tsv and open.tsv against #115, count, and run the corrupted controls
  verify.py --write  write open.tsv: the fields that are read from #115 and that no compiled object supports

The function list, the decoder and the record of how each field was placed are those of closure.py in
RE-012-i3911-transport-identity-closure. The binary is parsed, never run. Nothing is compiled here; bindings.py does that.
"""
from collections import Counter
import csv
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-i3911-transport-identity-closure'))
import closure  # noqa: E402

READ = 'read'  # closure.py: read from #115, nothing else than the operand's type supports it
KINDS = {'code': {'function'}, 'jemalloc': {'function'}, 'import': {'import'}, 'data': {*closure.DATA, '.bss'}}
OPEN = 'function field destination kind compiled_name'.split()


def require(good, text):
    if not good:
        raise ValueError(text)


def rows(name):
    with (HERE / name).open() as f:
        return list(csv.DictReader(f, delimiter='\t'))


class Operands:
    """The operands that leave a function, from its bytes in #115."""

    def __init__(self, world):
        self.world, self.held = world, {}

    def of(self, start):
        if start not in self.held:
            size = self.world.image.starts.get(start)
            require(size, f'{start:#x} is not the start of a function')
            body, found = self.world.image.read(start, size), {}
            for field, (form, after, _) in closure.engine.decode(body, start)[0].items():
                if form in ('rip', 'branch'):
                    to = start + after + struct.unpack_from('<i', body, field)[0]
                    if not start <= to < start + size:
                        found[field] = closure.destination(self.world, to)
            self.held[start] = found
        return self.held[start]


def check(operands, table):
    """Every row names an operand of #115 and the destination that this operand has there."""
    world, seen = operands.world, set()
    for r in table:
        start, field, at = int(r['function'], 16), int(r['field']), f"{r['function']}+{r['field']}"
        require((start, field) not in seen, f'{at}: two rows')
        seen.add((start, field))
        if r['via'] == 'tls':
            held, = struct.unpack('<i', world.image.read(start + field, 4))
            require(held == int(r['dest']) < 0, f'{at}: thread-local offset {held}')
            continue
        require(field in operands.of(start), f'{at}: no operand that leaves the function')
        to, kind = operands.of(start)[field]
        require(not r['proof'] or kind in KINDS[r['proof']], f"{at}: {r['proof']} for {kind}")
        if kind == 'import':
            require(r['dest'] == to, f"{at}: {r['dest']}, #115 has {to}")
            continue
        named = int(r['dest'], 16)
        inside = kind in ('.data', '.data.rel.ro') and named < to and world.cover(named) is not None and \
            world.cover(named) is world.cover(to)  # a field of a static or table that the compiled symbol names
        require(named == to or inside, f"{at}: {r['dest']}, #115 has {to:#x}")


def count(operands, table):
    """(support on main, what compiled code shows) -> fields, over the counted functions; and the rows of open.tsv."""
    world, support = operands.world, closure.supports()
    bound = {(int(r['function'], 16), int(r['field'])): r for r in table}
    total, left = Counter(), []
    for start, _, _ in world.counted:
        for field, (to, kind) in sorted(operands.of(start).items()):
            r, basis = bound.get((start, field)), support.get((start, field), 'own packet')
            shown = r['proof'] if r and r['proof'] else 'name only' if r else 'no build'
            if shown == 'code' and len(world.image.copies(to)) > 1:
                shown = 'code, one of several copies'
            total[basis, shown] += 1
            if basis == READ and shown in ('name only', 'no build'):
                left.append(dict(function=hex(start), field=str(field), destination=hex(to) if isinstance(to, int) else to,
                                 kind=kind, compiled_name=r['name'] if r else ''))
    return total, left


def report(total):
    shown = ['code', 'code, one of several copies', 'data', 'import', 'jemalloc', 'name only', 'no build']
    yield '\t'.join(['support on main', *shown, 'all'])
    for basis in sorted({b for b, _ in total}):
        line = [total[basis, s] for s in shown]
        yield '\t'.join(map(str, [basis, *line, sum(line)]))
    line = [sum(n for (_, x), n in total.items() if x == s) for s in shown]
    yield '\t'.join(map(str, ['all', *line, sum(line)]))


def controls(operands, table):
    def changed(pick, **new):
        i = next(i for i, r in enumerate(table) if pick(r))
        return table[:i] + [dict(table[i], **{k: f(table[i][k]) for k, f in new.items()})] + table[i + 1:]

    cases = {
        'a callee 16 bytes further': changed(lambda r: r['proof'] == 'code', dest=lambda d: hex(int(d, 16) + 16)),
        'a constant 8 bytes further': changed(lambda r: r['proof'] == 'data', dest=lambda d: hex(int(d, 16) + 8)),
        'another import': changed(lambda r: r['proof'] == 'import', dest=lambda d: d + 'x'),
        'a field one byte further': changed(lambda r: r['proof'], field=lambda f: str(int(f) + 1)),
        'a callee called data': changed(lambda r: r['proof'] == 'code', proof=lambda p: 'data'),
        'a thread-local offset off by eight': changed(lambda r: r['via'] == 'tls', dest=lambda d: str(int(d) + 8)),
        'a row twice': table + table[:1],
    }
    for name, bad in cases.items():
        try:
            check(operands, bad)
        except ValueError:
            print(f'control: {name}: rejected')
        else:
            raise SystemExit(f'control: {name}: ACCEPTED')


def main():
    operands, table = Operands(closure.World()), rows('bindings.tsv')
    check(operands, table)
    total, left = count(operands, table)
    lines = ['\t'.join(OPEN)] + ['\t'.join(r[c] for c in OPEN) for r in left]
    if '--write' in sys.argv[1:]:
        (HERE / 'open.tsv').write_text('\n'.join(lines) + '\n')
    print(f"{len(table)} rows agree with #115, {sum(r['via'] == 'tls' for r in table)} of them thread-local offsets")
    print('\n'.join(report(total)))
    kept = {(r['function'], r['field']) for r in rows('open.tsv')}
    new = [r for r in left if (r['function'], r['field']) not in kept]
    print(f'{len(left)} fields are read from #115 and have no compiled support; {len(new)} of them are not in open.tsv')
    controls(operands, table)
    print('PASS')


if __name__ == '__main__':
    main()
