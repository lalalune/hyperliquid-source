#!/usr/bin/env python3
"""Does the compiled object behind each listed window hold the content that #115 holds at every data operand, and which windows reuse another body?

  audit.py --write    operands.tsv.xz (every field), operands-open.tsv (differs, never compiled), evidence.json.xz, reuse.tsv, audit.json
  audit.py --check    judge every stored content against #115 again, with the corruption controls of the audit

The method and the code are RE-001-node115-five-operand-audit; only the components and the list of owned functions are replaced here.
Contents come from what packets recorded about their own objects. Nothing is compiled, so `not recorded` is open, not a pass.
"""
import json, lzma, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
FIVE = ROOT / 'research/work-items/RE-001-node115-five-operand-audit'
sys.dont_write_bytecode = True


def template(raw):
    """Length of a format_args template (literal pieces with their length in front, 0xc0 for an argument, 0 at the end), or 0."""
    p = 0
    while p < len(raw):
        if raw[p] == 0:
            return p + 1 if p else 0
        if raw[p] == 0xC0:
            p += 1
        elif raw[p] < 0x80 and all(32 <= c < 127 for c in raw[p + 1:p + 1 + raw[p]]):
            p += 1 + raw[p]
        else:
            return 0
    return 0


def load():
    """The modules of the audit, told to look at exchange."""
    for name in ('lib', 'node', 'records', 'engine', 'origin', 'audit', 'reuse', 'spec'):
        sys.modules.pop(name, None)
    sys.path.insert(0, str(FIVE))
    import origin
    rows = [r.split('\t') for r in (HERE / 'inventory.tsv').read_text().splitlines()[1:]]
    mine = {int(r[0], 16): 'exchange' for r in rows if r[2] in ('owned', 'held') and r[9] in ('raw-equal', 'relocation-qualified')}
    origin.COMP = ('exchange',)
    origin.owned = lambda: mine
    full = origin.rows
    # The audit also takes every row that is registered here; those that the list gives to others, or that do not match, are left out.
    origin.rows = lambda: (lambda w, slim: ([x for x in w if x['start'] in mine], slim))(*full())
    import audit
    audit.__file__ = str(HERE / 'audit.py')
    judge, same = audit.judge, 'format template up to its end; the record runs on into the next constant'

    def patient(nd, d, va, start):
        """Some packets recorded a fixed number of bytes: behind a format template the next constant of the harness follows."""
        r = judge(nd, d, va, start)
        if r[0] == audit.N.DIFFERS and d[0] == 'bytes' and (n := template(bytes.fromhex(d[1]))) and nd.read(va, n) == bytes.fromhex(d[1])[:n]:
            return audit.N.EQUAL, same
        return r
    audit.judge = patient
    return audit


def write():
    a = load()
    a.collect(pack=HERE)
    (HERE / 'findings.tsv.xz').replace(HERE / 'operands.tsv.xz')
    (HERE / 'notable.tsv').replace(HERE / 'operands-open.tsv')
    (HERE / 'counts.json').replace(HERE / 'audit.json')


def check():
    """a.check() reads evidence, findings and counts beside its own file: give it the names it expects."""
    import tempfile
    a = load()
    with tempfile.TemporaryDirectory() as t:
        for here, there in (('operands.tsv.xz', 'findings.tsv.xz'), ('evidence.json.xz', 'evidence.json.xz'), ('audit.json', 'counts.json')):
            (Path(t) / there).write_bytes((HERE / here).read_bytes())
        a.__file__ = t + '/audit.py'
        a.check()
        import reuse
        reuse.check(HERE / 'reuse.tsv')


if __name__ == '__main__':
    if sys.argv[1:] == ['--write']:
        write()
    elif sys.argv[1:] == ['--check']:
        check()
    else:
        raise SystemExit(__doc__)
