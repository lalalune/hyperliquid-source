#!/usr/bin/env python3
"""Points 3 and 5, and the wrong-type question: does the compiled object behind a counted window hold what #115 holds at every data operand, and is a reused
compiled body backed by anything besides its shape? The method and all code are those of RE-001-node115-five-operand-audit; only the windows differ.

  operands.py --collect   (after decide.py --write) packets and registry -> evidence.json.xz, findings.tsv.xz, notable.tsv, reuse.tsv, counts.json; and placed.tsv
  operands.py --check     judge the stored contents against #115 again and run the controls of that audit

No harness was compiled for this packet, so a field without recorded content is open, not a pass. New code, MIT.
"""
import csv, functools, os, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'research/work-items/RE-001-node115-five-operand-audit'))
import origin  # noqa: E402

ME = 'orderbook'


def counted():
    with (HERE / 'inventory.tsv').open() as f:
        return {int(r['start'], 16): r for r in csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE) if r['decision'] in (ME, 'held', 'lead') and not r['counted_by']}


@functools.cache
def rows():
    """The registered windows of the counted functions, and the whole registry reduced to what reuse.py reads."""
    want, W, slim = counted(), [], []
    for w in origin.bp.load_registry(origin.lib.ROOT)['windows']:
        if w['target'] != 'node115':
            continue
        slim.append({**{k: w[k] for k in origin.KEEP if k in w}, 'oldest': origin.origin(w)[2]})
        if w['start'] in want and w.get('comparison_mode') != 'extent-mismatch':
            W.append({**w, 'component': ME, 'scope': 'registered' if w['component'] == ME and not w.get('dependency') else 'inventory'})
    return W, slim


def patched():
    """The audit module with this packet's windows; its --check reads the evidence beside this file."""
    os.environ.pop('REG_CACHE', None)
    origin.COMP, origin.rows = (ME,), rows
    import audit
    import reuse
    audit.COMP, audit.rows, audit.__file__ = (ME,), rows, __file__
    return audit, reuse


if __name__ == '__main__':
    audit, reuse = patched()
    if sys.argv[1:] == ['--collect']:
        import ob_placed
        ob_placed.collect(audit.E, origin.F, rows()[0])
        audit.collect(pack=HERE)
    elif sys.argv[1:] == ['--check']:
        import ob_placed
        ob_placed.check(audit.E)
        audit.check()
        reuse.check(HERE / 'reuse.tsv')
    else:
        raise SystemExit(__doc__)
