"""Print the tools/unwind_registry.py verdict of each window of this packet. Run from the repository root."""
import sys
from pathlib import Path
sys.path.insert(0, 'tools')
import unwind_compare_115 as u
import unwind_registry
best = unwind_registry.import_ledgers(u.load_target(), Path('.'))
for line in Path('research/work-items/RE-002-i11364-unwind-sweep-vaults-seqmap-json/results.tsv').read_text(encoding="utf-8").splitlines()[1:]:
    va = int(line.split(chr(9))[0], 16)
    rec = best.get(va)
    print(f'{va:#x}', rec['result'] if rec else '-', rec['evidence'] if rec else '-')
