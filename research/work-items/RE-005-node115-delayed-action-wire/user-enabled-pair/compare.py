"""Check both user/enabled call sites against the same body and boolean writer."""
from pathlib import Path
import runpy

root = Path(__file__).resolve().parent.parent
common = runpy.run_path(str(root / 'user-abstraction-selector/compare.py'))
common['driver']['dump'](0x226a340)
common['driver']['dump'](0x25eab50)
for slot, name in [(73, b'userDexAbstraction'), (76, b'userPortfolioMargin')]:
    common['check'](slot, name, 0x240d140, 2, 60)
