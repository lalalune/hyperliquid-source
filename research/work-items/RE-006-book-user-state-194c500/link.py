"""RE-006 #3915. Link six Book UserStateSerde decoders, retaining the original compiler candidates."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
sys.path.insert(0, str(ITEMS/'RE-010-i3919-exchange-decoder-links'))
import rebuild as links
from rules import extend
from paths import SPOT, PERP
links.Linker = extend(links)

def inputs():
    s = json.loads((HERE/'symbols.json').read_text())
    windows = json.loads((HERE/'previous.json').read_text())['windows']
    rows = []
    assert {w["start"] for w in windows} == set(SPOT) | set(PERP)
    for w in windows:
        market = "SpotMarket" if w["start"] in SPOT else "PerpMarket"
        rows.append(dict(id=w['id'], body_sha256=w['source']['body_sha256'], **s['variants'][market]))
    return dict(windows=rows, bodies=s['bodies']), windows

links.inputs = inputs
links.HERE = HERE
links.REL = HERE.relative_to(Path.cwd()).as_posix()
if __name__ == '__main__':
    links.main()
