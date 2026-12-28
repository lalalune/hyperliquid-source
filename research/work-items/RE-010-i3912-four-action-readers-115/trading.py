"""Use the second band with serde_json 1.0.152 and the node's source prefixes."""
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
builder = runpy.run_path(str(HERE.parent/'RE-001-i3914-reader-operands-115/build.py'))
name = 'trading-state'
builder['H']['BUILDS'][name][1].extend(['--features', 'alt_trading_json_decode/second'])
out = Path(sys.argv[1]).resolve()
out.mkdir(exist_ok=True)
builder['build'](out, name)
