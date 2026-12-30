"""Build the prior tracker probe with a different library name for unwind alignment."""
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
probe = runpy.run_path(str(HERE.parent / 'RE-001-i3914-reader-operands-115/build.py'))
original = probe['H']['stage']


def stage(name, path):
    original(name, path)
    lib = path / 'l/Cargo.toml'
    lib.write_text(lib.read_text(encoding="utf-8") + '\n[lib]\nname = "action_wire_json"\n', encoding="utf-8")
    main = path / 'b/src/main.rs'
    main.write_text(main.read_text(encoding="utf-8").replace('alt_trading_json_decode::', 'action_wire_json::'), encoding="utf-8")


if __name__ == '__main__':
    dest = Path(sys.argv[1]).resolve()
    dest.mkdir(exist_ok=True)
    probe['H']['stage'] = stage
    probe['build'](dest, 'trading-state')
