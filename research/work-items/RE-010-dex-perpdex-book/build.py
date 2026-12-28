"""Reuse the locked PerpDex JSON build, with the p08 Book layout."""
from pathlib import Path
import subprocess
import sys

items = Path('research/work-items')
script = (items/'RE-010-dex-perpdex-json/build.sh').read_text(encoding="utf-8")
anchor = '\nPY\nabi='
assert script.count(anchor) == 1
overlay = """
p = base/'l/src/book.rs'
other = Path('research/work-items/RE-001-node115-p08-book-drop/harness/l/src/book.rs')
def part(text):
    return text[text.rindex('#[derive(De)]', 0, text.index('pub struct OrderCore<')):text.index('pub struct Books<')]
s = p.read_text()
p.write_text(s.replace(part(s), part(other.read_text())))
p = base/'l/src/exch.rs'
p.write_text(p.read_text().replace('#[derive(De)] pub struct CloidTracker',
                                   '#[derive(De, Default)] pub struct CloidTracker'))
"""
root, = sys.argv[1:]
script = script.replace(anchor, overlay + anchor)
script = script.replace('=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"',
                        '=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json '
                        '--remap-path-prefix=$PWD/src/node115-risk-spot-hold-reserve/vendor/'
                        'hashbrown-0.15.2=/home/ubuntu/hl/code_Mainnet/z_vendor/hashbrown-0.15.2"')
subprocess.run(['bash', '-s', '--', root], input=script, text=True, check=True)
