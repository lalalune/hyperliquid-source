"""RE-001 #3914. Isolate the Serde name in two builds of the same state readers."""
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
B = runpy.run_path(str(HERE/'tracker_build.py'))
BASE = 'RE-001-node115-state-json-readers/harness'
EDITS = runpy.run_path(str(HERE.parent/'RE-009-node115-abci-tracker-json/harness.py'))['EDITS']


def replace(file, edits):
    text = file.read_text()
    for old, new in edits:
        if text.count(old) != 1:
            raise ValueError(old)
        text = text.replace(old, new)
    file.write_text(text)


def prepare(folder, tag):
    dest = B['stage'](folder, tag, harness=BASE)
    edits = list(EDITS)
    if tag == 'abcr':
        name = 'pub struct VoteTrackerInner<'
        edits.append((name, '#[serde(rename = "RawSignatureTracker")] '+name))
    replace(dest/'l/src/lib.rs', edits)
    if tag == 'named':
        src = dest/'l/src/lib.rs'
        text = src.read_text()
        if text.count('VoteTrackerInner') != 5:
            raise ValueError('tracker name')
        src.write_text(text.replace('VoteTrackerInner', 'RawSignatureTracker'))
        replace(dest/'l/src/bridge.rs', [('VoteTrackerInner', 'RawSignatureTracker')])
    replace(dest/'Cargo.toml', [(str(B['VENDOR']/'memchr-2.8.3'), str(B['JSON'].parent/'memchr-2.8.2'))])
    entry = 'name = "memchr"\nversion = "2.8.3"'
    replace(dest/'Cargo.lock', [(entry, entry.replace('2.8.3', '2.8.2'))])
    return dest


if __name__ == '__main__':
    folder = Path(sys.argv[1]).resolve()
    folder.mkdir(exist_ok=True)
    for tag in ('abcj', 'abcr', 'named'):
        B['build'](folder, tag, prepare=prepare)
