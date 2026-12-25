"""Build the missing-tracker default on a scratch copy of the typed state decoder."""
from pathlib import Path
import sys

p = Path(sys.argv[1])
source = p.read_text()
changes = [
    ('SignatureTracker(VoteTrackerInner { name: "advt".to_string(), '
     'hsc: HardQuorum { q: 2.0 / 3.0, i: 0.0 }, i: L1Map::default() })',
     'SignatureTracker(VoteTracker::new("at", HardQuorum { q: 0.5, i: 0.99 }).0)'),
    ("adu: Duration(10.0)", "adu: Duration::default()"),
]
for before, after in changes:
    if source.count(before) != 1:
        raise ValueError(before)
    source = source.replace(before, after)
p.write_text(source)
