#!/usr/bin/env python3
"""stage.py OUT: copy the harness of RE-010-i3919-exchange-state-readers and apply the one source change of this packet."""
import re
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / 'RE-010-i3919-exchange-state-readers/harness'
# The node's readers have a landing pad for the clock call of the default `sog`, so that callee can unwind:
# a time before 1970 is an error there, not zero.
OLD = 'std::hint::black_box(self.0 .0.and_utc().timestamp_millis().max(0) as u64)'
NEW = 'u64::try_from(std::hint::black_box(self.0 .0.and_utc().timestamp_millis())).unwrap()'


def stage(out):
    shutil.copytree(BASE, out, ignore=shutil.ignore_patterns('target'))
    top = out / 'Cargo.toml'
    top.write_text(re.sub(r'path = "((?:\.\./)+[^"]+)"', lambda m: f'path = "{(BASE / m[1]).resolve()}"', top.read_text()))
    path = out / 'l/src/misc.rs'
    text = path.read_text()
    assert text.count(OLD) == 1
    path.write_text(text.replace(OLD, NEW).replace('earlier times count as zero', 'earlier times are an error'))


if __name__ == '__main__':
    stage(Path(sys.argv[1]).resolve())
