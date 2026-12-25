#!/usr/bin/env python3
"""Write one variant of src/net-utils/src/lz4.rs into a scratch tree: main (unchanged), lz4-before (the file before
508345cd81, kept here), no-inline (main without the inline attribute on compress_prepend_size)."""
import sys
from pathlib import Path

mode, target = sys.argv[1], Path(sys.argv[2])
text = target.read_text()
if mode == 'lz4-before':
    text = (Path(__file__).resolve().parent / 'lz4-before-508345cd81.rs').read_text()
elif mode == 'no-inline':
    old = chr(35) + '[inline]' + chr(10) + 'pub fn compress_prepend_size'
    assert text.count(old) == 1, 'attribute not found'
    text = text.replace(old, 'pub fn compress_prepend_size')
elif mode != 'main':
    sys.exit('unknown mode ' + mode)
target.write_text(text)
