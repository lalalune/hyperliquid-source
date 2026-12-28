"""Retain two standard library calls in main, leaving both scan implementations intact."""
from pathlib import Path
import sys

path = Path(sys.argv[1])
source = path.read_text(encoding="utf-8")
entry = 'fn main() {'
if source.count(entry) != 1:
    raise ValueError('scan fixture entry')
extras = '''
    black_box(<std::collections::btree_set::IntoIter<u64> as Iterator>::next as fn(&mut _)->_);
    black_box(<std::collections::btree_set::IntoIter<String> as Iterator>::next as fn(&mut _)->_);
'''
path.write_text(source.replace(entry, entry + extras) + '\n\n', encoding="utf-8")
