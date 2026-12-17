"""Run from an offline repository snapshot containing the model under tools/."""
import sys

sys.path.insert(0, 'tools')
from memtable_iterator_seek_loop_115 import MemtableIteratorSeekLoop, parse_length_prefix


def key(trailer):
    return b'a' + trailer.to_bytes(8, 'little')


prefix = bytes.fromhex('8980808010')
for raw in [prefix, bytes.fromhex('ffffffff7f'), bytes.fromhex('8080808010'),
            bytes.fromhex('8080808080'), b'']:
    try:
        print(raw.hex() or 'empty', parse_length_prefix(raw))
    except (ValueError, IndexError) as error:
        print(raw.hex() or 'empty', type(error).__name__)
entries = [prefix + key(4), b'\x09' + key(7)]
print('selected entry', MemtableIteratorSeekLoop(entries, key(5)).run().entry)
