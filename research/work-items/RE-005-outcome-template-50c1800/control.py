"""Hold codegen units at two and change only the string helper's inline hint."""
from pathlib import Path
import sys
import census as C


def read(folder):
    deps = Path(folder) / C.R.TRIPLE / 'release/deps'
    return C.next_one((code, fields)
                      for path in deps.glob('indented-*.o')
                      if path.read_bytes()[:4] == b'\x7fELF'
                      for name, code, fields in C.R.read_object(path)[0]
                      if '8template17h' in name)


normal, forced = map(read, sys.argv[1:])
positive = (C.HERE/'bodies.bin').read_bytes()
delta = [i for i, (a, b) in enumerate(zip(positive, normal[0], strict=True)) if a != b]
C.require(delta == list(range(868, 877)), 'two-unit instruction order')
C.require(all(not f['offset'] <= i < f['offset']+4 for i in delta for f, _ in normal[1]), 'mask')
print('Rejected equal-length two-unit build at fixed offsets', delta)
print('four units', positive[868:877].hex(), 'two units', normal[0][868:877].hex())
C.require(len(forced[0]) == 1771 and len(normal[1]) == len(forced[1]) == 43, 'control')
C.require(normal[1][2][1][1].split('17h')[0] == forced[1][2][1][1].split('17h')[0]
          and 'format_escaped_str_contents' in normal[1][2][1][1], 'escape call')
for name, (body, fields) in zip(('normal', 'forced'), (normal, forced)):
    print(C.R.SHA, name, len(body), C.R.digest(body), 'fields', len(fields))
    offset = fields[2][0]['offset']
    print('First escape call through offset', offset, body[offset-44:offset].hex())
print('Rejected forced inline by extent.')
