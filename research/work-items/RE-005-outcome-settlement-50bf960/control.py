"""Equal length is insufficient. Locate changed bytes before placement."""
from pathlib import Path
import json
import sys

import census as C

positive = json.loads((C.HERE/'census.json').read_bytes())['compiler']
negative = C.extract(Path(sys.argv[1]))
a, b = [bytes.fromhex(item['code']) for item in (positive, negative)]
differences = [i for i, (x, y) in enumerate(zip(a, b, strict=True)) if x != y]
print(C.R.SHA, 'control extent', len(b), 'object differences', differences)
C.require(positive['fields'] == negative['fields'], 'different relocation records')
C.require(differences == list(range(590, 599)) and all(not (f['offset'] <= i < f['offset']+4)
                              for i in differences for f in positive['fields']), 'negative control')
print('positive', a[min(differences):max(differences)+1].hex())
print('control ', b[min(differences):max(differences)+1].hex())
