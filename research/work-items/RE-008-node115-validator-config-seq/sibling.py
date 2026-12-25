"""Negative result: compare body.bin with the 686-byte second-band sibling 0x480e170 at the same operand offsets."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from objects import Image  # noqa: E402

body = (HERE / 'body.bin').read_bytes()
ops = json.loads((HERE / 'records.json').read_text())['operands']
masked = {i for r in ops for i in range(r['offset'], r['offset'] + 4)}
code = Image().read(0x480E170, len(body))
print('0x480e170 first', len(body), 'bytes:', sum(1 for i in range(len(body)) if i not in masked and code[i] != body[i]),
      'differ outside the operands (FDE is 686 bytes)')
