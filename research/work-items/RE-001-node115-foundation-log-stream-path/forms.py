"""Build the harness and compare each source form of `stream_path` with node #115 0x15ae430. Static only.

    python3 -B forms.py WORKDIR > forms.log     # WORKDIR must not exist
"""
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-state-encoders'))
import engine  # noqa: E402

TARGET = 0x15ae430
EXPECTED = {'11stream_path17h': (382, True), '10match_form17h': (377, False), '16inline_name_form17h': (377, False)}

image = engine.Image(engine.S.NODE.read_bytes())
target, seen = image.body(TARGET), {}
for _, name, body, fields, _ in engine.build(HERE, Path(sys.argv[1]), json.loads((HERE / 'packet.json').read_text())):
    form = next((f for f in EXPECTED if re.search(f, name)), None)
    if form:
        masked = {f['offset'] + i for f, _ in fields for i in range(4)}
        unequal = sum(a != b for i, (a, b) in enumerate(zip(body, target)) if i not in masked)
        seen[form] = len(body), engine.check(image, TARGET, body, fields) is not None
        print(engine.S.short(name), len(body), 'B, bytes unequal outside relocation fields', unequal, 'accepted', seen[form][1])
engine.require(seen == EXPECTED, f'unexpected result {seen}')
