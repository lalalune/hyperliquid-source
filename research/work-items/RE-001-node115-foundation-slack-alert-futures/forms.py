"""Build the harness in three forms and compare the drop glue with node #115. Static only.

    python3 -B forms.py WORKDIR > forms.log     # WORKDIR must not exist
"""
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-state-encoders'))
import engine  # noqa: E402

TARGETS = {'timeout': 0x1589e80, 'sleep_retry': 0x1589ff0, 'alert': 0x158c120, 'send': 0x1588cf0}
FORMS = {'multi-thread': {'timeout', 'sleep_retry', 'alert', 'send'},
         'multi-thread,short-lived-delay': {'timeout'},
         '': set()}

image = engine.Image(engine.S.NODE.read_bytes())
packet = json.loads((HERE / 'packet.json').read_text())
for features, expected in FORMS.items():
    name = features.replace(',', '+') or 'current-thread'
    packet['configurations'] = [{'name': name, 'units': 16, 'features': features}]
    accepted, sizes = set(), {}
    for _, symbol, body, fields, _ in engine.build(HERE, Path(sys.argv[1]), packet):
        kind = next((k for k in TARGETS if re.search(rf'drop_in_place\$LT\$slack_alert_futures\.\.{k}(\$LT\$|\.\.)', symbol)), None)
        if kind:
            sizes.setdefault(kind, set()).add(len(body))
            if engine.check(image, TARGETS[kind], body, fields) is not None:
                accepted.add(kind)
    for kind, at in TARGETS.items():
        print(f'{name}: {kind} {hex(at)} {image.ends[at] - at} B, compiled {sorted(sizes.get(kind, ()))}, accepted {kind in accepted}')
    engine.require(accepted == expected, f'{name}: unexpected result {accepted}')
