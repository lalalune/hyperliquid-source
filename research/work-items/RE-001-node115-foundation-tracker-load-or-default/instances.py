"""Round 7: list every compiled load_or_default, reload_if_changed and read_from_file body of both configurations, with
the #115 FDEs of the same length that accept it (engine.check: equal outside relocation fields, literals equal). Static only.

    python3 -B instances.py WORKDIR > instances.log     # WORKDIR must not exist
"""
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-state-encoders'))
import engine  # noqa: E402

packet = json.loads((HERE / 'packet.json').read_text())
image = engine.Image(engine.S.NODE.read_bytes())
for configuration, name, body, fields, _ in engine.build(HERE, Path(sys.argv[1]), packet):
    if re.search('read_from_file|load_or_default|reload_if_changed', name) and 'reify.shim' not in name:
        hits = [hex(s) for s, e in sorted(image.ends.items())
                if e - s == len(body) and engine.check(image, s, body, fields) is not None]
        print(configuration, engine.S.short(name), len(body), 'rule' if engine.rule(packet, name) else '-', hits)
