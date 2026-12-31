#!/usr/bin/env python3
"""Freeze the registry windows whose evidence is RE-008-alt-pair-contexts, RE-008-alt-walked-map-decoders or
RE-007-node115-serde-field-visitors-2.

Run once; writes previous.json, which extract.py then trims to the windows it rebuilt."""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry  # noqa: E402

PACKETS = ('RE-008-alt-pair-contexts', 'RE-008-alt-walked-map-decoders', 'RE-007-node115-serde-field-visitors-2')
windows = sorted((w for w in load_registry(ROOT)['windows'] if w.get('target') == 'node115'
                  and str(w.get('evidence', '')).split('/')[2:3] and str(w['evidence']).split('/')[2] in PACKETS),
                 key=lambda w: w['start'])
(HERE / 'previous.json').write_text(json.dumps({'schema_version': 1, 'windows': windows},
                                               separators=(',', ':'), ensure_ascii=False, sort_keys=True) + '\n')
print('windows', len(windows))
