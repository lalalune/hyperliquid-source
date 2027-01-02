#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Repeat this packet's build/replay in two isolated absolute paths."""
from pathlib import Path
import shutil, subprocess, tempfile
p=Path(__file__).resolve().parent
with tempfile.TemporaryDirectory(prefix='path-controls-', dir=p) as t:
    results=[]
    for name in ['short', 'longer/different depth']:
        q=Path(t)/name; q.mkdir(parents=True)
        for f in ['replay.py', 'candidate.rs', 'records.json']:
            shutil.copyfile(p/f, q/f)
        log=subprocess.check_output(['python3', str(q/'replay.py')], cwd=q, text=True)
        results.append(next(x for x in log.splitlines() if 'normalized_main_sha256' in x))
    if not (results[0]==results[1]):
        raise AssertionError()
    print('Two isolated absolute packet paths (one nested and containing a space): PASS')
    print('Only replay.py, candidate.rs, records.json copied. No sibling code or historical git objects.')
    print('Python independently compared normalized function identities from both fresh builds: equal.')
    print(results[0])
