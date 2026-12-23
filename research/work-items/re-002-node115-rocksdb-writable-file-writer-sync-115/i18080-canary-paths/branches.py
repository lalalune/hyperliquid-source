"""Reach SyncInternal and paired early exits missing from pinned bad-canary TSV."""
import hashlib
import itertools
import json
import sys
from collections import Counter
from pathlib import Path

from replay import walk

model = Path('tools/sync115.py')
digest = hashlib.sha256(model.read_bytes()).hexdigest()
assert digest == 'df150c690fcc9c373b47e14d819a1d5d0c645cb9b88695dded35c506c1949c6f'
sys.path.insert(0, str(model.resolve().parent))
import sync115

print('baseline', digest)
counts = Counter()
for tracer, mode in itertools.product(
        [None, {'tracing_enabled': False}, {'tracing_enabled': True}],
        ['success', 'failure', 'throw', 'direct', 'clear', 'virtual_throw']):
    # Keep Sync throw armed for every skip control. Only one throw is reachable.
    x = dict(seen_error=False, pending_sync=mode != 'clear', io_tracer=tracer,
             fs_tracer={'target': {'use_direct_io': mode == 'direct'}},
             use_fsync=True, flush_result=sync115._ok_status(),
             use_direct_io_throws=mode == 'virtual_throw',
             sync_throws=mode not in ('success', 'failure'),
             sync_result={'success': sync115._ok_status(),
                          'failure': sync115._status(5, message='offline')}.get(mode),
             canary_ok=False)
    want, events = walk(x)
    got = sync115.run_case(x)
    good = dict(x, canary_ok=True)
    normal, normal_events = walk(good)
    control = sync115.run_case(good)
    assert events == normal_events
    assert normal['outcome'] == ('resume' if mode.endswith('throw') else 'ok')
    assert control['outcome'] == {'throw': 'throw_sync_internal',
                                  'virtual_throw': 'throw_use_direct_io'}.get(mode, 'ok')
    for key in ('seen_error', 'pending_sync', 'flush_called', 'sync_internal_called'):
        assert want[key] == normal[key] == control[key], (mode, key, control)
    assert want['outcome'] == got['outcome'] == 'stack_check_failed'
    assert want['effective'] == ('wrapper' if tracer and tracer['tracing_enabled'] else 'target')
    assert want['sync_internal_called'] == (mode in ('success', 'failure', 'throw'))
    assert want['seen_error'] == (mode == 'failure')
    assert want['pending_sync'] == (mode in ('failure', 'throw', 'virtual_throw'))
    delta = [k for k in want if want[k] != got[k]]
    assert 'flush_called' in delta and 'effective' in delta
    counts['paired'] += 1
    counts['mismatch'] += bool(delta)
    counts['sync'] += want['sync_internal_called']
    counts[events[-1]] += 1
    print(json.dumps(dict(tracer=tracer, mode=mode, trace=events, snapshot=want,
                          baseline=got, delta=delta), sort_keys=True))
print(dict(counts))
assert counts == dict(paired=18, mismatch=18, sync=9,
                      **{'0x6052883': 12, '0x60527e9': 6})
