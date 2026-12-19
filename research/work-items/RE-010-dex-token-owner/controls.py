"""Negative controls for the TokenInfo exception in the live scope check."""
import runpy
from pathlib import Path

scope = runpy.run_path(str(Path('research/work-items/RE-007-node115-dex-registry-scope-closure/verify.py')))
ledger = scope['LEDGER']
transfer = scope['token_info_transfer']
callers, _ = ledger.scan()
registry = {w['start']: w for w in ledger.byte_progress.load_registry(ledger.ROOT)['windows']
            if w['target'] == 'node115'}
a = 0x5ab0840
assert transfer(registry, callers)
for mutation in (dict(end=a+144), dict(component='exchange'), dict(dependency='rust-core'),
                 dict(target_body_sha256='0'*64)):
    assert not transfer({**registry, a: {**registry[a], **mutation}}, callers)
assert not transfer({**registry, a: {}}, callers)
assert not transfer(registry, {})
assert not transfer({**registry, 0x5a28c40: {}}, callers)
print('TokenInfo transfer verified, seven negative controls rejected')
