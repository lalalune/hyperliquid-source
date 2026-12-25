"""Replay or rebuild lu::block_on of node #115 and the drop glue of the async block it runs (never executed, nothing is sent).

Without arguments: replay the stored bodies against the target and run the negative controls.
--build DIR [--write]: compile the harness in the new directory DIR and compare with (or replace) the stored result.
--write also registers the windows. Offline; all sources are on this machine.

Setup, build and comparison are those of RE-001-node115-foundation-slack-alert-request/rebuild.py. This packet has its
own harness, packet.json and negative controls.
"""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('request_rebuild', HERE.parent / 'RE-001-node115-foundation-slack-alert-request/rebuild.py')
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)
E = R.E
R.HERE = HERE
R.FIXED = Path('/tmp/node115-re001-slack-block-on')  # cargo hashes this path into crate names, which order the units


def controls(image, records, data):
    """Altered copies of each record; every one must be rejected."""
    rejected = 0
    for r in records:
        body, fields = E.stored_body(r, data)
        masked = {f['offset'] + i for f, _ in fields for i in range(-3, 4)}
        middle = next(i for i in range(len(body) // 2, len(body)) if i not in masked)
        tries = {
            'flipped first byte': (bytes([body[0] ^ 1]) + body[1:], fields),
            'flipped middle byte': (body[:middle] + bytes([body[middle] ^ 1]) + body[middle + 1:], fields),
            'truncated body': (body[:-1], fields),
            'one callee for all calls': (body, [(f, ['symbol', 'one'] if w[0] == 'symbol' else w) for f, w in fields]),
        }

        def swap(i, field, what, raw=body):
            return raw, fields[:i] + [(field, what)] + fields[i + 1:]

        width = R.loads(body, fields)
        for i, (f, w) in enumerate(fields):
            at = f['offset']
            if w[0] == 'bytes':
                raw = bytes.fromhex(w[1])
                kind = 'loaded number' if width[at] else 'string'
                tries.setdefault(f'other {kind}', swap(i, f, ('bytes', (bytes([raw[0] ^ 1]) + raw[1:]).hex())))
            if f['kind'] == R.TPOFF:
                tries[f'unnamed TLS relaxation at {at:#x}'] = swap(i, {k: v for k, v in f.items() if k != 'relaxation'}, w)
                other = body[:at - 1] + bytes([body[at - 1] ^ 8]) + body[at:]
                tries[f'TLS load into another register at {at:#x}'] = swap(i, f, w, other)
        for what, t in tries.items():
            E.require(R.check(image, r['start'], *t) is None, f'{r["start"]:#x}: accepted with {what}')
            rejected += 1
    return rejected


R.controls = controls
if __name__ == '__main__':
    R.main()
