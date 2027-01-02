"""Reject wrong router sources and corrupted compiler evidence without touching the inputs. MIT."""
from copy import deepcopy
import json
from pathlib import Path
import shutil
import tempfile

import verify as v

ROUTER, LIMITS, EVM = 'src/method_router.rs', 'limits/src/lib.rs', 'src/evm_rpc.rs'
NET = '    methods.merge(Net(chain).into_rpc()).unwrap();\n'
WEB3 = '    methods.merge(Web3(chain).into_rpc()).unwrap();\n'
EXTRA = '    if let Some(extra) = extra {\n        methods.merge(extra).unwrap();\n    }\n'
SOURCES = [
    ('web3 merged before net', ROUTER, NET + WEB3, WEB3 + NET),
    ('extra methods merged first', ROUTER, NET + WEB3 + EXTRA, EXTRA + NET + WEB3),
    ('extra methods merge error ignored', ROUTER, 'methods.merge(extra).unwrap();', 'let _ = methods.merge(extra);'),
    ('GET route', ROUTER, '    post(move |headers', '    axum::routing::get(move |headers'),
    ('flag starts true', ROUTER, 'AtomicBool::new(false)', 'AtomicBool::new(true)'),
    ('static not forced', ROUTER, '    start();\n', ''),
    ('eth context is a temporary', ROUTER, 'let api = Eth {', 'let mut methods: Methods = Eth {'),
    ('limiter built after the lock', ROUTER, 'let calls = Arc::new(Lock::new(()));',
     'let calls = Arc::new(Lock::new(()));\n    let limits = { drop(limits); Limits::new() };'),
    ('limiter release cannot unwind', LIMITS, 'shared: Option<Arc<dyn Send + Sync>>', 'shared: [usize; 2]'),
    ('chain moved in last', EVM, 'pub struct Eth {\n    pub chain: Chain,\n', 'pub struct Eth {\n'),
]


def rejected(source, image):
    try:
        v.validate(source, image)
    except ValueError as exc:
        return str(exc)
    return None


def main():
    image = v.target()
    with tempfile.TemporaryDirectory() as td:
        for label, name, old, new in SOURCES:
            harness = Path(td) / 'harness'
            shutil.rmtree(harness, ignore_errors=True)
            # shutil.copy gives fresh timestamps, so Cargo rebuilds a file restored from an earlier edit.
            shutil.copytree(v.HERE / 'harness', harness, copy_function=shutil.copy)
            text = (harness / name).read_text()
            v.check(text.count(old) == 1, f'one edit for {label}')
            text = text.replace(old, new)
            if 'Methods = Eth {' in text:
                text = text.replace('};\n    let mut methods: Methods = api.into_rpc().into();', '}.into_rpc().into();')
            if name == EVM:
                text = text.replace('    pub limits: Limits,\n}', '    pub limits: Limits,\n    pub chain: Chain,\n}')
            (harness / name).write_text(text)
            for stale in sorted(Path(td, 'target').glob('release/deps/app-*')):
                stale.unlink()
            built = v.build(harness, Path(td) / 'target')
            reason = rejected(built, image)
            print(f'{label}: {len(built[0])} B vs {v.END - v.START}, '
                  + (f'rejected ({reason})' if reason else 'ACCEPTED'), flush=True)
            v.check(reason, f'accepted: {label}')
    body = (v.HERE / 'body.bin').read_bytes()
    meta = json.loads((v.HERE / 'records.json').read_text())['windows'][0]['compiler']
    v.check(rejected((body, meta), image) is None, 'committed evidence')
    at = {row['offset']: int(row['destination'], 16)
          for row in json.loads((v.HERE / 'records.json').read_text())['windows'][0]['relocation_map']}
    name = {at[f['offset']]: f['symbol'] for f in meta['fields']}
    for label in ('opcode', 'field', 'binding', 'swapped callees', 'method name', 'vtable size', 'static state',
                  'LSDA', 'call frame'):
        data, test = deepcopy(meta), body
        objects = data['objects']
        if label == 'opcode':
            test = bytes([body[0] ^ 1]) + body[1:]
        elif label == 'field':
            data['fields'].pop(0)
        elif label == 'binding':
            data['fields'][2]['symbol'] = 'other'
        elif label == 'swapped callees':
            swap = {name[a]: name[b] for a, b in ((0x29e1450, 0x29e14e0), (0x29e14e0, 0x29e1450))}
            for field in data['fields']:
                field['symbol'] = swap.get(field['symbol'], field['symbol'])
        elif label == 'method name':
            objects[name[0x6025cf]]['bytes'] = b'net_versioN'.hex()
        elif label == 'vtable size':
            blob = bytearray.fromhex(objects[name[0x6450488]]['bytes'])
            blob[8] ^= 1
            objects[name[0x6450488]]['bytes'] = blob.hex()
        elif label == 'static state':
            blob = bytearray.fromhex(objects[name[0x64f01c0]]['bytes'])
            blob[24] ^= 1
            objects[name[0x64f01c0]]['bytes'] = blob.hex()
        elif label == 'LSDA':
            data['lsda'] = '00' + data['lsda'][2:]
        else:
            data['frame']['program'] = '00' + data['frame']['program'][2:]
        reason = rejected((test, data), image)
        v.check(reason, f'accepted corrupt {label}')
        print(f'corrupt {label}: rejected ({reason})')


if __name__ == '__main__':
    main()
