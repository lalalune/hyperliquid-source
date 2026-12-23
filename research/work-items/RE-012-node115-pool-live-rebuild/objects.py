"""Export only compiler section identities, offsets and link inputs. No target input."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
SOURCE = HERE.with_name('RE-012-node115-pool-constructor')
sys.path.insert(0, str(SOURCE))
import proof


def describe(units):
    root = proof.select(units.group, '4Pool3new', 0)
    data = bytes.fromhex((SOURCE / 'rebuilt.hex').read_text())
    symbols = {}
    fields = []

    def function(fn):
        obj, name, section, body = fn
        name = proof.stable(name)
        offset = data.find(body)
        proof.require(offset != -1 and data.count(body) == 1, 'unknown helper ' + name)
        definition = dict(offset=offset, length=len(body), sha256=proof.sha(body),
                          fields=[dict(offset=o, kind=k, addend=a)
                                  for o, k, a, _ in obj.rela(section)])
        proof.require(symbols.setdefault(name, definition) == definition, 'ambiguous helper')
        return name

    main = function(root)
    for off, kind, addend, sym in root[0].rela(root[2]):
        name = proof.stable(sym[0])
        record = dict(offset=off, kind=kind, addend=addend, symbol=name)
        if name in ('.Lanon', 'anon', '.LCPI'):
            obj, section, start = units.data(root[0], sym)
            body = obj.data[section][start:]
            # A merged constant may be followed by more constants.
            if name == '.LCPI':
                body = body[:8]
            if body.startswith((b'\xc0\r_ip_semaphore', b'\x0fprofiled_mutex/', b'8a semaphore')):
                body = body[:body.index(0)+1]
            record['data'] = body.hex()
            refs = list(obj.rela(section))
            if len(body) in (24, 32):
                (pos, k, a, child), = refs
                proof.require((pos, k) == (0, 1), 'absolute pointer')
                source, name_sec, offset = units.data(obj, child)
                linked = source.data[name_sec][offset+a:]
                if len(body) == 24:
                    path = linked[:int.from_bytes(body[8:16], 'little')].decode()
                    if path.endswith('/tokio-1.52.3/src/sync/batch_semaphore.rs'):
                        path = 'tokio-1.52.3/src/sync/batch_semaphore.rs'
                    proof.require(path in ('net_utils/src/ip_semaphore.rs',
                                           'tokio-1.52.3/src/sync/batch_semaphore.rs'),
                                  'unexpected source path')
                    record['file'] = path
                    # Registry cache path lengths may differ across fresh builds.
                    if path.startswith('tokio-'):
                        record['data'] = (body[:8] + bytes(8) + body[16:]).hex()
                else:
                    record['controls'] = linked[:16].hex()
            if len(refs) == 4:
                record['functions'] = []
                for pos, k, a, child in refs:
                    proof.require((k, a) == (1, 0), 'method pointer')
                    record['functions'].append([pos, function(units.func(obj, child))])
        elif not (name.startswith('_rjem_') or name in ('_Unwind_Resume', 'memcpy')
                  or '6LockId3new' in name or '8Observer3new' in name
                  or 'lock_id..LockId$u20$as$u20$core..ops..drop..Drop' in name):
            proof.require(name == function(units.func(root[0], sym)), 'callee')
        fields.append(record)
    return dict(root=main, symbols=symbols, fields=fields)


if __name__ == '__main__':
    print(json.dumps(describe(proof.PoolUnits(Path(sys.argv[1]))), indent=2))
