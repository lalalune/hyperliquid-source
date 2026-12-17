"""Place and check the #115 UTC gate at 0x154ce40 without a compiler.

Each operand is predicted from the saved object relocations, the registered
callee bodies and the maximum-date literal before a gate byte is compared.
"""
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'listen_bind_delay_placement', HERE.parent / 'RE-012-node115-listen-bind-delay/placement.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
Node, SHA256, place, require, sha = base.Node, base.SHA256, base.place, base.require, base.sha

START, SIZE = 0x154ce40, 416


def registry():
    """Registered bodies outside the gate, masked or not."""
    return [w for w in base.load_registry(base.ROOT)['windows'] if w['target'] == 'node115'
            and w['start'] != START and w.get('comparison_mode') is None]


def predict(node, windows, relocations):
    rodata = node.sections['.rodata']
    blob = node.read(rodata[3], rodata[5])
    out = []
    for r in relocations:
        if r['role'] == 'function':
            size = r['callee_size']
            hit = [w['start'] for w in windows if w['end']-w['start'] == size and w['start'] in node.got
                   and base.masked_equal(node.read(w['start'], size), r)]
            require(len(hit) == 1 and len(node.got[hit[0]]) == 1, f"ambiguous {r['symbol']} {hit}")
            out.append((node.got[hit[0]][0], 'unique GOT slot of the registered callee'))
        else:
            require(r['role'] == 'literal', 'role')
            data = bytes.fromhex(r['data'])
            at = blob.find(data)
            require(at >= 0 and blob.find(data, at+1) < 0, 'literal copies')
            out.append((rodata[3]+at+r['field'], 'only copy of the literal'))
    return out


def check(node=None, windows=None):
    node, windows = node or Node(), windows or registry()
    saved = json.loads((HERE/'records.json').read_bytes())
    require(saved['target_sha256'] == SHA256, 'saved target')
    r, = saved['records']
    body, linked = ((HERE/n).read_bytes() for n in ('unlinked-code.bin', 'linked-code.bin'))
    target = node.read(START, SIZE)
    require((r['start'], r['end'], len(body)) == (START, START+SIZE, SIZE), 'extent')
    require((sha(body), sha(target)) == (r['source_sha256'], r['target_sha256']), 'body')
    where = predict(node, windows, r['source_relocations'])
    require([list(w) for w in where] == r['placements'], 'placement')
    image = place(body, START, r['source_relocations'], where)
    require(image == linked and sha(image) == r['linked_sha256'] and not r['relocations'], 'image')
    require(image == target, 'gate differs')
    totals = dict(bytes=SIZE, unlinked=sum(a == b for a, b in zip(body, target, strict=True)),
                  linked=SIZE, fields=len(where))
    require(totals == saved['totals'], 'totals')
    return totals


if __name__ == '__main__':
    print(SHA256, check())
