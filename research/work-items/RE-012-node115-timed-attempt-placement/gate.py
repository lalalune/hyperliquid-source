"""Place and check the #115 timed attempt 0x47849c0 and its sampler 0x1562120 without a compiler.

Each operand is predicted from the saved object relocations and from node code
or data outside the window before a window byte is compared.
"""
import importlib.util
import json
from pathlib import Path
import re
import struct

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'rate_reload_peers', HERE.parent / 'RE-012-node115-rate-reload/gate.py')
peer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(peer)
base, only, bodies, CALL, NAMED = peer.base, peer.only, peer.bodies, peer.CALL, peer.NAMED
Node, SHA256, place, require, sha = base.Node, base.SHA256, base.place, base.require, base.sha

WINDOWS = {'attempt': (0x47849c0, 825), 'sampler': (0x1562120, 469)}
GATE = 'RE-012-node115-utc-cadence-order/'  # packet that matches the gate in full
TPOFF32 = 23
INSERT = 0x475dfa0, 'ip-prune'  # registered insertion into the per-address tree
ORDER = ('result', 'timed')     # equal drop bodies, in the object's symbol order


def registry():
    """Registered bodies, masked or not."""
    return [w for w in base.load_registry(base.ROOT)['windows'] if w['target'] == 'node115'
            and w.get('comparison_mode') is None]


def outside(windows, name):
    return [w for w in windows if w['start'] != WINDOWS[name][0]]


def Peers(node, name):
    """The node's operands with the named window's own bytes erased."""
    peers, (start, size) = peer.Peers(node), WINDOWS[name]
    at = start-peers.lo
    peers.text, peers.cache = peers.text[:at]+bytes(size)+peers.text[at+size:], {}
    return peers


def slot(node, address):
    require(len(node.got.get(address, ())) == 1, f'slot {address:#x}')
    return node.got[address][0]


def constant(peers, opcode, data):
    """The one address that every other `opcode disp32` with this constant reads."""
    rodata = peers.node.sections['.rodata']
    blob, lo = peers.node.read(rodata[3], rodata[5]), rodata[3]
    return only({a for a in peers.index(opcode) if 0 <= a-lo <= len(blob)-len(data)
                 and blob[a-lo:a-lo+len(data)] == data}, 'constant')


def sampler(peers, tail):
    """The one function with a GOT slot that ends its draw with this division."""
    out, at = set(), -1
    while (at := peers.text.find(tail, at+1)) >= 0:
        out.add(peers.starts[peer.bisect.bisect(peers.starts, peers.lo+at)-1])
    return only(out, 'sampler')


def lock_slow(node, peers):
    """Slow path that waits with the one second bias and swaps a one-byte state.

    Two callees take that argument. The other one works on a word, as a
    read-write lock does."""
    targets = {s: a for a, slots in node.got.items() for s in slots}
    out = set()
    for entry in peers.index(b'\xba\x00\xca\x9a\x3b\xff\x15'):  # mov edx, 1000000000; call [slot]
        start = targets.get(entry)
        require(start is not None, f'slot {entry:#x}')
        end = peers.starts[peer.bisect.bisect(peers.starts, start)]
        if re.search(rb'\xf0[\x40-\x47]?\x0f\xb0', node.read(start, end-start)):  # lock cmpxchg r/m8
            out.add(entry)
    return only(out, 'lock')


def drops(node, windows, peers, r):
    """The equal permit drops that nothing outside the window calls."""
    return sorted(a for a in bodies(node, windows, r)
                  if not peers.users(a, CALL) and not peers.users(a, b'\xe9'))


def uses(peers, address, opcode):
    return peers.index(opcode).get(address, ())


def thread_local(peers, init):
    """Offset that other callers pass to the registered first-use path."""
    form, out = re.compile(rb'\x48\x8d\xb8(....)\x31\xf6$', re.S), []  # lea rdi, [rax+disp32]; xor esi, esi
    for at in uses(peers, init, CALL):
        if hit := form.search(peers.text[at-peers.lo-9:at-peers.lo]):
            out.append(struct.unpack('<i', hit[1])[0])
    require(len(out) >= 3 and len(set(out)) == 1, f'thread local {out}')
    return out[0]


def failure(node, windows, peers, init, r):
    """Slot of the equal body that every other caller of the first-use path calls."""
    users, out = peers.users(init, CALL), set()
    require(len(users) >= 8, f'{len(users)} first-use callers')
    for address in bodies(node, windows, r):
        for entry in node.got.get(address, ()):
            if users <= peers.users(entry, b'\xff\x15'):
                out.add(entry)
    return only(out, 'failure')


def location(peers, init, failure):
    """Location that every other caller of the first-use path loads for the failure call."""
    call, out = b'\xff\x15', []
    for user in peers.users(init, CALL):
        ours = [at for at in uses(peers, failure, call) if peers.starts[peer.bisect.bisect(peers.starts, at)-1] == user]
        for at in ours:
            if peers.text[at-peers.lo-7:at-peers.lo-4] == b'\x48\x8d\x3d':
                out.append(peers.operand(at-4))
    require(len(out) >= 8, f'{len(out)} failure calls')
    return only(out, 'location')


def counter(node, windows, peers, reseed):
    """The value read by exactly the other callers of the reseed path.

    The registered fork handler must increment the same value."""
    users, load = peers.users(reseed, b'\xff\x15'), b'\x48\x8b\x15'  # mov rdx, [rip+disp32]
    require(len(users) >= 8, f'{len(users)} reseed callers')
    found = only((a for a in peers.index(load) if peers.users(a, load) == users), 'fork counter')
    handler = only((w['start'] for w in windows if '4fork12fork_handler' in w['label']), 'fork handler')
    require(node.read(handler, 4) == b'\xf0\x48\xff\x05' and peers.operand(handler+4) == found, 'fork handler')
    return found


def callee(node, windows, relocations, part):
    r = next(r for r in relocations if part in r['symbol'])
    address = only(bodies(node, windows, r), part)
    return slot(node, address) if r['kind'] == 9 else address


def predict(node, windows, relocations, peers):
    out = []
    for r in relocations:
        role, slotted = r['role'], r['kind'] == 9
        if role == 'unwind':
            entry, = (s for s, n in node.imports.items() if n == '_Unwind_Resume')
            plt = node.sections['.plt']
            stub, = (a for a in range(plt[3], plt[3]+plt[5], 16) if node.read(a, 2) == b'\xff\x25'
                     and a+6+struct.unpack('<i', node.read(a+2, 4))[0] == entry)
            where = stub, 'import stub'
        elif role == 'constant':
            where = (constant(peers, bytes.fromhex(r['opcode']), bytes.fromhex(r['data'])),
                     'address read by every other such instruction with this constant')
        elif role == 'thread_local':
            where = (thread_local(peers, callee(node, windows, relocations, 'get_or_init_slow'))+r['addend'],
                     'offset used by the other callers of the registered first-use path')
        elif role == 'location':
            init = callee(node, windows, relocations, 'get_or_init_slow')
            panic = next(x for x in relocations if x['role'] == 'failure')
            where = location(peers, init, failure(node, windows, peers, init, panic)), \
                'Location loaded by every other caller of the first-use path'
        elif role == 'failure':
            where = failure(node, windows, peers, callee(node, windows, relocations, 'get_or_init_slow'), r), \
                'slot of the equal body that every other caller of the first-use path calls'
        elif role == 'counter':
            where = counter(node, windows, peers, callee(node, windows, relocations, 'reseed_and_generate')), \
                'value read by the other callers of the reseed path and incremented by the registered fork handler'
        elif role == 'gate':
            where = slot(node, only((w['start'] for w in windows if GATE in str(w['evidence'])), 'gate')), \
                'unique GOT slot of the gate matched by its own packet'
        elif role == 'insert':
            require(any(w['start'] == INSERT[0] and INSERT[1] in w['id'] for w in windows), 'insert')
            where = only(peers.users(INSERT[0], CALL), 'insert'), 'only caller of the registered tree insertion'
        elif role == 'sampler':
            where = slot(node, sampler(peers, bytes.fromhex(r['tail']))), 'slot of the only function with this division'
        elif role in ORDER:
            pair = drops(node, windows, peers, r)
            require(len(pair) == 2, f'drops {pair}')
            where = pair[ORDER.index(role)], 'registered permit drop without another caller, in object order'
        elif role == 'clock':
            where = slot(node, only((w['start'] for w in windows if NAMED in w['label']), 'clock')), \
                'unique GOT slot of the callee registered by name'
        elif role == 'lock':
            where = lock_slow(node, peers), 'slot of the only timed slow path on a one-byte lock'
        else:
            require(role == 'function', 'role')
            address = only(bodies(node, windows, r), r['symbol'])
            where = ((slot(node, address), 'unique GOT slot of the registered callee') if slotted
                     else (address, 'only registered body with these bytes'))
        out.append(where)
    return out


def image(body, start, relocations, where):
    """Apply S + A - P, or the plain offset for a thread-local field."""
    out = bytearray(place(body, start, relocations, where))
    for r, (value, _) in zip(relocations, where, strict=True):
        if r['kind'] == TPOFF32:
            struct.pack_into('<i', out, r['offset'], value)
    return bytes(out)


def check(node=None, windows=None, peers=None):
    node, windows = node or Node(), windows or registry()
    saved = json.loads((HERE/'records.json').read_bytes())
    require(saved['target_sha256'] == SHA256, 'saved target')
    raw, linked = ((HERE/n).read_bytes() for n in ('unlinked-code.bin', 'linked-code.bin'))
    require([r['name'] for r in saved['records']] == list(WINDOWS), 'names')
    totals, at = dict(bytes=0, unlinked=0, linked=0, fields=0), 0
    for r in saved['records']:
        name, (start, size) = r['name'], WINDOWS[r['name']]
        body, code, target = raw[at:at+size], linked[at:at+size], node.read(start, size)
        require((r['start'], r['end'], r['offset'], len(body)) == (start, start+size, at, size), 'extent')
        require((sha(body), sha(target)) == (r['source_sha256'], r['target_sha256']), 'body')
        where = predict(node, outside(windows, name), r['source_relocations'], (peers or {}).get(name) or Peers(node, name))
        require([list(w) for w in where] == r['placements'], 'placement')
        built = image(body, start, r['source_relocations'], where)
        require(built == code and sha(built) == r['linked_sha256'] and not r['relocations'], 'image')
        require(built == target, f'{name} differs')
        for key, n in dict(bytes=size, unlinked=sum(a == b for a, b in zip(body, target, strict=True)),
                           linked=size, fields=len(where)).items():
            totals[key] += n
        at += size
    require(at == len(raw) == len(linked) and totals == saved['totals'], 'totals')
    return totals


if __name__ == '__main__':
    print(SHA256, check())
