"""Place and check the #115 multiplier reload at 0x57d32a0 without a compiler.

Each operand is predicted from the saved object relocations and from node code
or data outside the reload before a reload byte is compared.
"""
import bisect
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'listen_bind_delay_placement', HERE.parent / 'RE-012-node115-listen-bind-delay/placement.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
Node, SHA256, place, require, sha = base.Node, base.SHA256, base.place, base.require, base.sha

START, SIZE = 0x57d32a0, 598
TEXT = b'\x26Error updating FileModTimeTracker for \xc0\x02: \xc0\x00'
LEA, CALL = b'\x48\x8d\x05', b'\xe8'
FAILURE = 0x50dd610  # registered JSON failure of the file loaders
FIELD = b'bucket_limit_mult_threshold'
# Our Chrono features compile this callee to three more bytes, so its registered
# symbol name identifies it instead of its body.
NAMED = '6chrono6offset3utc3Utc3now'
# The registered argument-cache getter and its operands after the opcode bytes.
GETTER, GETTER_SIZE = 0x1560a40, 107
GETTER_FIELDS = {'state': 2, 'cell': 0x20, 'vtable': 0x3d, 'location': 0x44}


def registry():
    """Registered bodies outside the reload, masked or not."""
    return [w for w in base.load_registry(base.ROOT)['windows'] if w['target'] == 'node115'
            and w['start'] != START and w.get('comparison_mode') is None]


class Peers:
    """Operands and function starts, with the reload's own bytes erased."""
    def __init__(self, node):
        self.node, self.cache = node, {}
        t = node.sections['.text']
        self.lo, text = t[3], bytearray(node.read(t[3], t[5]))
        text[START-self.lo:START-self.lo+SIZE] = bytes(SIZE)
        self.text = bytes(text)
        h = node.sections['.eh_frame_hdr']
        raw = node.read(h[3], h[5])
        count, = struct.unpack_from('<I', raw, 8)
        self.starts = sorted(h[3]+struct.unpack_from('<i', raw, 12+8*i)[0] for i in range(count))

    def operand(self, at):
        return at+4+struct.unpack_from('<i', self.text, at-self.lo)[0]

    def index(self, opcode):
        """Destination to instruction addresses, for every `opcode disp32`."""
        if opcode not in self.cache:
            out, at, n = {}, -1, len(opcode)
            while (at := self.text.find(opcode, at+1)) >= 0 and at+n+4 <= len(self.text):
                out.setdefault(self.operand(self.lo+at+n), []).append(self.lo+at)
            self.cache[opcode] = out
        return self.cache[opcode]

    def users(self, address, opcode):
        """Starts of the functions holding such an instruction."""
        return {self.starts[bisect.bisect(self.starts, a)-1] for a in self.index(opcode).get(address, ())}


def only(values, message):
    values = set(values)
    require(len(values) == 1, f'{message} {sorted(map(hex, values))}')
    return values.pop()


def copies(node, data):
    r = node.sections['.rodata']
    blob, at, out = node.read(r[3], r[5]), -1, []
    while (at := blob.find(data, at+1)) >= 0:
        out.append(r[3]+at)
    return out


def loader(peers):
    """Caller of the JSON visitor that names the field and of the file loaders' JSON failure."""
    visitors = {f for a in copies(peers.node, FIELD) for f in peers.users(a, LEA)}
    return only({c for v in visitors for c in peers.users(v, CALL)} & peers.users(FAILURE, CALL), 'loader')


def reports(peers):
    """(Display, template, logger slot, earlier loads, address) at each other use of the tracker message."""
    text, out = only(copies(peers.node, TEXT), 'tracker message'), []
    for at in peers.index(LEA)[text]:
        at -= peers.lo
        # Loads that end within the 64 bytes before the message.
        before = {peers.operand(peers.lo+i+3) for i in range(at-64, at-6) if peers.text[i:i+3] == LEA}
        row, at = [], at+7
        for opcode in (LEA, b'\x48\x8d\x35', b'\xff\x15'):
            at = peers.text.index(opcode, at, at+64)+len(opcode)
            row.append(peers.operand(peers.lo+at))
            at += 4
        out.append((*row, before, at+peers.lo))
    require(len(out) == 8, f'{len(out)} tracker reports')
    return out


def bodies(node, windows, r):
    """Registered functions with the callee's size and unmasked bytes."""
    size = r['callee_size']
    return [w['start'] for w in windows if w['end']-w['start'] == size
            and base.masked_equal(node.read(w['start'], size), r)]


def registered(node, windows, r):
    """GOT slot of the one registered callee."""
    if NAMED in r['symbol']:
        hit = [w['start'] for w in windows if NAMED in w['label'] and w['start'] in node.got]
    else:
        hit = [a for a in bodies(node, windows, r) if a in node.got]
    require(len(hit) == 1 and len(node.got[hit[0]]) == 1, f"ambiguous {r['symbol']} {hit}")
    return node.got[hit[0]][0]


def predict(node, windows, relocations, peers):
    sites, out = reports(peers), []
    # The linker keeps a unit together. These are the reports on either side of the reload.
    beside = [max((s for s in sites if s[4] < START), key=lambda s: s[4]),
              min((s for s in sites if s[4] > START), key=lambda s: s[4])]
    for r in relocations:
        role = r['role']
        if role == 'unwind':
            slot, = (s for s, n in node.imports.items() if n == '_Unwind_Resume')
            plt = node.sections['.plt']
            stub, = (a for a in range(plt[3], plt[3]+plt[5], 16) if node.read(a, 2) == b'\xff\x25'
                     and a+6+struct.unpack('<i', node.read(a+2, 4))[0] == slot)
            where = stub, 'import stub'
        elif role == 'load':
            where = loader(peers), 'file loader whose JSON visitor names the field'
        elif role == 'report':
            where = only((s[2] for s in sites), 'logger'), 'slot called by all eight other tracker reports'
        elif role in ('display', 'path'):
            # The node keeps several equal copies. Both neighbours must load the same one.
            known = set(bodies(node, windows, r))
            near = [known & ({s[0]} if role == 'display' else s[3]) for s in beside]
            require(near[0] == near[1], f'{role} neighbours {near}')
            where = only(near[0], role), 'registered body loaded by the tracker reports on both sides'
        elif role == 'function':
            where = (registered(node, windows, r), 'unique GOT slot of the callee registered by name'
                     if NAMED in r['symbol'] else 'unique GOT slot of the registered callee')
        elif role in GETTER_FIELDS:
            at = GETTER+GETTER_FIELDS[role]
            require(any((w['start'], w['end']) == (GETTER, GETTER+GETTER_SIZE) for w in windows), 'getter')
            where = peers.operand(at), f'{role} operand of the registered argument-cache getter'
            if 'data' in r:
                require(node.read(where[0]+8, 16).hex() == r['data'], role)
        elif role == 'message':
            require(bytes.fromhex(r['data']) == TEXT, 'message')
            where = only(copies(node, TEXT), 'message'), 'only copy of the literal'
        else:
            require(role == 'template', 'role')
            at = only((s[1] for s in sites), 'template')
            data = bytes.fromhex(r['data'])
            require(node.read(at, len(data)) == data, 'template bytes')
            where = at, 'template loaded by all eight other tracker reports'
        out.append(where)
    return out


def check(node=None, windows=None, peers=None):
    node, windows = node or Node(), windows or registry()
    saved = json.loads((HERE/'records.json').read_bytes())
    require(saved['target_sha256'] == SHA256, 'saved target')
    r, = saved['records']
    body, linked = ((HERE/n).read_bytes() for n in ('unlinked-code.bin', 'linked-code.bin'))
    target = node.read(START, SIZE)
    require((r['start'], r['end'], len(body)) == (START, START+SIZE, SIZE), 'extent')
    require((sha(body), sha(target)) == (r['source_sha256'], r['target_sha256']), 'body')
    where = predict(node, windows, r['source_relocations'], peers or Peers(node))
    require([list(w) for w in where] == r['placements'], 'placement')
    image = place(body, START, r['source_relocations'], where)
    require(image == linked and sha(image) == r['linked_sha256'] and not r['relocations'], 'image')
    require(image == target, 'reload differs')
    totals = dict(bytes=SIZE, unlinked=sum(a == b for a, b in zip(body, target, strict=True)),
                  linked=SIZE, fields=len(where))
    require(totals == saved['totals'], 'totals')
    return totals


if __name__ == '__main__':
    print(SHA256, check())
