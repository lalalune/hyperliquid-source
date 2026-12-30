"""RE-012 #3927. Consensus listener poll, node #115. Only compile the witness."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import struct

import capstone as cs
from capstone.x86 import X86_OP_IMM

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / 'RE-012-i3912-node-port-accept'
spec = importlib.util.spec_from_file_location('accept_check', BASE / 'check.py')
port = importlib.util.module_from_spec(spec)
spec.loader.exec_module(port)
START, SIZE, CALLER = 0x2cc02d0, 3659, 0x2cde180
port.HERE, port.START, port.SIZE, port.CALLERS = HERE, START, SIZE, {CALLER}
U, require = port.U, port.require
PC32, GOTPCREL, GOTTPOFF = port.PC32, port.GOTPCREL, port.GOTTPOFF
functions, tables_of, pointed, named = port.functions, port.tables_of, port.pointed, port.named
LOOP = port.LOOP
POLL = '_ZN87_$LT$tokio..io..poll_evented..PollEvented$LT$E$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop'
BOX = '_ZN72_$LT$alloc..boxed..Box$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop'
UNIT = '-Ccodegen-units=1'
HASH = r'17h[0-9a-f]{16}E'


def _strict_object_pairs_216_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def attributes(ir):
    """Resolve each generic destructor from its concrete drop_in_place caller."""
    def edge(caller, callee):
        names = set()
        for block in ir.split('\ndefine ')[1:]:
            header, _, body = block.partition('\n')
            if 'drop_in_place$LT$' + caller in header:
                names.update(re.findall(r'@"(' + re.escape(callee) + HASH + r')"', body))
        require(len(names) == 1, 'unique destructor ' + caller)
        return names.pop()

    poll = edge('tokio..io..poll_evented..PollEvented$LT$mio..net..tcp..stream..TcpStream$GT$', POLL)
    box = edge('alloc..boxed..Box$LT$dyn$u20$core..error..Error$u2b$', BOX)
    return [UNIT, f'-Cllvm-args=-force-attribute={poll}:noinline',
            f'-Cllvm-args=-force-attribute={box}:alwaysinline']


def rebuild(folder):
    port.cargo(folder, UNIT, '--emit=llvm-ir', '-Cno-prepopulate-passes')
    ir, = (folder / 'target/release/deps').glob('node_port_accept-*.node_port_accept.*.ll')
    flags = attributes(ir.read_text())
    doc, body = collect(port.cargo(folder, *flags), flags)
    (folder / 'records.json').write_text(json.dumps(doc, separators=(',', ':')) + '\n')
    return doc, body


def compare_records(actual, expected):
    """Permit only bijective Rust crate hash renaming across checkout paths."""
    def canonical(blob):
        mapping = {}
        def intern(m):
            return str(mapping.setdefault(m[0], len(mapping))).encode()
        return re.sub(rb'_ZN[^"\s:]*?17h[0-9a-f]{16}E',
                      lambda m: m[0][:-20] + b'@' + intern(m), blob)
    require(canonical(actual) == canonical(expected), 'records.json')


# Adapted from the sibling's collect() for a single codegen unit and the inlined PollFn.
def collect(objects, flags):
    rows = functions(objects)
    (o, names, i, off, size), = [r for r in rows if any(LOOP in x and 'drop' not in x for x in r[1])]
    require(off == 0 and size == SIZE, 'extent')
    body, bodies, syms = o.section(i), {}, {}
    for p, n, j, a, s in rows:
        for x in n:
            bodies.setdefault(x, []).append((p, j, a, s))
    for p in objects:
        for x in p.syms:
            if 0 < x[2] < 0xff00 and x[1] != 3:
                syms.setdefault(p.text(x[0]), (p, x[2], x[3]))
    fields, helpers = [], {}
    for at, (kind, s, addend) in sorted(o.relocations(i).items()):
        field = dict(offset=at, kind=kind, addend=addend)
        name, sort, shndx, value = o.text(o.syms[s][0]), *o.syms[s][1:4]
        section = o.section_name(shndx) if 0 < shndx < 0xff00 else ''
        if kind == PC32 and not section.startswith('.text'):
            p, n, v = (o, shndx, value) if shndx else syms[name]
            where = v + addend + 4
            if p is o and section.startswith('.rodata._ZN'):
                # A dispatch table: entries are code offsets less the table address.
                data, rels, entries = o.section(shndx), o.relocations(shndx), []
                k = where
                while k in rels and (k == where or k not in tables_of(o, i, shndx)):
                    _, t, a = rels[k]
                    require(o.syms[t][2] == i, 'entry in this function')
                    entries.append(o.syms[t][3] + a - (k - where))
                    k += 4
                field['table'] = entries
            elif p.section_name(n).startswith('.text'):
                field['symbol'] = name
            else:
                field.update(pointed(p, n, where))
        else:
            local = section.startswith('.text')
            field['symbol'] = named(o, shndx, value + (addend + 4 if sort == 3 else 0)) if local else name
        fields.append(field)
    for f in fields:
        x = f.get('symbol')
        if x in bodies and x not in helpers:
            p, j, a, s = bodies[x][0]
            code, spans = p.body(j, a, s)
            helpers[x] = dict(body=code.hex(), fields=[list(z) for z in spans])
    frame = o.frame(i, 0)
    unwind = {k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items() if k in U.FIELDS}
    for f in fields:
        if 'location' in f:
            f['location'][0] = port.crate_path(f['location'][0])
    return dict(target_sha256=U.SHA256, start=START, size=SIZE, flags=flags,
                fields=fields, helpers=helpers, unwind=json.loads(json.dumps(unwind))), body


class ListenerImage(port.Node):
    def at(self, va, size):
        # Only the requested constant, including during the corruption trials.
        sec, = [s for s in self.sections if s['address'] and s['name'] != '.tbss'
                and s['address'] <= va < s['address'] + s['size']]
        offset = va - sec['address']
        require(0 <= size <= sec['size'] - offset, 'constant extent')
        start = sec['offset'] + offset
        return self.data[start:start+size]


def hash_bytes(blob):
    return hashlib.sha256(blob).hexdigest()


def bindings(doc, node):
    # Address observations only. Keep this separate from ET_REL collection and placement.
    code = node.image.body(START, SIZE)
    result = {}
    for f in doc['fields']:
        at = f['offset']
        if f['kind'] == GOTTPOFF:
            continue
        place = START + at
        dest = place + struct.unpack_from('<i', code, at)[0] - f['addend']
        row = dict(base=dest)
        if f['kind'] == GOTPCREL:
            if dest in node.imports:
                row['import'] = node.imports[dest]
            else:
                row['target'] = node.relative[dest]
        result[str(at)] = row
    return result


def place(doc, body, refs):
    out = bytearray(body)
    used = set()
    for f in doc['fields']:
        at, kind, addend = f['offset'], f['kind'], f['addend']
        require(out[at:at+4] == bytes(4), 'nonzero object field')
        if kind == GOTTPOFF:
            require(at == 1520 and addend == -4 and body[at-3:at] == bytes.fromhex('4c8b35')
                    and 'tokio7runtime7context' in f['symbol'], 'TLS CONTEXT load in r14')
            # R_X86_64_GOTTPOFF IE to LE: mov disp(%rip),%r14 -> mov imm32,%r14
            out[at-3:at] = bytes((0x49, 0xc7, 0xc6))
            value = -0x1130
        else:
            require(kind in (PC32, port.PLT32, GOTPCREL), 'relocation type')
            ref = refs[str(at)]
            if 'table' in f:
                require(ref['base'] == 0x60bc80, 'shared table base')
            value = ref['base'] + addend - (START + at)
            used.add(str(at))
        struct.pack_into('<i', out, at, value)
    require(used == refs.keys(), 'binding set')
    return bytes(out)


def validate(doc, body, refs, node):
    port.check(doc, body, node, quiet=True)
    flags = doc['flags']
    require(len(flags) == 3 and flags[0] == UNIT, 'unit count')
    for flag, name, attr in zip(flags[1:], (POLL, BOX), ('noinline', 'alwaysinline')):
        require(re.fullmatch('-Cllvm-args=-force-attribute=' + re.escape(name) + HASH + ':' + attr,
                             flag) is not None, 'destructor attribute')
    require(refs == bindings(doc, node), 'binding ledger')
    require(len(doc['fields']) == 98 and len(refs) == 97, 'field count')
    code = node.image.body(START, SIZE)
    linked = place(doc, body, refs)
    require(linked == code, 'full FDE placement')
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    length = node.image.frame(CALLER)['range']
    ops = list(decoder.disasm(node.image.body(CALLER, length), CALLER))
    require(sum(op.size for op in ops) == length, 'caller extent')
    calls = [op.address for op in ops if op.mnemonic == 'call' and
             op.operands[0].type == X86_OP_IMM and op.operands[0].imm == START]
    require(calls == [0x2cde24e, 0x2cde26b, 0x2cde285, 0x2cde2d0, 0x2cde2ee,
                      0x2cde309, 0x2cde35d, 0x2cde398, 0x2cde3c9], 'all listener polls')
    print('RE-012 #3927 node #115', U.SHA256)
    print('calls', *(hex(call) for call in calls))
    print(hex(START), SIZE, 'raw', sum(a == b for a, b in zip(code, body)),
          'fixed', SIZE-4*len(doc['fields'])-3, 'placed', len(linked))
    print('ET_REL', hash_bytes(body), 'placed', hash_bytes(linked))
    print('CFI CIE personality LSDA equal')
    callees = {}
    for f in doc['fields']:
        if f['kind'] == GOTTPOFF:
            continue
        ref = refs[str(f['offset'])]
        dest = ref['base'] + f['addend'] + 4
        if 'location' in f:
            path, line, column = port.location(node, dest)
            if f['location'][0] == 'src/main.rs':
                expected = {52: ('node/src/node_port.rs', 45, 117),
                            34: ('net_utils/src/tcp/tcp_listener.rs', 17, 67)}
                require((path, line, column) == expected[f['location'][1]], 'project location')
        elif 'symbol' in f:
            if 'import' in ref:
                require(f['symbol'] == ref['import'], 'dynamic import')
            else:
                target = ref.get('target', dest)
                require(target in node.image.fdes or target == 0x63f0a50, f'callee {target:#x}')
                callees[f['symbol']] = target
    equal = 0
    for name, target in sorted(callees.items(), key=lambda pair: pair[1]):
        helper = doc['helpers'].get(name)
        if helper is None or target not in node.image.fdes:
            print('external', hex(target), name)
            continue
        mine = bytearray.fromhex(helper['body'])
        theirs = bytearray(node.image.body(target, node.image.frame(target)['range']))
        if len(mine) == len(theirs):
            for at, n in helper['fields']:
                mine[at:at+n] = theirs[at:at+n] = bytes(n)
            if mine == theirs:
                equal += 1
                continue
        print('helper differs', hex(target), len(theirs), 'here', len(mine), re.sub(HASH + '$', '', name))
    print('callees', len(callees), 'equal outside their own fields', equal)
    for k in refs:
        altered = {**refs, k: {'base': refs[k]['base'] + 1}}
        require(place_differs(doc, body, altered, code), 'altered destination')
    print('binding changes rejected', len(refs))
    print('opcode, symbol and table changes rejected', port.controls(doc, body, node))
    return linked


def place_differs(doc, body, refs, code):
    try:
        return place(doc, body, refs) != code
    except ValueError:
        return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, help='fresh output directory for locked offline Cargo')
    parser.add_argument('--write', action='store_true', help='archive validated build')
    args = parser.parse_args()
    require(not args.write or args.build, 'write requires build')
    node = ListenerImage()
    if args.build:
        require(not args.build.exists(), 'build directory must be new')
        doc, body = rebuild(args.build.resolve())
        refs = bindings(doc, node)
    else:
        doc = json.loads((HERE / 'records.json').read_bytes(), object_pairs_hook=_strict_object_pairs_216_2234)
        refs = json.loads((HERE / 'bindings.json').read_bytes())
        body = (HERE / 'body.bin').read_bytes()
    linked = validate(doc, body, refs, node)
    for name, blob in [('body.bin', body), ('placed.bin', linked),
                       ('records.json', (json.dumps(doc, separators=(',', ':'))+'\n').encode()),
                       ('bindings.json', (json.dumps(refs, indent=2)+'\n').encode())]:
        if args.write:
            (HERE / name).write_bytes(blob)
        if args.build and name == 'records.json':
            compare_records(blob, (HERE / name).read_bytes())
        else:
            require(blob == (HERE / name).read_bytes(), name)


if __name__ == '__main__':
    main()
