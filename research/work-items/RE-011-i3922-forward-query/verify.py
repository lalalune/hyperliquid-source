"""Node #115, RE-011 #3922. Offline compiler and call-site comparison for append_pair."""
import argparse
from copy import deepcopy
import importlib.util
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sibling = HERE.parent / 'RE-011-i3922-rpc-forwarder-and-limiter' / 'verify.py'
spec = importlib.util.spec_from_file_location('rpc_response_proof', sibling)
proof = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proof)
Image, elf, encode = proof.Image, proof.elf, proof.encode
require, sha = proof.require, proof.sha
WITNESS = HERE / 'witness.json'
START, SIZE = 0x17094b0, 299
SYMBOL = 'Serializer$LT$T$GT$11append_pair'
MESSAGE = b'url::form_urlencoded::Serializer finished'
# (object field offset, kind, node operand before GOT, final reference, linked role)
FIELDS = [
    (127, 4, 0x1770ca0, 0x1770ca0, '14append_encoded'),
    (182, 4, 0x1770ca0, 0x1770ca0, '14append_encoded'),
    (207, 2, 0x47e73f, 0x47e73f, 'message'),
    (214, 2, 0x640c210, 0x640c210, 'form'),
    (225, 9, 0x64df770, 0x1680bd0, 'expect_failed'),
    (232, 2, 0x64c76a8, 0x64c76a8, 'url'),
    (238, 9, 0x64df830, 0x1680c10, 'unwrap_failed'),
    (254, 4, 0x1770f30, 0x1770f30, 'do_reserve_and_handle'),
    (281, 4, 0x1770f30, 0x1770f30, 'do_reserve_and_handle'),
]
LOCATIONS = {'form': ('form_urlencoded', 'src/form_urlencoded.rs', 361, 10),
             'url': ('url', 'src/main.rs', 3168, 32)}


def data(im, pc, role, native):
    if role == 'message':
        require(im.read(pc, len(MESSAGE)) == MESSAGE, 'finished message')
        return MESSAGE.decode()
    crate, local, line, col = LOCATIONS[role]
    length, row, column = struct.unpack('<QII', im.read(pc+8, 16))
    path = im.read(im.slots[pc], length).decode()
    require((row, column) == (line, col) and
            (path.endswith('/z_vendor/' + crate + '/src/lib.rs') if native else path == local),
            'source location')
    return dict(path=path, line=row, column=column)


def callers(native):
    parent = 0x17480e0
    require(proof.extent(native, parent) == 15486, 'forwarder FDE')
    result = []
    for pc, dest in [(0x17491da, 0x5d02040), (0x17491f6, START),
                     (0x1749247, 0x5d02200), (0x174b8c9, 0x174ed40)]:
        got = pc == 0x17491da
        call = native.read(pc, 6 if got else 5)
        require(call.startswith(b'\xff\x15' if got else b'\xe8'), 'query call')
        slot = pc + len(call) + struct.unpack('<i', call[-4:])[0]
        require((native.slots[slot] if got else slot) == dest, 'caller destination')
        result.append(dict(call=pc, operand=slot, target=dest))
    return result


def capture(directory):
    link = Image(directory / 'joint')
    name, va, linked, post = link.function(SYMBOL)
    code, rel, symbols, info = proof.obj_function(directory, name, SIZE)
    refs = []
    for row, sym, r, (_, _, _, _, role) in zip(rel, symbols, post, FIELDS, strict=True):
        require((row['offset'], row['kind']) == (r['offset'], r['kind']), 'link fields')
        slot, dest = link.edge(va, row)
        ref = dict(operand=slot, address=dest, object_reference=sym, linked_addend=r['addend'])
        if r['kind'] == 2:
            ref['data'] = data(link, dest, role, False)
        else:
            ref['symbol'] = link.names[dest]
            ref['size'] = next(s[4] for s in link.syms if s[0] == link.names[dest] and s[3] == dest)
        refs.append(ref)
    other = Image(directory / 'separate')
    ctrl, _, short, _ = other.function(SYMBOL)
    require(len(short) == 118, 'separate-crate control')
    return dict(symbol=name, address=va, linked_hex=linked.hex(), source_hex=code.hex(),
                link_sha256=sha(link.blob), file=info, fde=link.frame(va), relocations=rel, refs=refs,
                control=dict(symbol=ctrl, size=len(short), body_sha256=sha(short), link_sha256=sha(other.blob)))


def evaluate(native, saved):
    source = bytes.fromhex(saved['source_hex'])
    linked = bytes.fromhex(saved['linked_hex'])
    rel = saved['relocations']
    nf, sf = native.frame(START), saved['fde']
    require(nf['range'] == sf['range'] == len(source) == len(linked) == SIZE, 'function extent')
    require(nf['cfi'] == sf['cfi'] and not nf['lsda'] and not sf['lsda'], 'CFI')
    require(SYMBOL in saved['symbol'] and sf['entry'] == saved['address'] and
            saved['control']['size'] == 118, 'selected STT_FUNC')
    target = native.read(START, SIZE)
    score = elf.bp.compare(source, target, rel)
    require(score['relocation_qualified'] and elf.bp.compare(source, linked, rel)['relocation_qualified'],
            'unplaced function comparison')
    bindings, seen = [], {}
    for row, src, (off, kind, slot, dest, role) in zip(rel, saved['refs'], FIELDS, strict=True):
        require(row == dict(offset=off, kind=kind, addend=-4) and source[off:off+4] == bytes(4),
                'object field')
        require(native.edge(START, row) == (slot, dest), 'node destination')
        operand = saved['address'] + off + 4 + struct.unpack_from('<i', linked, off)[0]
        require(src['operand'] == operand and (kind == 9 or src['address'] == operand), 'link destination')
        require(seen.setdefault(dest, src['address']) == src['address'], 'repeated helper')
        ref = dict(target_operand=slot, target=dest, role=role, source=src)
        if kind == 2:
            ref['target_data'] = data(native, dest, role, True)
            if role == 'message':
                require(src['data'] == ref['target_data'], 'literal')
            else:
                _, path, line, column = LOCATIONS[role]
                require(src['data'] == dict(path=path, line=line, column=column), 'probe source location')
        else:
            require(role in src['symbol'] and role in src['object_reference'], 'compiler reference')
            ref['target_size'] = proof.extent(native, dest)
        bindings.append(ref)
    require(len(seen) == len(set(seen.values())), 'distinct roles')
    return dict(start=START, source_offset=0, end=START+SIZE, source_body_sha256=sha(source), target_body_sha256=sha(target),
                target_fde=nf, relocations=rel, bindings=bindings, comparison=score, caller_edges=callers(native))


def outputs(native, saved):
    record = evaluate(native, saved)
    packet = HERE.relative_to(ROOT).as_posix()
    evidence = packet + '/records.json'
    window = dict(id='node115-i3922-forward-query-17094b0', component='evm-rpc', target='node115',
                  label='form_urlencoded::Serializer<url::UrlQuery>::append_pair in the RPC forwarder (0x17094b0)',
                  dependency='vendored-crates', dependency_identity='vendored-crates:form_urlencoded',
                  start=START, end=START+SIZE, target_body_sha256=record['target_body_sha256'],
                  source=dict(path=packet+'/object.bin', encoding='binary', offset=0, length=SIZE,
                              body_sha256=record['source_body_sha256']),
                  source_kind='published-crate rebuild', evidence=evidence,
                  boundary_basis='Complete node #115 FDE and whole unplaced STT_FUNC. Equal CFI.',
                  relocations=dict(path=evidence, pointer=['records', 0, 'relocations']))
    score = record['comparison']
    print(f'{START:#x} {SIZE} bytes, {score["raw_equal_bytes"]} raw, '
          f'{score["equal_non_relocation_bytes"]} equal outside {len(FIELDS)} fields, CFI equal')
    return {HERE / 'object.bin': bytes.fromhex(saved['source_hex']),
            HERE / 'records.json': encode(dict(target_sha256=elf.SHA256, records=[record])),
            WITNESS: encode(dict(schema_version=1, windows=[window]))}


def controls(native, saved):
    def reject(label, probe):
        try:
            evaluate(native, probe)
        except ValueError:
            print('rejected', label)
            return
        raise ValueError('accepted ' + label)

    for key, off in [('source_hex', 0x66), ('linked_hex', 127)]:
        probe = deepcopy(saved)
        code = bytearray.fromhex(probe[key])
        code[off] ^= 1
        probe[key] = code.hex()
        reject('separator' if key == 'source_hex' else 'redirected call', probe)
    probe = deepcopy(saved)
    probe['source_hex'] = saved['source_hex'][:-2]
    reject('short extent', probe)
    probe = deepcopy(saved)
    probe['refs'][5]['data']['line'] += 1
    reject('URL coordinate', probe)
    probe = deepcopy(saved)
    probe['relocations'].pop()
    reject('missing reserve field', probe)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--builds', type=Path, nargs=2)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--self-test', action='store_true')
    args = parser.parse_args()
    print('RE-011 #3922', elf.SHA256)
    native = Image(elf.NODE, True)
    file = HERE / 'compiler.json'
    if args.builds:
        first, second = args.builds
        saved = capture(first)
        require(first.resolve() != second.resolve() and encode(saved) == encode(capture(second)),
                'two independent compiles')
        print('two identical links', saved['link_sha256'], 'separate control', saved['control']['size'])
    else:
        saved = elf.bp.loads_evidence(file.read_text())
    result = outputs(native, saved)
    if args.self_test:
        controls(native, saved)
    for path, blob in {file: encode(saved), **result}.items():
        if args.write:
            path.write_bytes(blob)
        else:
            require(path.read_bytes() == blob, 'changed ' + path.name)
        print(sha(blob), path.name)


if __name__ == '__main__':
    main()
