#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-011 / #3922. Compare the complete profiled sender lookup on Linux x86-64."""
from collections import Counter
import copy
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

import capstone as cs
from build import BASE, P, READS, check_inputs, compile_probe, historical, prepare, scratch, sha

check_inputs()
sys.path.insert(0, str(READS))
from verify import Node, Obj, SHA, uleb  # profiled-reads-01, pinned in inputs.json
from oracle import VA, run
from byte_progress import compare

SIZE = 1950
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True
CASES = json.loads(historical(READS / 'cases.json'))
SIBLING = json.loads(historical(READS / 'records.json'))['models'][0]
assert SIBLING['address'] == '0x2a42560'


def decode(body, start):
    insns = list(MD.disasm(body, start))
    assert sum(i.size for i in insns) == len(body)
    return insns


def edges(node):
    chain = {
        0x2a0b970: (1492, 0x232dff0, [0x2a0bdc8]),
        0x232dff0: (2005, 0x29ba3d0, [0x232e36d]),
        0x29ba3d0: (2408, VA, [0x29ba44a, 0x29babee]),
    }
    rows = []
    for begin, (size, callee, expect) in chain.items():
        body = node.func(begin, 0)[0]
        assert len(body) == size
        calls = [i for i in decode(body, begin) if i.mnemonic == 'call'
                 and i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm == callee]
        assert [i.address for i in calls] == expect
        rows.append(dict(start=hex(begin), end=hex(begin + size), fde=hex(node.fde[begin]),
                         sha256=sha(body), callee=hex(callee),
                         calls={hex(i.address): i.bytes.hex() for i in calls}))
    for pc, address, text in [(0x232e2fd, 0x5eb259, b'system_txs_by_block'),
                              (0x232e366, 0x642dc60, None)]:
        i = next(MD.disasm(node.read(pc, 7), pc))
        assert i.mnemonic == 'lea' and pc + i.size + i.disp == address
        if text:
            assert node.read(address, 19) == text
        else:
            assert node.read(node.rel[address], 24) == b'evm_rpc/src/evm_store.rs'
            assert struct.unpack('<QII', node.read(address + 8, 16)) == (24, 627, 32)
    return rows


def extract(out):
    objects = [Obj(path) for path in sorted((out / 'obj').glob('*.o'))]
    (obj, name, f), = [(o, n, f) for o in objects for n, f in o.funcs()
                       if n.startswith('_RNC') and '4lock4read' in n and '6lookup0E' in n]
    return objects, name, f, sha(obj.b)


def data_object(objects, name):
    # Rust supplies local sections and ThinLTO-imported anonymous symbols.
    (obj, k), = [(obj, k) for obj in objects for k, section in enumerate(obj.names)
                 if section == name or section == '.data.rel.ro.' + name]
    return obj, k


def data_proof(node, objects, name, dest):
    obj, k = data_object(objects, name)
    raw = obj.data(k)
    refs = obj.rel[k]
    result = dict(data=raw.hex(), address=hex(dest))
    if len(raw) == 40:
        assert raw[:24] == node.read(dest, 24) == struct.pack('<QQQ', 0, 8, 8)
        assert [(p, t, a) for p, t, a, _ in refs] == [(24, 1, 0), (32, 1, 0)]
        # These are already registered std functions. Bind the actual compiled
        # methods on our two vtables to them, without adding any windows.
        result['methods'] = {}
        for off, _, _, sym in refs:
            nm = sym[0] or obj.names[sym[2]].removeprefix('.text.')
            method, = [m for name, m in obj.funcs() if name == nm]
            address = node.rel[dest + off]
            code = node.func(address, 0)[0]
            rel = method['rel']
            assert [(r['kind'], r['addend']) for r in rel] == [(2, -4), (9, -4), (9, -4)]
            assert 'unwrap_failed' in rel[1]['symbol'] and 'panic_poisoned' in rel[2]['symbol']
            assert node.rel[0x64df830] == 0x1680c10 and node.rel[0x64dffd0] == 0x5c9d1a0
            site = {0x6411220: 0x6411260, 0x63fe250: 0x63fe330}[dest]
            site_info = data_proof(node, objects, rel[0]['symbol'], site)
            assert (site_info['line'], site_info['column']) == (219, 49)
            bound = bytearray(method['body'])
            for r, to in zip(rel, [site, 0x64df830, 0x64dffd0], strict=True):
                struct.pack_into('<i', bound, r['offset'], to - address - r['offset'] - 4)
            assert bound == code
            result['methods'][hex(off)] = dict(symbol=nm, target=hex(address), bytes=len(code),
                source_hash=sha(method['body']), placed_hash=sha(code), relocations=rel,
                location=site_info)
    else:
        assert len(raw) == 24 and raw == node.read(dest, 24)
        (ref,) = refs
        off, kind, add, s = ref
        assert (off, kind) == (0, 1)
        begin = s[3] + add
        length, line, column = struct.unpack('<QII', raw[8:])
        path = obj.data(s[2])[begin:begin + length]
        assert path == node.read(node.rel[dest], length)
        result.update(path=path.decode(), pointer=hex(node.rel[dest]), line=line, column=column)
    return result


def bindings(node, objects, f):
    # No operand bytes of the target reader are used to choose a destination.
    sibling = SIBLING['fields']
    slots = {int(r['target'], 16): int(r['slot'], 16) for r in sibling if 'slot' in r}
    constants = {r['data']: int(r['target'], 16) for r in sibling if 'data' in r}
    known = {k: int(v, 16) for k, v in CASES['bindings'].items()}
    known['option13unwrap_failed$'] = 0x1680c10
    slots[0x1680c10], = [k for k, v in node.rel.items() if v == 0x1680c10]
    table = {}
    data = {}
    for r in f['rel']:
        symbol = r['symbol']
        if symbol in table:
            continue
        if 'data' in r:
            addr = constants[r['data']]
            assert node.read(addr, len(r['data']) // 2).hex() == r['data']
            source = 'sibling constant'
        elif re.match(r'^anon\.[0-9a-f]+\.1\.llvm', symbol):
            obj, k = data_object(objects, symbol)
            raw = obj.data(k)
            assert raw == struct.pack('<QQII', 0, 19, 119, 33)
            addr, = [p for p, v in node.rel.items()
                     if v == 0x432b6f and node.read(p, 24) == raw]
            source = 'unique spot_meta location'
        else:
            addr, = [v for pattern, v in known.items() if re.search(pattern, symbol)]
            source = 'sibling binding' if addr != 0x1680c10 else 'unwrap helper'
        if symbol.startswith(('anon.', '.data.rel.ro.')):
            data[symbol] = data_proof(node, objects, symbol, addr)
        item = dict(address=hex(addr), basis=source)
        if r['kind'] == 9:
            assert node.rel[slots[addr]] == addr
            item['slot'] = hex(slots[addr])
        table[symbol] = item
    return table, data


def place(body, rel, table):
    assert len(body) == SIZE, 'extent'
    fields = {}
    for i in decode(body, VA):
        if any(o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP for o in i.operands):
            # Capstone 5 reports disp_size=2 on some 66-prefixed SSE forms.
            # Verify the actual RIP ModRM, full signed field and instruction end.
            assert i.modrm & 0xc7 == 5 and i.disp_offset + 4 == i.size
            assert struct.unpack_from("<i", i.bytes, i.disp_offset)[0] == i.disp
            fields[i.address - VA + i.disp_offset] = i
        if i.mnemonic == 'call' and i.operands[0].type == cs.CS_OP_IMM:
            assert i.imm_size == 4
            fields[i.address - VA + i.imm_offset] = i
    assert sorted(fields) == [r['offset'] for r in rel], 'operand set'
    placed = bytearray(body)
    records = []
    for r in rel:
        i = fields[r['offset']]
        off = r['offset']
        entry = table[r['symbol']]
        expected = 4 if i.mnemonic == 'call' and i.imm_size else 9 if 'slot' in entry else 2
        assert r['kind'] == expected and body[off:off + 4] == bytes(4), 'RELA'
        addr = int(entry.get('slot', entry['address']), 16)
        value = addr + r['addend'] - (VA + off)
        struct.pack_into('<i', placed, off, value)
        records.append(dict(**r, width=4, instruction=hex(i.address), operand=i.mnemonic,
                            **entry, displacement=value, effective=hex(i.address + i.size + value)))
    return bytes(placed), records


def frame(node, f):
    target, cfi, lsda, aug = node.func(VA, len(f['lsda']))
    assert aug == f['augmentation'] == 'zPLR' and cfi == f['cfi'], 'CFI'
    assert lsda == f['lsda'] and len(lsda) == 76, 'LSDA'
    at = node.fde[VA]
    length, cie = struct.unpack('<II', node.read(at, 8))
    raw = node.read(at, length + 4)
    assert raw[16] == 4
    pointer = at + 17 + struct.unpack_from('<i', raw, 17)[0]
    assert (at, at + 4 - cie, pointer) == (0x116c768, 0x103d604, 0x251af8)
    assert lsda[:4] == bytes.fromhex('ff9b4501')
    n, cursor = uleb(lsda, 4)
    end = cursor + n
    sites = []
    boundaries = {i.address - VA for i in decode(target, VA)} | {SIZE}
    while cursor < end:
        start, cursor = uleb(lsda, cursor)
        count, cursor = uleb(lsda, cursor)
        pad, cursor = uleb(lsda, cursor)
        action, cursor = uleb(lsda, cursor)
        assert {start, start + count, pad} <= boundaries
        sites.append([hex(VA + start), hex(VA + start + count), hex(VA + pad) if pad else None, action])
    assert cursor == end
    return dict(fde=hex(at), raw=raw.hex(), cie=hex(at + 4 - cie), program=cfi.hex(),
                augmentation=aug, lsda_va=hex(pointer), lsda=lsda.hex(), sites=sites)


def verify_one(node, out):
    objects, symbol, f, object_digest = extract(out)
    body = f['body']
    table, data = bindings(node, objects, f)
    placed, relocations = place(body, f['rel'], table)
    target = node.func(VA, 0)[0]
    metrics = compare(body, target, relocations)
    assert (metrics['raw_equal_bytes'], metrics['equal_non_relocation_bytes']) == (1766, 1766)
    assert placed == target, 'placement'
    rec = dict(start=VA, end=VA + SIZE, symbol=symbol, object_sha256=object_digest,
               source_offset=0, source_body_sha256=sha(body), target_body_sha256=sha(target),
               placed_body_sha256=sha(placed), placed_equal_bytes=SIZE, **metrics,
               target_hex=target.hex(), raw_hex=body.hex(), relocations=relocations,
               data=data, unwind=frame(node, f))
    return rec, f, table


def controls(node, f, table):
    from oracle import x
    rejected = {}
    original = node.func(VA, 0)[0]

    def validate(g, mapping):
        code, _ = place(g['body'], g['rel'], mapping)
        assert code == original, 'placement'
        frame(node, g)

    def reject(label, reason, g=f, mapping=table):
        try:
            validate(g, mapping)
        except AssertionError as err:
            assert str(err) == reason, (label, err)
            rejected[label] = reason
        else:
            raise AssertionError(label)

    reject('truncation', 'extent', dict(f, body=f['body'][:-1]))
    for label, key, off, why in [('native branch', 'body', 0x2a35961 - VA, 'placement'),
                                 ('landing pad', 'lsda', 13, 'LSDA'), ('CFA', 'cfi', 2, 'CFI')]:
        damaged = bytearray(f[key])
        damaged[off] ^= 1
        reject(label, why, dict(f, **{key: bytes(damaged)}))
    for i in range(len(f['rel'])):
        reject(f'missing RELA {i}', 'operand set', dict(f, rel=f['rel'][:i] + f['rel'][i+1:]))
    swapped = copy.deepcopy(table)
    clock, = [s for s in table if 'Timespec3now' in s]
    sub, = [s for s in table if 'Timespec12sub_timespec' in s]
    swapped[clock], swapped[sub] = swapped[sub], swapped[clock]
    reject('swapped clock bindings', 'placement', mapping=swapped)
    shifted = copy.deepcopy(f)
    next(r for r in shifted['rel'] if r['addend'] == 20)['addend'] = -4
    reject('report field addend', 'placement', shifted)

    mutations = []
    for pc, old, new, mode, native in [
        (0x2a35797, 0x84, 0x85, 0, -1), (0x2a35917, 0x84, 0x85, 1, -1),
        (0x2a35ac7, 0x20, 0x21, 0, -1), (0x2a35ae2, 0x20, 0x21, 2, -1),
        (0x2a357e1, 0x85, 0x84, 0, 0), (0x2a35961, 0x85, 0x84, 2, 0),
    ]:
        assert node.read(pc, 1) == bytes([old])
        args = [('++', native, mode)]
        expected = run(node, selected=args)[0]['target']
        try:
            observed = run(node, {pc: new}, args)[0]['target']
        except x.Panicked as err:
            observed = str(err)
        assert observed != expected and (observed == 'panic-explicit') == (old == 0x84)
        mutations.append(dict(pc=hex(pc), before=old, after=new, tracking=mode,
                              native=native, rows='++', original=expected, mutated=observed))
    return dict(rejected=rejected, interpreted=mutations)


def test_outputs(node, out, h):
    rows = run(node)
    (h / 'src/input.txt').write_text(''.join(
        f"{r['rows']},{r['native']},{r['tracking']}\n" for r in rows), encoding="utf-8")
    stdout = compile_probe(out, h, test=True)
    senders = stdout.split('SENDERS\n')[1].split('END')[0].splitlines()
    for actual, r in zip(senders, rows, strict=True):
        assert r['target'] == actual, (r, actual)
        r['rust'] = actual
    assert len(rows) == 204 and 'test result: ok. 1 passed' in stdout
    return rows, stdout


def other_order(node, out, h):
    # Same function with a different way to construct a non-native address.
    src = h / 'src/main.rs'
    key = 'address::erc20_system_address(index as u64)'
    assert src.read_text(encoding="utf-8").count(key) == 1
    src.write_text(src.read_text(encoding="utf-8").replace('mod address;', '').replace(key, '''let mut result = [0; 20];
                    result[0] = 0x20;
                    result[12..].copy_from_slice(&(index as u64).to_be_bytes());
                    result'''), encoding="utf-8")
    compile_probe(out, h)
    objs, sym, f, digest = extract(out)
    target = node.func(VA, 0)[0]
    table, _ = bindings(node, objs, f)
    placed, rel = place(f['body'], f['rel'], table)
    metrics = compare(f['body'], target, rel)
    misses = [i for i in range(SIZE) if placed[i] != target[i]]
    assert misses == metrics['non_relocation_difference_offsets'] and len(misses) == 40
    return dict(symbol=sym, object_sha256=digest, body_sha256=sha(f['body']), raw_hex=f['body'].hex(),
                source_sha256=sha(src.read_bytes()), relocations=rel, placed_equal_bytes=SIZE-len(misses),
                placed_sha256=sha(placed), **metrics)


def candidate(rec):
    path = P.relative_to(Path.cwd()).as_posix()
    evidence = path + '/records.json'
    row = dict(id='node115-fp-i3922-system-sender-read-2a35640',
               label='EVM RPC profiled read for system transaction sender by token contract (0x2a35640)',
               component='evm-rpc', target='node115', start=VA, end=VA + SIZE,
               target_body_sha256=rec['target_body_sha256'],
               source=dict(path=path + '/body.bin', encoding='binary', offset=0, length=SIZE,
                           body_sha256=rec['source_body_sha256']),
               source_kind='first-party clean-room rebuild',
               boundary_basis='Complete #115 .eh_frame FDE and rustc 1.95.0 ThinLTO STT_FUNC with 46 checked RELA fields',
               evidence=evidence, relocations=dict(path=evidence, pointer=['records', 0, 'relocations']))
    return dict(schema_version=1, windows=[row])


def main():
    if sys.argv[1:] not in ([], ['--record']):
        raise SystemExit('expected no arguments or --record')
    assert '1.95.0 (59807616e' in subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True)
    node = Node()
    chain = edges(node)
    print(P.name, 'issue #3922', BASE)
    print('python3 -B', P.relative_to(Path.cwd()) / 'verify.py')
    print('#115', SHA, 'x86_64-unknown-linux-gnu')
    print('0x2a0bdc8 -> 0x232dff0, 0x232e36d -> 0x29ba3d0, 0x29ba44a and 0x29babee -> 0x2a35640')
    for number in (1, 2):
        with scratch() as folder:
            out = Path(folder)
            h = prepare(out)
            inputs = {str(p.relative_to(h)): sha(p.read_bytes()) for p in sorted(h.rglob('*')) if p.is_file()}
            compile_probe(out, h)
            current, f, table = verify_one(node, out)
            print('build', number, 'object', current['object_sha256'], 'body', current['source_body_sha256'])
            if number == 1:
                record, hashes, body = current, inputs, f['body']
                negative = controls(node, f, table)
                baseline = other_order(node, out, h)
            else:
                assert record == current and hashes == inputs
                rows, testlog = test_outputs(node, out, h)
    print('alternate address construction: 40 fixed differences, placed 1910/1950')
    print('0x2a35640..0x2a35dde raw 1766/1950, fixed 1766/1766, placed 1950/1950')
    print('RELA counts', dict(sorted(Counter(r['kind'] for r in record['relocations']).items())))
    print('unwind program equal, 76 LSDA bytes equal, 11 call-site ranges')
    print('Rust layout and lock release passed, 204/204 interpreted outputs equal')
    print('controls rejected', len(negative['rejected']), 'changed interpreter results', len(negative['interpreted']))
    print('1 relocation-qualified candidate, 0 raw-equal, 0 new registered windows or gates')
    records = dict(base=BASE, target_sha256=SHA, build_inputs=hashes, callers=chain,
                   records=[record], alternate=baseline, controls=negative)
    files = {'records.json': records, 'vectors.json': rows, 'candidate.json': candidate(record)}
    blobs = {k: (json.dumps(v, indent=2) + '\n').encode() for k, v in files.items()}
    # Preserve libtest's terminal spaces and blank lines losslessly.
    log = json.dumps(testlog.splitlines(keepends=True), indent=2) + '\n'
    blobs.update({'body.bin': body, 'rust-test.log': log.encode()})
    for name, blob in blobs.items():
        path = P / name
        if '--record' in sys.argv:
            path.write_bytes(blob)
        # Cargo's timing suffix varies across hosts. Keep the original log.
        if name == 'rust-test.log':
            previous = ''.join(json.loads(path.read_bytes()))
            assert previous.split('finished in ')[0] == testlog.split('finished in ')[0], name
            for output in (previous, testlog):
                assert re.fullmatch(r'[0-9]+(?:[.][0-9]+)?s\n\n', output.split('finished in ')[1])
        else:
            assert path.read_bytes() == blob, name


if __name__ == '__main__':
    main()
