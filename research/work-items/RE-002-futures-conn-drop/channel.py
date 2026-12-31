"""Rebuild futures-channel's bounded queue and follow the emitted cleanup edges."""
from collections import defaultdict
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-h1-reader-import')
from reader import SHA, compare, constant, digest, frames, inspect, read, relocations, slots
sys.path.insert(0, 'research/work-items/RE-002-tls-shutdown-conversion')
from replay import controls

HERE = Path(__file__).resolve().parent
ROOT = Path('work/futures-conn-115')
SRC = Path('research/work-items/RE-002-node115-rust-vendor-wave6-census/w6_h2_hyper_tokio_exact')
VA = 0x298a6f0


def caller():
    start = 0x2b43290
    code = read(start, frames[start]['end']-start, '.text')
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    seq = [i for i in md.disasm(code, start) if 0x2b44b72 <= i.address < 0x2b44b7c]
    arg, call = seq
    assert arg.bytes.hex() == 'be01000000' and call.address == 0x2b44b77
    assert call.bytes[0] == 0xe8 and call.address+5+struct.unpack('<i', call.bytes[1:])[0] == VA
    return dict(frame=frames[start], site=call.address, argument=arg.bytes.hex(), call=call.bytes.hex())


def panic(elf, refs):
    msg = constant(elf, refs[428]['symbol'])
    assert msg == read(0x601997, 31) == b'requested buffer size too large'
    name = refs[435]['symbol']
    link, = relocations(elf, name)
    assert (link['offset'], link['kind'], link['addend']) == (0, 1, 0)
    file = constant(elf, link['symbol']).removesuffix(b'\0')
    assert file.endswith(b'/futures-channel-0.3.31/src/mpsc/mod.rs')
    addr = 0x6443708
    n, line, col = struct.unpack('<QII', read(addr+8, 16))
    target = read(slots[addr], n)
    assert target.endswith(b'/z_vendor/futures-channel/src/mpsc/mod.rs')
    assert (line, col) == (352, 5)
    assert struct.unpack('<QII', constant(elf, name)[8:]) == (len(file), line, col)
    return dict(message=msg.decode(), path=target.decode(), line=line, column=col)


def previous():
    p = Path('research/work-items/RE-002-i3929-harness-same-extent-wave2')
    old, = [r for r in json.loads((p/'census.json').read_bytes())['records'] if r['start'] == VA]
    pos = old['source_offset']
    b = (p/'bodies.bin').read_bytes()[pos:pos+560]
    assert digest(b) == old['source_body_sha256']
    result = compare(b, read(VA, 560), old['relocations'])
    assert result['raw_equal_bytes'] == 448 and len(result['non_relocation_difference_offsets']) == 40
    return old, b, result


def run(rep, units):
    base = ROOT/rep
    assert (base/'w6/Cargo.lock').read_bytes() == (SRC/'Cargo.lock').read_bytes()
    old, original, prior = previous()
    files = sorted((base/f'heavy-{units}').glob('driver.*.rcgu.o'))
    if units == 16:
        files += sorted((base/'w6/target/x86_64-unknown-linux-gnu/release/deps').glob('w6_*.w6_*.rcgu.o'))
    funcs = defaultdict(list)
    with ExitStack() as stack:
        for p in files:
            if not p.name.startswith(('driver.stream.', 'driver.hyper-', 'w6_')):
                continue
            obj = ELFFile(stack.enter_context(p.open('rb')))
            for s in obj.get_section_by_name('.symtab').iter_symbols():
                if s['st_size'] and s['st_info']['type'] == 'STT_FUNC':
                    funcs[s.name].append((obj, s))
        elf, sym = next_pair(funcs, lambda k, s: 'futures_channel4mpsc7channel17h' in k
                             and s['st_size'] == 560 and k != old['source_symbol'])
        b, root = inspect(elf, sym, VA)
        if units == 4:
            assert len(root['non_relocation_difference_offsets']) == 63
            return root, b
        prev, = funcs[old['source_symbol']]
        rebuilt, negative = inspect(*prev, VA)
        assert rebuilt == original
        assert [negative[k] for k in prior] == list(prior.values())
        assert root['relocation_qualified'] and root['raw_equal_bytes'] == 489
        refs = {f['offset']: f for f in root['relocations']}
        assert [int(r.get('relative', r['destination']), 16) for r in refs.values()] == [
            0x6355830, 0x6355900, 0x6355830, 0x6355830, *([0x141e251]*4), 0x601997,
            0x6443708, 0x1680e60, 0x15c2db0, 0x15c2db0, 0x1680cab, 0x29e26c0,
            0x1680cab, 0x635de30, 0x63f0a50]
        assert refs[466]['symbol'] == refs[485]['symbol'] and 'drop_slow' in refs[466]['symbol']
        assert 'BoundedInner$LT$core..convert..Infallible' in refs[506]['symbol']
        root.update(source_offset=0, controls=controls(root, b), panic=panic(elf, refs), caller=caller())
        children, code = [], bytearray()

        def follow(ref):
            label = ref['symbol']
            pairs = funcs[label.removeprefix('.text.')]
            pair, = [item for item in pairs if not label.startswith('.text.') or item[0] is elf]
            addr = int(ref.get('relative', ref['destination']), 16)
            raw, row = inspect(*pair, addr)
            assert row['relocation_qualified']
            row.update(source_offset=len(code), controls=controls(row, raw))
            children.append(row)
            code.extend(raw)
            return next((r for r in row['relocations'] if r['offset'] == 72), None)

        shared = follow(refs[466])
        assert shared == follow(refs[506]) and shared['relative'] == '0x2e8a590'
        assert follow(shared) is None
        return dict(target_sha256=SHA, records=[root], helpers=children, prior=negative), b, bytes(code)


def next_pair(funcs, select):
    pair, = [v for k, values in funcs.items() for v in values if select(k, v[1])]
    return pair


def main():
    doc, body, helpers = run('a', 16)
    assert (doc, body, helpers) == run('b', 16)
    control, sample = run('a', 4)
    assert (control, sample) == run('b', 4)
    doc['four_cgu'] = control
    doc['inputs'] = {str(p): digest(p.read_bytes()) for p in
                     [SRC/'Cargo.toml', SRC/'Cargo.lock', SRC/'src/main.rs', ROOT/'heavy.rs', ROOT/'main.rs']}
    print('Linux x86-64 #115', SHA)
    print('two builds each. VA, length, raw, fixed equal, fixed total, qualified, controls')
    for r in [doc['prior'], control, *doc['records'], *doc['helpers']]:
        print(hex(r['start']), r['source_length'], r['raw_equal_bytes'], r['equal_non_relocation_bytes'],
              r['non_relocation_bytes'], r['relocation_qualified'], r.get('controls'))
    print(doc['records'][0]['panic'])
    for name, data in [('channel.bin', body), ('helpers.bin', helpers), ('control.bin', sample),
                       ('records.json', (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(data)
        else:
            assert not sys.argv[1:] and (HERE/name).read_bytes() == data


if __name__ == '__main__':
    main()
