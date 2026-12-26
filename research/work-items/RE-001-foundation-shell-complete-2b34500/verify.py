"""RE-001 #3906. Rebuild and check the completion branch of the shell task."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-foundation-shell-spawn-2b3c9d0'))
from check import TASK_GOT, c, digest, eh_frame_records, rebuild, resolve, symbol, unwind

START = 0x2b34500
POLL = 0x2b1d460
EDGES = [
    -0x1130, 0x94cf2b, 0x64c5e90, 0x64df730, 0x94cf06, 0x64c5e78, 0x64df730,
    0x5cdf410, 0x64e0510, 0x2aae1b0, 0x5cdf410, 0x64e0510, 0x2aaf700,
    0x64df4a0, 0x64df6c8, 0x43507c, 0x64c5ea8, 0x64df6b8, 0x94d9c5,
    0x64c6970, 0x64df6b8, 0x64c5ed8, 0x94cf78, 0x64c5ec0, 0x94cf4e,
    0x64df730, 0x2aae1b0, 0x64df4a0, 0x63f0a50, 0x64e18e0, 0x64df4c0,
    0x64dfe88, 0x64dfe90, -0x460, -0x458, 0x64df4a0,
]
GOT = {**TASK_GOT, 0x64df6c8: (0x1689420, 'usize as core::fmt::Display')}
LOC = {0x64c5e90: 188, 0x64c5e78: 189, 0x64c5ea8: 200, 0x64c6970: 584,
       0x64c5ed8: 471, 0x64c5ec0: 472}


def data(t, defs, sym, va):
    obj, sym = defs[sym.name]
    j = sym['st_shndx']
    off, length = sym["st_value"], sym["st_size"]
    buf = obj.bytes(j)[off:off+length]
    assert len(buf) == length and (va not in LOC or off == 0)
    if va not in LOC:
        assert buf and buf == t.read(va, len(buf))
        return repr(buf)
    size, line, col = struct.unpack('<QII', buf[8:])
    length, l, n = struct.unpack('<QII', t.read(va+8, 16))
    assert (line, col) == (l, n) == (LOC[va], 21 if va == 0x64c6970 else 9)
    kind, src, add = obj.relocs[j][0]
    assert kind == 1
    off = src['st_value'] + add
    suffix = b'/src/runtime/task/' + (b'core.rs' if line == 584 else b'state.rs')
    assert obj.bytes(src['st_shndx'])[off:off+size].endswith(suffix)
    assert t.read(t.rel[va], length).endswith(suffix)
    return f'{suffix.decode()}:{line}:{col}'


def check_body(body, code, rel):
    def valid(b):
        if len(b) != len(body):
            return False
        dests = [struct.unpack_from('<i', b, r['offset'])[0] if r['type'] in (22, 23)
                 else resolve(START, b, r['offset']) for r in rel]
        if dests != EDGES:
            return False
        try:
            return c.byte_progress.compare(body, b, rel)['relocation_qualified']
        except ValueError:
            return False

    stats = c.byte_progress.compare(body, code, rel)
    assert valid(code) and not valid(code[:-1]) and not valid(code+b'\0')
    assert not valid(code[1:]+b'\0')
    for i in range(len(code)):
        changed = bytearray(code)
        changed[i] ^= 1
        assert not valid(changed)
    for off, dest in [(0x155, 0x2aaf700), (0xfd, 0x64c5e78), (0x224, 0x43507d)]:
        changed = bytearray(code)
        struct.pack_into('<i', changed, off, dest-START-off-4)
        assert c.byte_progress.compare(body, changed, rel)['relocation_qualified']
        assert not valid(changed)
        print('rejected redirection', hex(START+off), hex(dest))
    print('rejected all single-byte low-bit flips, shift, truncation, extension')
    return stats


def extract(directory):
    defs, funcs = {}, {}
    for path in sorted(directory.glob('driver.*rcgu.o')):
        obj = c.Obj(path)
        for s in obj.st.iter_symbols():
            if s.name.startswith('anon.') and isinstance(s['st_shndx'], int):
                defs[s.name] = obj, s
        if 'driver.blocking.' in path.name:
            for fn in obj.funcs:
                funcs[fn[0]] = obj, fn
    (obj, fn), = [(o, f) for o, f in funcs.values()
                  if '8complete17h' in f[0] and len(f[1]) == 916]
    caller, = [f for o, f in funcs.values() if '4task3raw4poll' in f[0]
               and any(symbol(o, s) == fn[0] for _, k, s, _ in f[2] if k == 4)]
    print('caller', c.demangle([caller[0]])[0], len(caller[1]), digest(caller[1]))
    assert len(caller[1]) == 1246
    return obj, fn, defs, funcs


def compare(t, target, frame, directory):
    obj, fn, defs, funcs = extract(directory)
    name, = c.demangle([fn[0]])
    assert name.startswith('tokio::runtime::task::harness::Harness<T,S>::complete::')
    body, code = fn[1], target.body(START)
    assert len(body) == len(code) == frame['end']-START == 916
    rel, labels, drops = c.rows_for(fn), [], {}
    for row, (i, k, sym, add), va in zip(rel, fn[2], EDGES, strict=True):
        row.pop('symbol')
        key = symbol(obj, sym)
        label, = c.demangle([key])
        if k == 22:
            assert add == -4 and 'context::CONTEXT' in label and va == -0x1130
            row['relaxation'] = 'gottpoff-ie-le'
        elif k == 23:
            assert 'LOCAL_PANIC_COUNT' in label and va == -0x460+add
            row['tls_offset'] = -0x460
        else:
            assert add == -4 and resolve(START, code, i) == va
            if k == 9:
                addr, token = GOT[va]
                assert token in label and t.rel[va] == addr
                assert addr in t.fde or va == 0x64dfe90
            elif k == 2:
                if va == 0x5cdf410:
                    assert 'eager::destroy' in label and va in t.fde
                else:
                    label = data(t, defs, sym, va)
            else:
                assert k == 4
                if va == 0x63f0a50:
                    assert label == target.plt_import(va) == '_Unwind_Resume'
                else:
                    assert {0x2aae1b0: '::Stage<', 0x2aaf700: '::Cell<'}[va] in label
                    assert 'drop_in_place' in label and 'blocking::shell::wait_inner' in label
                    drop = funcs[key][1]
                    ref = target.body(va)
                    if va == 0x2aaf700:
                        assert len(drop[1]) == len(ref) == 194
                        assert c.byte_progress.compare(drop[1], ref, c.rows_for(drop))['relocation_qualified']
                    else:
                        assert (len(drop[1]), len(ref)) == (199, 208)
                    drops[hex(va)] = dict(compiled=len(drop[1]), target=len(ref),
                                          compiled_sha256=digest(drop[1]), target_sha256=digest(ref))
        print(hex(START+i), k, add, hex(va), label)
        labels.append(label)
    stats = check_body(body, code, rel)
    table = unwind(t, frame, obj, fn)
    print(name, stats, 'FDE', hex(frame['fde']), 'LSDA', hex(frame['lsda']), len(table)//2)
    row = dict(start=START, end=frame['end'], offset=0, component='foundation',
               dependency='vendored-crates', symbol='Shell task '+name,
               body_sha256=digest(body), target_body_sha256=digest(code), relocations=rel,
               destinations=list(map(hex, EDGES)), names=labels, exception_table=table,
               got={hex(k): hex(v[0]) for k, v in GOT.items() if k in EDGES}, drops=drops,
               **{k: frame[k] for k in ('cie', 'fde', 'lsda')}, **stats)
    doc = dict(target_sha256=c.SHA, windows_total=1, bytes_total=len(body),
               raw_equal_bytes=stats['raw_equal_bytes'], windows=[row])
    return body, json.dumps(doc, indent=2).encode()+b'\n'


EXPECTED_PLAN_EXACT = {'prefix': 'node115-foundation-shell-complete-'}

def plan_exact_mismatch(value):
    return None if value == EXPECTED_PLAN_EXACT else 'plan.json'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if plan_exact_mismatch(_exact_json.load(open(_exact_dir / 'plan.json'))):
        raise AssertionError('plan.json exact mismatch')
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert args.dirs[0].resolve() != args.dirs[1].resolve()
    t, target = c.Target(), rebuild.Target()
    assert digest(t.raw) == c.SHA
    print(c.SHA, capstone.__version__)
    cies, frames = eh_frame_records(t.raw)
    frame, = [f for f in frames if f['start'] == START]
    assert cies[frame['cie']]['personality_slot'] == 0x64efa28
    assert t.rel[0x6449b00] == POLL and t.fde[POLL] == POLL+1331
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    assert (0x2b1d7a8, 5, 'call', hex(START)) in md.disasm_lite(target.body(POLL), POLL)
    assert t.rel[0x64e06b0] == 0x5c9f140
    assert t.read(0x5c9f140, 14) == bytes.fromhex('6448833c25a0fbffff000f94c0c3')
    first, second = [compare(t, target, frame, d) for d in args.dirs]
    assert first == second
    for file, content in zip(('bodies.bin', 'census.json'), first):
        if args.write:
            (HERE/file).write_bytes(content)
        assert (HERE/file).read_bytes() == content
        print(file, digest(content))
    c.HERE = HERE
    c.verify()


if __name__ == '__main__':
    main()
