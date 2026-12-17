"""Build only the reconstructed Rust. Read native ELF sections offline."""
import hashlib
import json
import subprocess as sp
import tempfile
from pathlib import Path

here = Path(__file__).parent
src = Path('src/node115-digest-reference-handoff')
binary = Path('artifacts/node/115/hl-node')
target = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sha = lambda b: hashlib.sha256(b).hexdigest()
run = lambda *args: sp.check_output(args, text=True)
data = binary.read_bytes()
assert __debug__ and sha(data) == target
frames = run('readelf', '-wf', binary)
text = next(l.split() for l in run('readelf', '-WS', binary).splitlines() if ' .text ' in l)
assert int(text[3], 16) - int(text[4], 16) == 4096
flags = ['rustc', '--edition=2024', '-O', '--crate-type=lib', '--emit=obj']


def build(path, label):
    with tempfile.TemporaryDirectory() as tmp:
        obj, buf = Path(tmp)/'unit.o', Path(tmp)/'body'
        run(*flags, path, '-o', obj)
        sym, = [l.split() for l in run('readelf', '-Ws', obj).splitlines()
                if ' FUNC ' in l and label in l]
        assert int(sym[1], 16) == 0
        section = '.text.' + sym[-1]
        assert section not in run('objdump', '-r', '-j', section, obj)
        run('objcopy', '-O', 'binary', '-j', section, obj, buf)
        raw = buf.read_bytes()
        assert len(raw) == int(sym[2]) > 0
        return raw


def record(label, source, a, b, calls):
    assert f'pc={a:016x}..{b:016x}' in frames
    refs = {}
    for va in calls:
        x = data[va-4096:va-4096+5]
        assert x[0] == 232 and va+5+int.from_bytes(x[1:], 'little', signed=True) == a
        refs[hex(va)] = x.hex()
    x = data[a-4096:b-4096]
    raw = build(source, label)
    assert raw == build(source, label)
    diff = [k for k in range(max(len(x), len(raw))) if x[k:k+1] != raw[k:k+1]]
    source_files = [source] if label == 'partition' else [source, src/'timer.rs']
    return dict(label=label, start=hex(a), end=hex(b), size=len(x), calls=refs,
                sources={str(f): sha(f.read_bytes()) for f in source_files},
                dependency='rust-alloc', target_body_sha256=sha(x), compiler_sha256=sha(raw),
                emitted=len(raw), raw_equal=x == raw, differing_offsets=diff,
                compiler_hex=raw.hex(), relocations=[])


count = record('partition', here/'count.rs', 0x4ca3b70, 0x4ca3c95, [0x4de45d2, 0x4de5642])
rank = record('history_rank', src/'lib.rs', 0x57f2890, 0x57f298a, [0x4de461a, 0x4de568a])
assert count['raw_equal'] and not rank['raw_equal']
raw = bytes.fromhex(count['compiler_hex'])
for i in range(len(raw)):
    bad = bytearray(raw)
    bad[i] ^= 1
    assert bad != data[0x4ca2b70:0x4ca2c95]
with tempfile.TemporaryDirectory() as tmp:
    # Preserve the initial equivalent ascent ordering as a compiler control.
    path = Path(tmp)/'initial.rs'
    body = (here/'count.rs').read_text().replace('                level += 1;\n', '')
    path.write_text(body.replace('parent = up;', 'parent = up;\n                level += 1;'))
    initial = build(path, 'partition')
    before = [i for i, (x, y) in enumerate(zip(initial, raw, strict=True)) if x != y]
    assert len(before) == 22
    exe = Path(tmp)/'tests'
    run('rustc', '--edition=2024', '-O', '--test', here/'count.rs', '-o', exe)
    assert '1 passed' in run(exe)
print(json.dumps(dict(target=target, flags=flags, rustc=run('rustc','-vV'),
                      initial_hex=initial.hex(), initial_differences=before,
                      rejected=len(raw), tree_cases=576, records=[count, rank]), indent=2))
