"""Compare unlinked rustc Dropper sections to two complete #115 FDEs."""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'wrapper-admission'))
from replay import binding, decode, native, sha, trace

# ring, cleanup-on-unwind, corresponding entry and normal payload targets
FAMILIES = [(0x25006c0, 0x24ad060, 0x24ac690, 0x24a9b70),
            (0x24ff0b0, 0x24ad150, 0x24ac6c0, 0x24aa210)]


def compile_probe(tmp):
    obj = tmp/'probe.o'
    cmd = ['rustc', '--edition=2021', '--crate-type=lib', '-O', '--emit=obj',
           'probe.rs', '-o', obj]
    subprocess.run(cmd, cwd=HERE, check=True)
    digest = sha(obj.read_bytes())
    subprocess.run(cmd, cwd=HERE, check=True)
    assert digest == sha(obj.read_bytes())
    print('repeat object', digest, 'probe.rs', sha((HERE/'probe.rs').read_bytes()))
    nm = subprocess.check_output(['nm', '-S', obj], text=True)
    symbol, = [line.split() for line in nm.splitlines() if 'Dropper' in line]
    assert int(symbol[0], 16) == 0
    section = '.text.'+symbol[3]
    raw = tmp/'dropper.bin'
    subprocess.run(['objcopy', '-O', 'binary', '--only-section='+section, obj, raw], check=True)
    body = raw.read_bytes()
    assert len(body) == int(symbol[1], 16) == 132
    rel = subprocess.check_output(['objdump', '-r', '-j', section, obj], text=True)
    rows = [s.split() for s in rel.splitlines() if 'R_X86_64_' in s]
    assert len(rows) == 5
    for row, name, kind in zip(rows, ['release', '5field17', 'drop_in_place$LT$probe..Entry',
                                     '_Unwind_Resume', 'panic_in_cleanup'],
                               ['GOTPCREL', 'PLT32', 'PLT32', 'PLT32', 'GOTPCREL'], strict=True):
        assert name in row[2] and row[1] == 'R_X86_64_'+kind
        assert row[2].endswith('-0x0000000000000004')
    print('object relocations', rows)
    return body, symbol[3], rows


def compare(src, target, va, rows, destinations):
    assert len(src) == len(target) == 132
    relocs = []
    differing = {i for i, (a, b) in enumerate(zip(src, target)) if a != b}
    allowed = set()
    for (off, kind, label), dest in zip(rows, destinations, strict=True):
        k = int(off, 16)
        assert src[k:k+4] == bytes(4)
        assert va+k+4+int.from_bytes(target[k:k+4], 'little', signed=True) == dest
        allowed.update(range(k, k+4))
        relocs.append(dict(offset=k, kind=kind, expression=label, target=hex(dest)))
    assert differing <= allowed and len(allowed) == 20
    return dict(address=hex(va), size=len(src), source_sha256=sha(src),
                target_body_sha256=sha(target), raw_equal=len(src)-len(differing),
                raw_differences=sorted(differing), relocations=relocs,
                unmasked_equal=len(src)-len(allowed), normalized_equal=len(src))


def run():
    data = native.TARGET.read_bytes()
    assert sha(data) == native.SHA
    print(native.SHA, 'owners', len(native.analyze(data)['owners']))
    frames = {(f['start'], f['end']) for f in native.fde_extents(data)[1]}
    spans = [(w+0x5b5, w+0x5ba) for w in native.MAINS]
    for family in FAMILIES:
        for start, length in zip(family, [341, 132, 40, 952], strict=True):
            assert (start, start+length) in frames
            if length != 952:
                spans.append((start, start+length))
    code = decode(data, spans)
    asm = ''.join(s.rstrip()+'\n' for s in trace(code).splitlines())
    with tempfile.TemporaryDirectory() as tmp:
        src, label, rows = compile_probe(Path(tmp))
    results = []
    for ring, va, entry, payload in FAMILIES:
        callers = [w for w in native.MAINS if binding(code[w+0x5b5]) == ring]
        assert len(callers) == 2
        assert binding(code[ring+0x13c]) == va
        assert binding(code[ring+0x7f]) == binding(code[ring+0xbb]) == payload
        assert binding(code[ring+0xfc]) == binding(code[ring+0x12c]) == entry
        assert binding(code[ring+0x58]) == binding(code[entry+0x15]) == 0x64df4a0
        assert code[entry+0x23].operands[0].imm == payload
        target = native.read(data, va, len(src))[1]
        destinations = [binding(code[ring+0x58]), payload, entry,
                        binding(code[ring+0x144]), binding(code[ring+0x149])]
        record = compare(src, target, va, rows, destinations)
        record.update(callers=list(map(hex, callers)), ring=hex(ring), label=label,
                      component='storage', dependency='rust-alloc', source='dropper.hex',
                      source_offset=0, target_sha256=native.SHA)
        print(hex(va), 'raw', record['raw_equal'], 'qualified', record['normalized_equal'])
        results.append(record)
        for k in [0, 20, 44, 109, 122, 128, 131]:
            bad = bytearray(target)
            bad[k] ^= 1
            try:
                compare(src, bad, va, rows, destinations)
            except AssertionError:
                print('rejected xor 1', hex(va+k))
            else:
                raise ValueError('accepted altered target')
    return {'dropper.hex': src.hex()+'\n', 'instructions.txt': asm,
            'results.json': json.dumps(results, indent=2)+'\n'}


if __name__ == '__main__':
    for name, value in run().items():
        assert (HERE/name).read_text() == value
