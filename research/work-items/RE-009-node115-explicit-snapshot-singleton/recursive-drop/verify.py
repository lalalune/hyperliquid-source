"""Compare unlinked rustc recursive record to its complete #115 FDE."""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'wrapper-admission'))
from replay import binding, decode, native, sha, trace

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
    symbol, = [line.split() for line in nm.splitlines() if 'drop_in_place$LT$probe..Record' in line]
    assert int(symbol[0], 16) == 0
    section = '.text.'+symbol[3]
    raw = tmp/'record.bin'
    subprocess.run(['objcopy', '-O', 'binary', '--only-section='+section, obj, raw], check=True)
    body = raw.read_bytes()
    assert len(body) == int(symbol[1], 16) == 297
    rel = subprocess.check_output(['objdump', '-r', '-j', section, obj], text=True)
    rows = [s.split() for s in rel.splitlines() if 'R_X86_64_' in s]
    return body, symbol[3], rows


def compare(src, target, va, rows, destinations):
    assert len(src) == len(target) == 297
    relocs = []
    differing = {i for i, (a, b) in enumerate(zip(src, target)) if a != b}
    allowed = set()
    for (off, kind, label), dest in zip(rows, destinations, strict=True):
        k = int(off, 16)
        assert src[k:k+4] == bytes(4)
        assert va+k+4+int.from_bytes(target[k:k+4], 'little', signed=True) == dest
        allowed.update(range(k, k+4))
        relocs.append(dict(offset=k, kind=kind, expression=label, target=hex(dest)))
    assert differing <= allowed and len(allowed) == 36
    return dict(address=hex(va), size=len(src), source_body_sha256=sha(src),
                target_body_sha256=sha(target), raw_equal=len(src)-len(differing),
                raw_differences=sorted(differing), relocations=relocs,
                unmasked_equal=len(src)-len(allowed), normalized_equal=len(src))


def run():
    data = native.TARGET.read_bytes()
    assert sha(data) == native.SHA
    va, end = 0x230af10, 0x230b039
    print(native.SHA, subprocess.check_output(['rustc','-Vv'], text=True))
    frames = {(f['start'], f['end']) for f in native.fde_extents(data)[1]}
    assert (va,end) in frames
    spans = [(va,end), (0x63f0a50,0x63f0a56)]
    callers = [w+0x3c0 for w in native.MAINS]
    for a in (0x24a9b70,0x24aa210):
        assert (a,a+952) in frames
        callers.extend(a+k for k in (0x4f,0x8f,0xfe,0x15e,0x1ef))
    code = decode(data, spans+[(a,a+5) for a in callers])
    for a in callers+[va+0x60,va+0xd0]:
        assert binding(code[a]) == va
    assert binding(code[0x63f0a50]) == 0x64ee178
    dynamic = subprocess.check_output(['readelf','-rW',native.TARGET],text=True)
    links = {}
    for line in dynamic.splitlines():
        words = line.split()
        if words and words[0] in ('00000000064df4a0','00000000064df4c0','00000000064ee178'):
            links[words[0]] = words[2:]
    assert links == {'00000000064df4a0':['R_X86_64_RELATIVE','635de30'],
                     '00000000064df4c0':['R_X86_64_RELATIVE','1680cab'],
                     '00000000064ee178':['R_X86_64_JUMP_SLOT','0000000000000000','_Unwind_Resume@GCC_3.0','+','0']}
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        negative = (HERE/'probe.rs').read_text().split('use std::alloc')[0]
        (path/'probe.rs').write_text(negative)
        subprocess.run(['rustc','--edition=2021','--crate-type=lib','-O','--emit=obj','probe.rs'],cwd=tmp,check=True)
        nm = subprocess.check_output(['nm','-S','probe.o'],cwd=tmp,text=True)
        size, = [int(line.split()[1],16) for line in nm.splitlines() if 'Record' in line]
        print('default allocator negative', size)
        assert size == 300
        src, label, rows = compile_probe(path)
    target = native.read(data, va, end-va)[1]
    destinations = []
    for off, kind, name in rows:
        assert name.endswith('-0x0000000000000004')
        if name.startswith('_Unwind_Resume-'):
            assert kind == 'R_X86_64_PLT32'
            dest = 0x63f0a50
        else:
            assert kind == 'R_X86_64_GOTPCREL'
            assert name.startswith('release-') or 'panic_in_cleanup' in name
            dest = 0x64df4a0 if name.startswith('release-') else 0x64df4c0
        ins = code[va+int(off,16)-(1 if kind.endswith('PLT32') else 2)]
        assert ins.mnemonic in ('call','jmp') and binding(ins) == dest
        destinations.append(dest)
    result = compare(src,target,va,rows,destinations)
    result.update(start=va,end=end,source_offset=0,source='record.hex',label=label,
                  target_sha256=native.SHA,callers=list(map(hex,callers)),dynamic=links)
    print(hex(va), 'raw', result['raw_equal'], 'resolved',result['normalized_equal'])
    for i in range(len(src)):
        bad = bytearray(target)
        bad[i] ^= 1
        try:
            compare(src,bad,va,rows,destinations)
        except AssertionError:
            continue
        raise ValueError(i)
    print('rejected all',len(src),'single-byte xor 1 controls')
    asm = ''.join(s.rstrip()+'\n' for s in trace(code).splitlines())
    return {'record.hex':src.hex()+'\n','instructions.txt':asm,
            'results.json':json.dumps(result,indent=2)+'\n'}


if __name__ == '__main__':
    for name, value in run().items():
        assert (HERE/name).read_text() == value
