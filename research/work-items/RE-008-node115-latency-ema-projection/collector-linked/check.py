"""Static #115 comparison. Execute only the locally rebuilt Rust fixture."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

if not __debug__:
    raise SystemExit("assertions required")


def run(*args):
    return subprocess.check_output(args, text=True)


def sha(data):
    return hashlib.sha256(data).hexdigest()


packet = Path(__file__).resolve().parent.relative_to(Path.cwd())
source = packet / 'linked_producer.rs'
base = Path('src/node115-base')
node = Path('artifacts/node/115/hl-node')
digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
assert sha(node.read_bytes()) == digest
print('RE-001 #3906 #115 Linux x86-64', digest)
for tool in ('rustc', 'cargo', 'objdump', 'python3'):
    print(run(tool, '--version').splitlines()[0])
for path in (source, base/'Cargo.lock', base/'src/daily_liner.rs'):
    print(sha(path.read_bytes()), path)
for name in ('collector-key-input', 'collector-line'):
    sibling = packet.parent / name
    assert run('python3', '-B', sibling/'check.py') == (sibling/'offline.log').read_text(encoding="utf-8")
    print(name, 'FDE, instructions and controls reproduced')
start = 0x5a71d90
stop = 0x5a71e1d
data = node.read_bytes()
target = data[start-4096:stop-4096]
assert sha(target) == '9cbb57aae7bc74ecb4e00225028d1b3b3c4ca2129974a47feea3b608c47e1121'
print('target', hex(start), target.hex())
edges = [(0x71, 'build_latency', 0x4d55b50, 0x4d55cb2),
         (0x81, 'consume_latency', 0x4e3dfb0, 0x4e3e226)]
release = base/'target/release'
subprocess.run(['cargo', 'build', '--release', '--offline', '--locked', '--lib',
                '--manifest-path', base/'Cargo.toml'], check=True)
cmd = ['rustc', '--edition=2024', '-O', '-Crelocation-model=static',
       '--emit=obj,link', '-L', f'dependency={release}/deps',
       '--extern', f'node115_base={release}/libnode115_base.rlib', str(source)]
print(*cmd, '--out-dir TMP')


def placed(body, pc, destinations):
    result = bytearray(body)
    for off, addr in destinations.items():
        assert body[off-1:off+4] == b'\xe8' + bytes(4)
        struct.pack_into('<i', result, off, addr - (pc+off+4))
    return result


def build(tmp):
    subprocess.run([*cmd, '--out-dir', tmp], check=True)
    exe = tmp/'linked_producer'
    obj = exe.with_suffix('.o')
    section = '.text.project_latency'
    rel = run('objdump', '-r', '-j', section, obj).split('VALUE\n')[1].strip()
    print(rel)
    assert [line.split() for line in rel.splitlines()] == [
        [f'{off:016x}', 'R_X86_64_PLT32', name+'-0x0000000000000004']
        for off, name, _, _ in edges]
    run('objcopy', '-O', 'binary', '-j', section, obj, tmp/'raw')
    body = (tmp/'raw').read_bytes()
    symbols = {name: (int(addr,16), int(size,16))
               for line in run('nm','-S',exe).splitlines()
               if len(cols := line.split()) == 4
               for addr,size,kind,name in [cols] if kind == 'T'}
    pc, size = symbols['project_latency']
    assert size == len(body) == len(target)
    text, = [line.split() for line in run('objdump','-h',exe).splitlines()
             if line.split()[1:2] == ['.text']]
    offset = pc-int(text[3],16)+int(text[5],16)
    linked = exe.read_bytes()[offset:offset+size]
    assert linked == placed(body, pc, {o:symbols[n][0] for o,n,_,_ in edges})
    print('linked', hex(pc), linked.hex())
    for _, name, _, _ in edges:
        print(name, hex(symbols[name][0]), symbols[name][1])
    print(run(exe, tmp).strip())
    return body, symbols, linked


with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
    raw, symbols, linked = build(Path(a))
    assert (raw, symbols, linked) == build(Path(b))
dest = {off:va for off,_,va,_ in edges}
assert placed(raw,start,dest) == target
for off,va in dest.items():
    assert placed(raw,start,{**dest,off:va+1}) != target
for i in range(len(target)):
    bad = placed(raw,start,dest)
    bad[i] ^= 1
    assert bad != target
equal = sum(x == y for x,y in zip(raw,target))
assert equal == 133
print('object', raw.hex())
print('raw',equal,'placed',len(target),'rejected 141 mutations and 2 wrong callees')
record = dict(target_sha256=digest, component='foundation', dependency=None,
              label='Latency collector producer with linked Rust helpers',
              start=start,end=stop,size=len(raw),target_body_sha256=sha(target),
              source_file_sha256=sha(source.read_bytes()),raw_equal=equal,
              source=dict(path=str(packet/'compiler.hex'),encoding='hex',offset=0,
                          body_sha256=sha(raw)),placed_equal=len(target),
              relocations=[dict(offset=o,symbol=n,type='R_X86_64_PLT32',addend=-4,
                                destination=v,
                                helper_size=symbols[n][1],target_size=end-v,
                                helper_identity=False) for o,n,v,end in edges])
for name, content in [('compiler.hex',raw.hex()+'\n'),
                      ('records.json',json.dumps(record,indent=2)+'\n')]:
    if sys.argv[1:] == ['--save']:
        (packet/name).write_text(content, encoding="utf-8")
    else:
        assert (packet/name).read_text(encoding="utf-8") == content
