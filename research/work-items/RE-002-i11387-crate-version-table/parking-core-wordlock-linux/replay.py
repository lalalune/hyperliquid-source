"""Run from repo root with both crates.io archives in work/p11387."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import tomllib

def run(*args):
    return subprocess.check_output(args, text=True)

def sha(data):
    return hashlib.sha256(data).hexdigest()

root = Path('work/p11387')
node = Path('artifacts/node/115/hl-node')
image = node.read_bytes()
assert sha(image) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('node115', sha(image))
for tool in ['rustc','cargo','objdump','readelf','python3']:
    print(run(tool,'--version').splitlines()[0])
archives = {
    '0.9.10':'1e401f977ab385c9e4e3ab30627d6f26d00e2c73eef317493c4ec6d468726cf8',
    '0.9.12':'2621685985a2ebf1c516881c026032ac7deafcda1a2c9b7850dc81e3dfcb64c1',
}
row, = [r for r in json.loads((Path(__file__).parents[1]/'table.json').read_text(encoding="utf-8"))['rows']
        if r['directory']=='parking_lot_core']
assert row['versions']==list(archives)
for project in ('net-utils','hl-node'):
    base = Path('src')/project
    packages = tomllib.loads((base/'Cargo.lock').read_text(encoding="utf-8"))['package']
    for name in ['parking_lot','parking_lot_core','smallvec','libc','cfg-if']:
        p, = [p for p in packages if p['name']==name]
        print(project,name,p['version'])
    tree = run('cargo','tree','--locked','--offline','--manifest-path',base/'Cargo.toml',
               *(['--features','async-tcp,channels,peer-stream'] if project=='net-utils' else []),
               '-i','parking_lot_core','--depth','1','-e','normal','--format','{p} [{f}]')
    print(re.sub(r' \(/.*?\)', '', tree).strip())
    assert 'parking_lot_core v0.9.12' in tree and 'deadlock_detection' not in tree
b = root/'build'
subprocess.run(['cargo','build','--offline','--locked','--release','--manifest-path',
                'src/net-utils/Cargo.toml','--features','async-tcp,channels,peer-stream',
                '--target-dir',b],check=True)
deps = b/'release/deps'
def lib(name):
    f, = deps.glob('lib'+name+'-*.rlib')
    return f

fp, = (b/'release/.fingerprint').glob('parking_lot_core-*/lib-parking_lot_core.json')
assert json.loads(fp.read_text(encoding="utf-8"))['features']=='[]'
print('net-utils release build passed, core features []')
relocs = run('readelf','-Wr',node).splitlines()
slots = {}
for name in ('syscall','sched_yield'):
    line, = [l for l in relocs if 'R_X86_64_GLOB_DAT' in l and ' '+name+'@GLIBC_2.2.5 ' in l]
    print(line)
    slots[name]=int(line.split()[0],16)
std, = Path(run('rustc','--print','target-libdir').strip()).glob('libstd-*.rlib')
stdcode = run('objdump','-dr',std)
stub = re.search(r'^0+ <(\w+functions9yield_now)>:\n.*ff 25 00 00 00 00.*\n.*R_X86_64_GOTPCREL\s+sched_yield-0x4$',stdcode,re.M)
assert stub
print(stub[0])
frames = run('readelf','-Wwf',node).splitlines()
assert re.search(r'\.text\s+PROGBITS\s+0000000001419300 1418300 ',run('readelf','-WS',node))
targets = {}
for fn,va,end in [('unlock_slow',0x5bb66b0,0x5bb678b),('lock_slow',0x5bb6790,0x5bb68d9)]:
    fde, = [l for l in frames if f'pc={va:016x}..{end:016x}' in l]
    ref, = [l for l in relocs if 'R_X86_64_RELATIVE' in l and l.endswith(f' {va:x}')]
    print(fde,ref,sep='\n')
    targets[fn]=(va,image[va-4096:end-4096])
    print('\n'.join(line.rstrip() for line in run('objdump','-d','--insn-width=16','--start-address='+hex(va),'--stop-address='+hex(end),node).splitlines()))

def compare(obj,label):
    sections = run('objdump','-h',obj)
    records = run('objdump','-r',obj)
    for fn,(va,target) in targets.items():
        sec, = [s.split()[1] for s in sections.splitlines() if 'WordLock'+str(len(fn))+fn+'17h' in s]
        file = tmp/'body'
        subprocess.run(['objcopy','--dump-section',f'{sec}={file}',obj,tmp/'discard'],check=True)
        body = bytearray(file.read_bytes())
        assert len(body)==len(target)
        print(label,fn,len(body),'object',body.hex())
        block = records.split('RELOCATION RECORDS FOR ['+sec+']:\n')[1].split('\n\n')[0]
        print(block)
        fields=[]
        for line in block.splitlines()[1:]:
            off,kind,symbol = line.split()
            assert kind=='R_X86_64_GOTPCREL' and symbol.endswith('-0x0000000000000004')
            sym = symbol.split('-')[0]
            dst = slots['sched_yield' if sym==stub[1] else sym]
            i = int(off,16)
            assert body[i:i+4]==bytes(4)
            body[i:i+4]=(dst-va-i-4).to_bytes(4,'little',signed=True)
            fields.append(i)
        assert len(fields)==(1 if fn=='unlock_slow' else 2)
        assert body==target, [i for i,(x,y) in enumerate(zip(body,target)) if x!=y][:10]
        for i in [0]+fields:
            bad=body.copy()
            bad[i]^=1
            assert bad!=target
        print('exact',hex(va),len(body),sha(body),'rejected byte flips',[0]+fields)

with tempfile.TemporaryDirectory(dir=root) as scratch:
    tmp=Path(scratch)
    member, = [m for m in run('ar','t',lib('parking_lot_core')).splitlines() if m.endswith('.o')]
    obj=tmp/'cargo.o'
    obj.write_bytes(subprocess.check_output(['ar','p',lib('parking_lot_core'),member]))
    compare(obj,'cargo')
    for version,digest in archives.items():
        name='parking_lot_core-'+version
        archive=root/(name+'.crate')
        assert sha(archive.read_bytes())==digest
        print(name,digest)
        with tarfile.open(archive) as tar:
            tar.extractall(tmp,filter='data')
        src=tmp/name
        if version=='0.9.12':
            subprocess.run(['diff','-qr',src/'src',Path('src/net-utils/vendor')/name/'src'],check=True)
        obj=tmp/(name+'.o')
        args=['rustc','--edition=2021','--crate-name','parking_lot_core','--crate-type=lib',
              '--emit=obj','-Copt-level=3','-Cpanic=abort','-Ccodegen-units=1','-L','dependency='+str(deps)]
        for dep in ('cfg_if','libc','smallvec'):
            args.extend(['--extern',dep+'='+str(lib(dep))])
        subprocess.run(args+[src/'src/lib.rs','-o',obj],check=True)
        compare(obj,version)
