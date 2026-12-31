import hashlib, json, os, subprocess, tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def digest(b):
    return hashlib.sha256(b).hexdigest()

def load(path, sha):
    data = (P.parent / path).read_bytes()
    assert digest(data) == sha
    return json.loads(data)

abi = load('RE-002-node115-noble-import-bindings/bindings.json',
           'b2b1638c86cacc09ded48950e0a9e2aa9d564fa3e7786a1e2fd797dbf45b46e7')
libs = load('RE-001-i11363-w46-elf-verneed-rebuild/requirements.json',
            '2da89bc2ef7352cad80ec1614875039514f236fc19d9b81819410c922ab8bcd1')
assert abi['target_sha256'] == SHA
rows = {r['index']: r for r in abi['bindings']}
weak = iter(abi['unversioned_weak'])
lines = ['init_count 168']
for i in range(1, 509):
    r = rows[i] if i in rows else next(weak)
    name, _, version = r['name'].partition('@')
    lines.append(' '.join(['import', name, r.get('symbol_type','NOTYPE'),
                           r.get('provider','-'), version or '-']))
    for addr, kind, addend in r['sites']:
        op = kind.removeprefix('R_X86_64_')
        lines.append(op if op == 'JUMP_SLOT' else f'{op} {int(addr,16)} {addend}')
for lib in libs:
    lines.append('lib ' + lib['file'])
    for entry in lib['entries']:
        lines.append('version ' + lib['file'] + ' ' + entry['name'])
graph = '\n'.join(lines)
names = ['dynsym','gnu.version','gnu.hash','dynstr','rela.dyn','rela.plt','dynamic']
with tempfile.TemporaryDirectory(dir='work') as tmp:
    d = Path(tmp).resolve()
    subprocess.run(['rustc','+1.95.0','--edition=2021',P/'link.rs','-o',d/'link'],
                   env=dict(os.environ,TMPDIR=str(d)), check=True)
    def build(data):
        subprocess.run(['./link'],cwd=d,input=data,text=True,check=True)
        return {n:(d/n).read_bytes() for n in names}
    built = build(graph)
    blob = bytearray()
    candidates = []
    expected = {}
    with open('artifacts/node/115/hl-node','rb') as f:
        assert hashlib.file_digest(f,'sha256').hexdigest() == SHA
        print('target',SHA, flush=True)
        elf = ELFFile(f)
        for n in names:
            sec = elf.get_section_by_name('.'+n)
            skip = 59534*24 if n=='rela.dyn' else 0
            ref = sec.data()[skip:]
            b = built[n]
            expected[n] = ref
            assert b == ref, n
            va = sec['sh_addr'] + skip
            print('.'+n, hex(va), 'file', hex(sec['sh_offset']+skip),
                  'equal', len(b), 'sha256', digest(b), flush=True)
            root = str(P.relative_to(Path.cwd()))
            candidates.append(dict(
                id='node115-loader-'+n.replace('.','-'), target='node115',
                component='foundation', dependency='native-libraries',
                label='ELF64 loader .'+n+(' symbolic suffix' if skip else ''),
                section='.'+n, address=va, size=len(b), target_body_sha256=digest(ref),
                source=dict(path=root+'/loader.bin', encoding='binary', offset=len(blob),
                            length=len(b), body_sha256=digest(b)),
                source_kind='Rust 1.95.0 ELF64 serializer with placed import graph',
                boundary_basis=('DT_RELACOUNT * 24 through DT_RELASZ' if skip
                                else 'Complete file-backed ELF section extent'),
                evidence=root+'/offline.txt'))
            blob.extend(b)
    print('total raw equal', len(blob), 'mask bytes 0', flush=True)
    controls = [
        ('binding', 'import __libc_start_main FUNC', 'import __libc_start_main OBJECT', {'dynsym'}),
        ('slot', 'GLOB_DAT '+str(0x64df458), 'GLOB_DAT '+str(0x64df460), {'rela.dyn'}),
        ('drop-first-plt', '\nJUMP_SLOT\n', '\n', {'rela.plt','dynamic'}),
        ('constructor-count', 'init_count 168', 'init_count 167', {'dynamic'}),
        ('rename', '__libc_start_main', '__libc_start_maim', {'dynstr'}),
    ]
    for label, before, after, affected in controls:
        assert before in graph
        bad = build(graph.replace(before, after, 1))
        changed = {n for n in names if expected[n] != bad[n]}
        assert changed == affected, (label,changed)
        print('rejected', label, *sorted(changed), flush=True)
    assert build(graph) == built
    print('repeat build identical', flush=True)
    packet = dict(schema_version=1, windows=[], data_windows=candidates,
                  targets={'node115':dict(path='artifacts/node/115/hl-node',sha256=SHA)},
                  evidence_sha256={root+'/loader.bin':digest(blob),
                                   root+'/offline.txt':digest((P/'offline.txt').read_bytes())})
    assert (P/'loader.bin').read_bytes() == blob
    assert json.loads((P/'candidates.json').read_text()) == packet
