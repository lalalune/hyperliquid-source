"""MIT. Rebuild the snapshot writer and its concrete history insertion."""
import contextlib
import io
from pathlib import Path
import runpy
import struct
import subprocess

here = Path(__file__).resolve().parent
prior = here.parent / 'active-round-pair'
with contextlib.redirect_stdout(io.StringIO()) as log:
    pair = runpy.run_path(str(prior / 'check.py'))
assert log.getvalue() == (prior / 'offline.log').read_text(encoding="utf-8")
build, body, node, out = (pair[k] for k in ('build', 'body', 'node', 'out'))
sha = pair['r']['sha']
start = 0x3cdad90
pair['r']['RANGES']['insert'] = (start, 1294)
print('RE-008 #3928 #115', pair['r']['DIGEST'], node.fdes())
target = node.read(start, 1294)
print('target', target.hex())
for field, dest in [(0x36cab90+0x282,start),(0x3cdae3f,0x3ddb0e0),
                    (0x3cdae9b,0x4551810),(0x3cdaeeb,0x3880bd0),
                    (0x3cdaf4f,0x454aea0),(0x3cdb181,0x3705ca0)]:
    data = node.read(field-1,5)
    assert data[0] == 232 and field+4+struct.unpack('<i',data[1:])[0] == dest
    print(hex(field-1), data.hex(), hex(dest))
for addr, code in [(0x3cdadbf,'48f7d90f90c14883f8200f92c220ca80fa01'),
                   (0x3cdae9f,'4885c00f95c1498b76184883fe40400f93c74084f9')]:
    assert node.read(addr,len(code)//2).hex()==code, node.read(addr,len(code)//2).hex()

s = pair['types']
fragment = (here/'insert.rs').read_text(encoding="utf-8")
def variant(text):
    return s[:s.index('    #[inline(never)]')] + text + s[s.index('    #[inline(never)]', s.index('pub fn insert')):]

def compile_map(types):
    build.__globals__['types'] = types
    result = build(pair['read'])
    writer = body(result['writer'],'maybe_snapshot')
    name = writer[1][2][3]
    assert writer[1][2][:3] == (0x282,4,-4) and '6insert' in name
    raw, refs = body(result['writer'], name)
    print(name, len(raw), sha(raw))
    return raw, refs, result

if __name__ == '__main__':
    jem, = Path('work/i3928/model/target/release/build').glob('tikv-jemalloc-sys-*/out/lib/libjemalloc.a')
    print('jemalloc',sha(jem.read_bytes()))
    args = ['rustc','+1.95.0','--edition=2024','-Copt-level=3','-Coverflow-checks=yes','-L','.',
            '--extern','ty=libty.rlib','--extern','writer=libwriter.rlib','-L',str(jem.parent.resolve()),
            '-lstatic=jemalloc','cases.rs']
    print(' '.join(args).replace(str(jem.parent.resolve()),'<jemalloc>'))
    (out/'cases.rs').write_bytes((here/'cases.rs').read_bytes())
    for label, types in [('baseline',s),('down',variant(fragment.replace('< 32','<= 32'))),
                         ('up',variant(fragment.replace('>= 64','> 64'))),
                         ('hit',variant(fragment.replace('slot.is_err() && ',''))),
                         ('correct',variant(fragment))]:
        raw, refs, result = compile_map(types)
        subprocess.run(args,cwd=out,check=True)
        run = subprocess.run([str(out/'cases')],text=True,capture_output=True)
        print(label,run.returncode,run.stdout.strip(),[line for line in run.stderr.splitlines() if 'assertion' in line])
        if label != 'correct':
            assert run.returncode == 101 and 'assertion' in run.stderr
        else:
            assert run.returncode == 0
            print('insert object',raw.hex(),refs)
            assert len(raw)!=len(target)
            pair['compare'](result)
            assert compile_map(types)[:2] == (raw,refs)
