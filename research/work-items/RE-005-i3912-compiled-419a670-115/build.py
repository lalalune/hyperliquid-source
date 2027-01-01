# SPDX-License-Identifier: MIT
from pathlib import Path
import hashlib, re, shutil, subprocess, os, sys
root, out = (Path(x).resolve() for x in sys.argv[1:3])
v = root/'src/node-runtime/vendor'
out.mkdir(exist_ok=True)
os.environ['OUT_DIR'] = str(out)
rust = ['rustup','run','1.95.0','rustc','--target','x86_64-unknown-linux-gnu','--edition=2021','-O','-Coverflow-checks=yes','-Ccodegen-units=1','-L',str(out),'--out-dir',str(out),'--cap-lints=allow']
def compile_lib(name, path, *deps):
    args = ['--crate-name',name,'--crate-type=rlib','--cfg','feature="std"']
    for dep in deps:
        args.extend(['--extern',f'{dep}={out}/lib{dep}.rlib'])
    subprocess.run(rust+args+[path/'src/lib.rs'],check=True)
def dependencies():
    for name in ['serde_core','serde']:
        src = v/(name+'-1.0.229')
        private = (src/'build.rs').read_text(encoding="utf-8").split('const PRIVATE: &str = "')[1].split('";')[0]
        (out/'private.rs').write_text(private[1:].replace('$$','229'), encoding="utf-8")
        compile_lib(name,src,*(['serde_core'] if name=='serde' else []))
    compile_lib('byteorder',v/'byteorder-1.5.0')
    compile_lib('num_traits',v/'num-traits-0.2.19')
    r = out/'rmp'
    shutil.copytree(root/'src/node115-db/vendor/rmp-0.8.14',r)
    for sub,op in [('encode','write'),('decode','read')]:
        path = r/'src'/sub/'mod.rs'
        s = path.read_text(encoding="utf-8").replace('fn write_marker<','#[inline] fn write_marker<')
        # Expand paste's identifier joins without loading a host proc macro.
        s = s.replace('=> $tp:ident','=> $tp:ident : $method:ident')
        s = re.sub(r'=> ([iuf]\d+)',r'=> \1 : '+op+r'_\1',s)
        s = s.replace('paste::paste! {','{').replace('[<'+op+'_ $tp>]','$method')
        if sub=='decode':
            i=s.index('macro_rules! wrap_data_funcs')
            a,b=s[:i],s[i:]
            b=b.replace('$tp:ident','$tp:ident : $reader:ident').replace('[<read_data_ $tp>]','$reader')
            j=b.index('wrap_data_funcs_for_compatibility!')
            k=b.index(');',j)
            s=a+b[:j]+re.sub(r'([iuf]\d+)',r'\1 : read_data_\1',b[j:k])+b[k:]
            s=s.replace('$(\x7b\n            #[cfg','$(\n            #[cfg').replace('        })*\n    };\n}\nwrap_data','        )*\n    };\n}\nwrap_data')
        path.write_text(s, encoding="utf-8")
    strings = r/'src/encode/str.rs'
    strings.write_text(strings.read_text(encoding="utf-8").replace('pub fn write_str<','#[inline(never)] pub fn write_str<'), encoding="utf-8")
    compile_lib('rmp',r,'num_traits','byteorder')
    shutil.copytree(v/'rmp-serde-1.3.0',out/'rs')
    enc=out/'rs/src/encode.rs'
    s=(v/'rmp-serde-1.3.0/src/encode.rs').read_text(encoding="utf-8").splitlines(True)
    for line,hint in [(481,'always'),(531,'never'),(680,'never')]:
        s[line-1]=s[line-1].replace('fn ',f'#[inline({hint})] fn ')
    enc.write_text(''.join(s), encoding="utf-8")
    # Remap the shared directory from the separate #115 decoder filename.
    with (root/'artifacts/node/115/hl-node').open('rb') as node:
        if hashlib.file_digest(node, 'sha256').hexdigest() != 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301':
            raise ValueError('node #115 digest')
        node.seek(0x43ca47)
        decoder = node.read(61)
    if hashlib.sha256(decoder).hexdigest() != 'f68354d0f8927facfb664e00e76d316bfcf08445380ea03594bd70adb580d9c2':
        raise ValueError('decoder filename')
    prefix = decoder.decode().removesuffix('/src/decode.rs')
    rust.append(f'--remap-path-prefix={out}/rs={prefix}')
    compile_lib('rmp_serde',out/'rs','serde','rmp','byteorder')


def build(label, flags):
    subprocess.run(rust+['--extern','serde','--extern','rmp_serde','--crate-type=bin',
                        '-Csymbol-mangling-version=v0','--emit=obj',*flags,
                        Path(__file__).with_name('child.rs')],check=True)
    (out/'child.o').rename(out/(label+'.o'))

if __name__ == '__main__':
    dependencies()
    build('default', [])
    tuning = ['-Cllvm-args=-inlinehint-threshold=700','-Cllvm-args=-inline-threshold=100']
    build('pair', tuning)
    build('extra', tuning+['-Cpasses=default<O3>'])
