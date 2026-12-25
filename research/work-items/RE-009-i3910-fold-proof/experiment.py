"""RE-009 #3910. Generate Rust variants and build without running any probe."""
import argparse
from pathlib import Path
import shutil
import subprocess

P = Path(__file__).resolve().parent
OLD = P.with_name('RE-009-i3910-checkpoint-placement')
if not OLD.exists():
    OLD = Path('research/work-items') / OLD.name
ORIGINAL = OLD / 'probe.rs'
FAMILIES = ('slot','account','contract')
HINTS = ('SlotKey', 'Account', 'StoredCode')


def one(xs):
    x, = xs
    return x


def replace(text, pattern, replacement):
    if text.count(pattern) != 1:
        raise ValueError(pattern)
    return text.replace(pattern, replacement)


def separated(params, order):
    # Only the compiler's generic parameter list changes. Every use of the
    # type parameters, argument list, body, and the partials impl is fixed.
    src = source(order)
    start = src.index("impl<T: Clone + Send + Sync, F, G> Batch")
    first = src.index('    #[inline(never)]',start)
    second = src.index('    #[inline(always)]',first)
    end = src.index('\n}', second)+2
    declarations = {'T':'T: Clone + Send + Sync', 'F':'F', 'G':'G'}
    if sorted(params)!=sorted(declarations):
        raise ValueError(params)
    head = 'impl<'+', '.join(declarations[x] for x in params)+'>'
    outer = replace(src[start:first], 'impl<T: Clone + Send + Sync, F, G>', head)
    return src[:first]+src[second:end]+'\n'+outer+src[first:second]+'}'+src[end:]


def source(variant):
    if '-' in variant:
        return separated(*variant.split('-'))
    src = ORIGINAL.read_text()
    if variant == 'original':
        return src
    header = """    fn apply<K: Sync, V: Sync>(&self, batch: &[(K, V)]) -> T
    where
        F: Fn(&(K, V)) -> T + Sync,
    {
"""
    if variant in ('kv','vk'):
        # Move the closure definition out of the non-inlined method. In
        # particular the stable partials method owns both Rayon closures.
        outer = header if variant == 'kv' else replace(header, 'K: Sync, V: Sync', 'V: Sync, K: Sync')
        inner = header.replace('fn apply','fn partials').replace('-> T\n','-> Vec<T>\n')
        src = replace(src, header, outer+"""        let chunks = self.partials(batch);
        chunks.into_iter().fold(self.init.clone(), self.merge)
    }
    #[inline(always)]
"""+inner)
        src = replace(src, '        let chunks = {\n', '        {\n')
        src = replace(src, '        };\n        chunks.into_iter().fold(init.clone(), merge)', '        }')
    else:
        raise ValueError(variant)
    return src


def write_probe(folder,variant):
    folder.mkdir(exist_ok=True,parents=True)
    rs = folder / 'probe.rs'
    rs.write_text(source(variant))
    return rs


def argv(work):
    args = (work/'rustc.argv').read_text().rstrip('\0').split('\0')
    return ['rustc', *args, '-Ccodegen-units=14','--crate-name','probe']


def compile_probe(work, variant, meta, emit):
    # Every invocation uses precisely the same directory and input basename.
    folder = work/'stage'
    if folder.exists():
        if not (folder/'probe.rs').is_file():
            raise ValueError('stage exists without probe source')
        shutil.rmtree(folder)
    rs = write_probe(folder, variant)
    flags = [] if meta is None else ['-Cmetadata='+meta]
    if emit == 'ir':
        flags += ['--emit=llvm-ir','-Cno-prepopulate-passes','--out-dir',str(folder)]
    elif emit == 'link':
        flags += ['-Clto=thin','-Csave-temps','-Clink-arg=-Wl,--unresolved-symbols=ignore-all','-o',str(folder/'probe')]
    else:
        raise ValueError(emit)
    subprocess.run([*argv(work),*flags,str(rs)],check=True)
    return folder


if __name__ == '__main__':
    a=argparse.ArgumentParser()
    a.add_argument('work',type=Path)
    a.add_argument('variant')
    a.add_argument('emit')
    a.add_argument('meta',nargs='?')
    opts=a.parse_args()
    compile_probe(opts.work.resolve(), opts.variant, opts.meta, opts.emit)
