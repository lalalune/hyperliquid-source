#!/usr/bin/env python3
"""Keep post-LTO objects, try the bindings-only link, then add actual local archives."""
from pathlib import Path
import sys, os, subprocess, shlex, shutil, hashlib

argv = []
for arg in sys.argv[1:]:
    if arg.startswith('@'):
        argv.extend(shlex.split(Path(arg[1:]).read_text(encoding="utf-8")))
    else:
        argv.append(arg)
cc = '/usr/bin/cc'
out = Path(argv[argv.index('-o')+1])
if not (out.name.startswith('app-') and 'x86_64-unknown-linux-gnu/release/deps/' in str(out)):
    os.execv(cc, [cc] + sys.argv[1:])
folder = Path(os.environ['RAW'])
obj = folder/'objects'
obj.mkdir()
for path in map(Path, argv):
    if path.suffix == '.o' and path.is_file():
        assert not (obj / path.name).exists()
        shutil.copyfile(path, obj/path.name)
raw = subprocess.run([cc] + sys.argv[1:], capture_output=True)
(folder/'unassisted.log').write_bytes(raw.stdout + raw.stderr)
(folder/'status.txt').write_text(str(raw.returncode)+'\n', encoding="utf-8")
assert raw.returncode, 'the original harness now links unassisted'
libs=Path(os.environ['NATIVE'])
archives=[libs/'librocksdb.a',libs/'libsnappy.a']
for key in ['lz4-sys-*/out/liblz4.a','bzip2-sys-*/out/lib/libbz2.a','zstd-sys-*/out/libzstd.a','libz-sys-*/out/lib/libz.a']:
    archive,=libs.parent.parent.glob(key)
    archives.append(archive)
if folder.name == 'exact':
    for name, items in [('two-archives', archives[:2]), ('six-archives', archives)]:
        trial = subprocess.run([cc] + sys.argv[1:] + list(map(str,items)) +
                               ['-lstdc++','-Wl,--threads=1'], capture_output=True)
        (folder / (name + '.log')).write_bytes(trial.stdout + trial.stderr)
        assert trial.returncode != 0
# The bzip2-sys archive delegates bz_internal_error to a Rust binding not in this graph.
archives[3] = Path('/usr/lib/x86_64-linux-gnu/libbz2.so.1')
with (folder/'archives.sha256').open('w') as f:
    for a in archives:
        print(hashlib.sha256(a.read_bytes()).hexdigest(),a.name,file=f)
link = [cc] + sys.argv[1:] + list(map(str, archives)) + ['-lstdc++','-Wl,--threads=1']
# Reference the compiler's original symbol. Both links consume identical post-LTO objects.
marker = '_ZN2db8rocks_db12RocksDbShard24mark_checkpoint_complete'
symbols = subprocess.check_output(['nm','-A','--defined-only', *map(str,obj.glob('*.o'))],text=True)
exported, = [line.split()[-1] for line in symbols.splitlines() if ' T '+marker in line]
gc = subprocess.run(link+['-Wl,--print-gc-sections'],check=True,capture_output=True)
removed = [row for row in (gc.stdout+gc.stderr).decode().splitlines() if marker in row]
(folder/'gc.log').write_text(''.join(row+'\n' for row in removed), encoding="utf-8")
shutil.copyfile(out,folder/'normal.elf')
if removed:
    assert not folder.name.startswith('consumer')
    with (folder/'linked.log').open('wb') as log:
        subprocess.run(link+['-Wl,--undefined='+exported],check=True,stdout=log,stderr=subprocess.STDOUT)
else:
    assert not removed and folder.name in ("direct","consumer-exact","dispatch")
shutil.copyfile(out,folder/'linked.elf')
