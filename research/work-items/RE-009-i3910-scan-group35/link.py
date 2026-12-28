#!/usr/bin/env python3
"""Capture Rust link inputs, the native dependency failure, and an ordinary link."""
import hashlib, os, pathlib, shlex, shutil, subprocess, sys
P=pathlib.Path
cc='/usr/bin/cc'
argv=[]
for arg in sys.argv[1:]:
    argv.extend(shlex.split(P(arg[1:]).read_text(encoding="utf-8")) if arg.startswith('@') else [arg])
dst=P(argv[argv.index('-o')+1])
if not dst.name.startswith('app-'):
    os.execv(cc,[cc]+sys.argv[1:])
raw=P(os.environ['CAPTURE'])
obj=raw/'objs'
obj.mkdir()
for name in argv:
    file=P(name)
    if file.suffix=='.o' and file.is_file():
        assert not (obj/file.name).exists()
        shutil.copyfile(file,obj/file.name)
inputs=[cc]+sys.argv[1:]
trial=subprocess.run(inputs,capture_output=True)
(raw/'without-native.log').write_bytes(trial.stdout+trial.stderr)
assert trial.returncode
nat=P(os.environ['NATIVE'])
archives=[nat/'librocksdb.a',nat/'libsnappy.a']
host=P('/usr/lib/x86_64-linux-gnu')
archives.extend(host/(x+'.so.1') for x in ('liblz4','libzstd','libz'))
archives.append(host/'libbz2.so')
with (raw/'libs.sha256').open('w') as f:
    for library in archives:
        print(hashlib.sha256(library.read_bytes()).hexdigest(),library.name,file=f)
args=inputs+list(map(str,archives))+['-lstdc++','-Wl,--threads=1']
def link(name,extra):
    run=subprocess.run(args+extra,capture_output=True)
    (raw/(name+'.log')).write_bytes(run.stdout+run.stderr)
    if run.returncode:
        print(run.stderr.decode()[-3000:],file=sys.stderr)
        raise SystemExit(run.returncode)
    shutil.copyfile(dst,raw/(name+'.elf'))
link('normal',['-Wl,--print-gc-sections'])
