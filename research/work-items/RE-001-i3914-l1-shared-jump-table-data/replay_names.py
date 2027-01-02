#!/usr/bin/env python3
"""Rename the v0 symbols of a cgscc inline-replay file to the crate hashes of a local build.

usage: replay_names.py REPLAY OUT BUILD_DIR
Every _R symbol in REPLAY is demangled without hashes (rustfilt) and replaced by the unique symbol with the
same demangled form in the LLVM bitcode of BUILD_DIR (ties broken by the instantiating crate). Crate hashes
depend on where the dependency tree was built, so the names written by another checkout do not apply here.
It changes names only; the requested inline and noinline decisions are the ones of the input file.
Exits 1 if any symbol has no unique local name.
"""
import re,subprocess,sys,glob,collections
src,outp,d=sys.argv[1],sys.argv[2],sys.argv[3]
text=open(src).read()
tok=re.compile(r'_R[A-Za-z0-9_]+')
orig=sorted(set(tok.findall(text)))
def dem(names):
    r=subprocess.run(['rustfilt'],input='\n'.join(names)+'\n',capture_output=True,text=True).stdout.split('\n')
    return r[:len(names)]
SYSROOT=subprocess.run(['rustc','+1.95.0','--print','sysroot'],capture_output=True,text=True,check=True).stdout.strip()
B=SYSROOT+'/lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-nm'
local=set()
D=B.replace('llvm-nm','llvm-dis')
for f in sorted(glob.glob(d+'/*libseq*.bc'))+sorted(glob.glob(d+'/seq_bin.[0-9a-z]*.rcgu.*.bc')):
    out=subprocess.run([D,f,'-o','-'],capture_output=True,text=True).stdout
    local.update(re.findall(r'_R[A-Za-z0-9_]+',out))
local=sorted(local)
m=collections.defaultdict(set)
for a,b in zip(local,dem(local)): m[b].add(a)
mp={}; bad=0
for a,b in zip(orig,dem(orig)):
    c=m.get(b,set())
    if len(c)>1:
        tail=lambda n: (re.search(r'Cs[A-Za-z0-9]+_[0-9]+([a-z_]+)$',n) or [None,None])[1]
        c={x for x in c if tail(x)==tail(a)}
    if len(c)==1: mp[a]=next(iter(c))
    else:
        bad+=1; print('MISS' if not c else 'AMBIG',len(c),b[:150])
print('tokens',len(orig),'mapped',len(mp),'bad',bad)
if bad:
    sys.exit(1)
new=tok.sub(lambda x: mp.get(x.group(0),x.group(0)),text)
open(outp,'w').write(new)
