"""Compile one complete ThinLTO module using the pinned sysroot's LLVM C API."""
import ctypes as c
from pathlib import Path
import subprocess
import sys

assert __debug__
root = Path(subprocess.check_output(['rustc','--print','sysroot'],text=True).strip())
llvm = c.CDLL(str(root/'lib/libLLVM.so.22.1-rust-1.95.0-stable'))
ptr = c.c_void_p


def call(name, typ, *args):
    f = getattr(llvm, 'LLVM'+name)
    f.restype = typ
    return f(*args)


for t in ('TargetInfo','Target','TargetMC','AsmPrinter','AsmParser'):
    call('InitializeX86'+t, None)
args = (c.c_char_p*3)(b'llc',b'--trap-unreachable',b'--no-trap-after-noreturn')
call('ParseCommandLineOptions',None,len(args),args,None)
buf, mod, target = ptr(), ptr(), ptr()
err = c.c_char_p()
ctx = ptr(call('ContextCreate',ptr))
triple = b'x86_64-unknown-linux-gnu'
src, out = map(Path, sys.argv[1:])
assert not call('CreateMemoryBufferWithContentsOfFile',c.c_int,bytes(src),c.byref(buf),c.byref(err)),err.value
assert not call('ParseIRInContext',c.c_int,ctx,buf,c.byref(mod),c.byref(err)),err.value
assert not call('GetTargetFromTriple',c.c_int,triple,c.byref(target),c.byref(err)),err.value
# Aggressive optimization, PIC, default code model, object emission.
tm = ptr(call('CreateTargetMachine',ptr,target,triple,b'x86-64',b'',3,2,0))
assert tm
assert not call('TargetMachineEmitToFile',c.c_int,tm,mod,bytes(out),1,c.byref(err)),err.value
