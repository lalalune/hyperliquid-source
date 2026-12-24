#!/usr/bin/env python3
"""Run rustc 1.95's own LLVM 22 codegen on an IR text file: llc.py in.ll out.o"""
import ctypes, sys, glob, os
lib = ctypes.CDLL(glob.glob(os.path.expanduser('~/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/lib/libLLVM.so*'))[0])
P = ctypes.c_void_p
for n in ['LLVMInitializeX86TargetInfo','LLVMInitializeX86Target','LLVMInitializeX86TargetMC','LLVMInitializeX86AsmPrinter']:
    getattr(lib, n)()
lib.LLVMContextCreate.restype = P
lib.LLVMCreateMemoryBufferWithContentsOfFile.argtypes = [ctypes.c_char_p, ctypes.POINTER(P), ctypes.POINTER(ctypes.c_char_p)]
lib.LLVMParseIRInContext.argtypes = [P, P, ctypes.POINTER(P), ctypes.POINTER(ctypes.c_char_p)]
lib.LLVMGetTargetFromTriple.argtypes = [ctypes.c_char_p, ctypes.POINTER(P), ctypes.POINTER(ctypes.c_char_p)]
lib.LLVMCreateTargetMachine.restype = P
lib.LLVMCreateTargetMachine.argtypes = [P, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_int]
lib.LLVMTargetMachineEmitToFile.argtypes = [P, P, ctypes.c_char_p, ctypes.c_int, ctypes.POINTER(ctypes.c_char_p)]
lib.LLVMParseCommandLineOptions.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_char_p), ctypes.c_char_p]
args = [b'llc'] + [a.encode() for a in os.environ.get('LLARGS', '').split()]
lib.LLVMParseCommandLineOptions(len(args), (ctypes.c_char_p * len(args))(*args), None)
ctx = lib.LLVMContextCreate()
buf = P(); err = ctypes.c_char_p()
assert not lib.LLVMCreateMemoryBufferWithContentsOfFile(sys.argv[1].encode(), ctypes.byref(buf), ctypes.byref(err)), err.value
mod = P()
if lib.LLVMParseIRInContext(ctx, buf, ctypes.byref(mod), ctypes.byref(err)):
    sys.exit(err.value.decode())
triple = b'x86_64-unknown-linux-gnu'
t = P()
assert not lib.LLVMGetTargetFromTriple(triple, ctypes.byref(t), ctypes.byref(err)), err.value
tm = lib.LLVMCreateTargetMachine(t, triple, b'x86-64', b'', 3, 2, 0)
if lib.LLVMTargetMachineEmitToFile(tm, mod, sys.argv[2].encode(), 1, ctypes.byref(err)):
    sys.exit(err.value.decode())
