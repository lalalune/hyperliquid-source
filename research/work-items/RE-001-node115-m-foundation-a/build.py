"""Re-optimize two rustc modules together, using the compiler's own LLVM."""
import ctypes as c
import os
from pathlib import Path
import subprocess
import sys

os.chdir(sys.argv[1])
root = subprocess.check_output(['rustc', '+1.95.0', '--print', 'sysroot'], text=True)
lib, = sorted((Path(root.strip()) / 'lib').glob('libLLVM.so.*'))
llvm = c.CDLL(str(lib))
ptr = c.c_void_p
for name in ('CreateTargetMachine', 'CreatePassBuilderOptions', 'GetFirstFunction',
             'GetNextFunction', 'RunPasses'):
    getattr(llvm, 'LLVM' + name).restype = ptr
llvm.LLVMGetValueName.restype = c.c_char_p
for suffix in ('TargetInfo', 'Target', 'TargetMC', 'AsmPrinter', 'AsmParser'):
    getattr(llvm, 'LLVMInitializeX86' + suffix)()

target = ptr()
triple = b'x86_64-unknown-linux-gnu'
if llvm.LLVMGetTargetFromTriple(triple, c.byref(target), None):
    raise RuntimeError('missing x86 target')
machine = ptr(llvm.LLVMCreateTargetMachine(target, triple, b'x86-64', b'', 3, 2, 0))


def read(unit):
    path, = sorted(Path().glob(f'probe.probe.*-cgu.{unit}.rcgu.thin-lto-after-pm.bc'))
    buf, module = ptr(), ptr()
    if (llvm.LLVMCreateMemoryBufferWithContentsOfFile(bytes(path), c.byref(buf), None)
            or llvm.LLVMParseBitcode2(buf, c.byref(module))):
        raise RuntimeError(path)
    return module


def emit(output, passes):
    module = read('05')
    if llvm.LLVMLinkModules2(module, read('03')):
        raise RuntimeError('module link')
    options = ptr(llvm.LLVMCreatePassBuilderOptions())
    if llvm.LLVMRunPasses(module, passes, machine, options):
        raise RuntimeError(passes)
    # Separate every definition so local call fields retain ELF relocations.
    fn = ptr(llvm.LLVMGetFirstFunction(module))
    while fn:
        if not llvm.LLVMIsDeclaration(fn):
            llvm.LLVMSetSection(fn, b'.text.' + llvm.LLVMGetValueName(fn))
        fn = ptr(llvm.LLVMGetNextFunction(fn))
    if llvm.LLVMTargetMachineEmitToFile(machine, module, output, 1, None):
        raise RuntimeError(output)


emit(b'control.o', b'verify')
emit(b'final.o', b'cgscc(function-attrs),function(simplifycfg),verify')
