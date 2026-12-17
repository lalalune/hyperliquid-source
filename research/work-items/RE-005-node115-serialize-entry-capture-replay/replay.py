#!/usr/bin/env python3
"""RE-005 / issue #3912: replay rustc 1.95.0's ThinLTO post-link step on one -Csave-temps module (MIT).

  python3 replay.py LIBLLVM AFTER_IMPORT.bc OUT.o [--captures-none SYMBOL:ARG]... [--define SYMBOL]...

LIBLLVM is the toolchain's own LLVM, `$(rustc +1.95.0 --print sysroot)/lib/libLLVM.so.22.1-rust-1.95.0-stable`
(LLVM 22.1.2, the library rustc 1.95.0 itself runs). Through its C API the script parses the module rustc
saved as *.thin-lto-after-import.bc, which is the input of rustc's post-link pipeline, and optionally edits it:

  --captures-none SYMBOL:ARG  give parameter ARG (0-based) of function SYMBOL the captures(none) attribute
  --define SYMBOL             turn SYMBOL's available_externally import into an external (exact) definition

It then runs the pipeline rustc runs on a ThinLTO module, PassBuilder::buildThinLTODefaultPipeline(O3), with
rustc's O3 tuning options (loop unrolling, interleaving and vectorization, SLP vectorization,
merge-functions), and emits an x86-64 PIC object with rustc's -ffunction-sections/-fdata-sections layout (assign_sections).

The LLVM options rustc sets at start-up are set the same way: -mergefunc-use-aliases,
-preserve-alignment-assumptions-during-inlining=false, -import-cold-multiplier=0.1 and
-generate-arange-section. The script also sets -trap-unreachable -no-trap-after-noreturn, which rustc's
target machine uses on this target. verify.py --build-dir checks that this replay reproduces rustc's own
object for every module of the two builds. It runs only the compiler library and executes no target code.
"""
import ctypes
import sys

TRIPLE = b'x86_64-unknown-linux-gnu'
CPU = b'x86-64'
LLVM_ARGS = [b'rustc', b'-mergefunc-use-aliases', b'-preserve-alignment-assumptions-during-inlining=false',
             b'-import-cold-multiplier=0.1', b'-generate-arange-section',
             b'-trap-unreachable', b'-no-trap-after-noreturn']
PIPELINE = b'thinlto<O3>'
_SIGNATURES = {
    'LLVMParseCommandLineOptions': (None, ['i', 'pp', 'p']),
    'LLVMInitializeX86TargetInfo': (None, []),
    'LLVMInitializeX86Target': (None, []),
    'LLVMInitializeX86TargetMC': (None, []),
    'LLVMInitializeX86AsmPrinter': (None, []),
    'LLVMContextCreate': ('v', []),
    'LLVMContextDispose': (None, ['v']),
    'LLVMCreateMemoryBufferWithContentsOfFile': ('i', ['p', 'vp', 'pp']),
    'LLVMDisposeMemoryBuffer': (None, ['v']),
    'LLVMParseBitcodeInContext2': ('i', ['v', 'v', 'vp']),
    'LLVMDisposeModule': (None, ['v']),
    'LLVMGetNamedFunction': ('v', ['v', 'p']),
    'LLVMGetEnumAttributeKindForName': ('u', ['p', 's']),
    'LLVMCreateEnumAttribute': ('v', ['v', 'u', 'q']),
    'LLVMAddAttributeAtIndex': (None, ['v', 'u', 'v']),
    'LLVMRemoveEnumAttributeAtIndex': (None, ['v', 'u', 'u']),
    'LLVMGetLinkage': ('i', ['v']),
    'LLVMSetLinkage': (None, ['v', 'i']),
    'LLVMCreatePassBuilderOptions': ('v', []),
    'LLVMDisposePassBuilderOptions': (None, ['v']),
    'LLVMPassBuilderOptionsSetLoopInterleaving': (None, ['v', 'i']),
    'LLVMPassBuilderOptionsSetLoopVectorization': (None, ['v', 'i']),
    'LLVMPassBuilderOptionsSetSLPVectorization': (None, ['v', 'i']),
    'LLVMPassBuilderOptionsSetLoopUnrolling': (None, ['v', 'i']),
    'LLVMPassBuilderOptionsSetMergeFunctions': (None, ['v', 'i']),
    'LLVMRunPasses': ('v', ['v', 'p', 'v', 'v']),
    'LLVMGetErrorMessage': ('c', ['v']),
    'LLVMGetTargetFromTriple': ('i', ['p', 'vp', 'pp']),
    'LLVMCreateTargetMachine': ('v', ['v', 'p', 'p', 'p', 'i', 'i', 'i']),
    'LLVMDisposeTargetMachine': (None, ['v']),
    'LLVMGetFirstFunction': ('v', ['v']),
    'LLVMGetNextFunction': ('v', ['v']),
    'LLVMIsDeclaration': ('i', ['v']),
    'LLVMGetValueName2': ('p', ['v', 'sp']),
    'LLVMGetSection': ('p', ['v']),
    'LLVMSetSection': (None, ['v', 'p']),
    'LLVMVerifyModule': ('i', ['v', 'i', 'pp']),
    'LLVMGetEnumAttributeAtIndex': ('v', ['v', 'u', 'u']),
    'LLVMGetFirstGlobal': ('v', ['v']),
    'LLVMGetNextGlobal': ('v', ['v']),
    'LLVMIsThreadLocal': ('i', ['v']),
    'LLVMIsGlobalConstant': ('i', ['v']),
    'LLVMGetInitializer': ('v', ['v']),
    'LLVMIsNull': ('i', ['v']),
    'LLVMIsUndef': ('i', ['v']),
    'LLVMGetUnnamedAddress': ('i', ['v']),
    'LLVMGlobalGetValueType': ('v', ['v']),
    'LLVMGetModuleDataLayout': ('v', ['v']),
    'LLVMABISizeOfType': ('q', ['v', 'v']),
    'LLVMGetTypeKind': ('i', ['v']),
    'LLVMGetElementType': ('v', ['v']),
    'LLVMGetIntTypeWidth': ('u', ['v']),
    'LLVMIsConstantString': ('i', ['v']),
    'LLVMGetAsString': ('c', ['v', 'sp']),
    'LLVMIsAGlobalValue': ('v', ['v']),
    'LLVMIsABlockAddress': ('v', ['v']),
    'LLVMIsAConstantExpr': ('v', ['v']),
    'LLVMIsAConstantDataSequential': ('v', ['v']),
    'LLVMGetNumOperands': ('i', ['v']),
    'LLVMGetOperand': ('v', ['v', 'u']),
    'LLVMTargetMachineEmitToFile': ('i', ['v', 'v', 'p', 'i', 'pp']),
}
_TYPES = {'i': ctypes.c_int, 'u': ctypes.c_uint, 'q': ctypes.c_uint64, 's': ctypes.c_size_t,
          'v': ctypes.c_void_p, 'p': ctypes.c_char_p, 'c': ctypes.POINTER(ctypes.c_char),
          'vp': ctypes.POINTER(ctypes.c_void_p), 'pp': ctypes.POINTER(ctypes.c_char_p),
          'sp': ctypes.POINTER(ctypes.c_size_t)}


class Replayer:
    """One process-wide LLVM instance (LLVM command-line options can be parsed only once)."""

    def __init__(self, lib_path: str):
        lib = ctypes.CDLL(lib_path)
        for name, (res, args) in _SIGNATURES.items():
            fn = getattr(lib, name)
            fn.restype = _TYPES[res] if res else None
            fn.argtypes = [_TYPES[a] for a in args]
        argv = (ctypes.c_char_p * len(LLVM_ARGS))(*LLVM_ARGS)
        lib.LLVMParseCommandLineOptions(len(LLVM_ARGS), argv, b'RE-005 post-link replay')
        for part in ('TargetInfo', 'Target', 'TargetMC', 'AsmPrinter'):
            getattr(lib, 'LLVMInitializeX86' + part)()
        target, err = ctypes.c_void_p(), ctypes.c_char_p()
        if lib.LLVMGetTargetFromTriple(TRIPLE, ctypes.byref(target), ctypes.byref(err)):
            raise RuntimeError(f'target: {err.value!r}')
        self.lib, self.target = lib, target
        self.captures = lib.LLVMGetEnumAttributeKindForName(b'captures', 8)
        self.cold = lib.LLVMGetEnumAttributeKindForName(b'cold', 4)
        if not self.captures or not self.cold:
            raise RuntimeError('this LLVM lacks the captures or cold attribute')

    def _name(self, value) -> bytes:
        """Symbol as the ELF mangler spells it: private symbols carry the .L prefix."""
        size = ctypes.c_size_t()
        name = ctypes.string_at(self.lib.LLVMGetValueName2(value, ctypes.byref(size)), size.value)
        return b'.L' + name if self.lib.LLVMGetLinkage(value) == 9 else name  # LLVMPrivateLinkage

    def _relocated(self, c, seen=None) -> bool:
        """Whether a constant initializer refers to any global (LLVM: Constant::needsDynamicRelocation)."""
        lib = self.lib
        if lib.LLVMIsAGlobalValue(c) or lib.LLVMIsABlockAddress(c):
            return True
        if lib.LLVMIsAConstantDataSequential(c):
            return False
        seen = set() if seen is None else seen
        if c in seen:
            return False
        seen.add(c)
        return any(self._relocated(lib.LLVMGetOperand(c, i), seen) for i in range(lib.LLVMGetNumOperands(c)))

    def _data_prefix(self, gv, layout) -> bytes | None:
        """Section prefix LLVM's TargetLoweringObjectFileELF gives a global under -fdata-sections, or None
        where LLVM shares one section (mergeable constants) or the global is out of scope (TLS, common)."""
        lib = self.lib
        if lib.LLVMIsThreadLocal(gv) or lib.LLVMGetLinkage(gv) == 14:  # LLVMCommonLinkage
            return None
        init = lib.LLVMGetInitializer(gv)
        constant = lib.LLVMIsGlobalConstant(gv)
        if not constant:
            return b'.bss' if lib.LLVMIsNull(init) or lib.LLVMIsUndef(init) else b'.data'
        if self._relocated(init):
            return b'.data.rel.ro'  # PIC: needs dynamic relocation
        if lib.LLVMGetUnnamedAddress(gv) != 2:  # not unnamed_addr: never merged
            return b'.rodata'
        ty = lib.LLVMGlobalGetValueType(gv)
        if lib.LLVMGetTypeKind(ty) == 11:  # LLVMArrayTypeKind
            elem = lib.LLVMGetElementType(ty)
            if lib.LLVMGetTypeKind(elem) == 8 and lib.LLVMGetIntTypeWidth(elem) == 8:  # LLVMIntegerTypeKind
                if lib.LLVMIsConstantString(init):
                    size = ctypes.c_size_t()
                    raw = ctypes.string_at(lib.LLVMGetAsString(init, ctypes.byref(size)), size.value)
                    if raw.endswith(b'\0') and b'\0' not in raw[:-1]:
                        return None  # mergeable C string
                elif lib.LLVMIsNull(init) and lib.LLVMABISizeOfType(layout, ty) == 1:
                    return None  # [1 x i8] zeroinitializer is an empty C string
        if lib.LLVMABISizeOfType(layout, ty) in (4, 8, 16, 32):
            return None  # mergeable constant
        return b'.rodata'

    def assign_sections(self, mod) -> int:
        """-ffunction-sections and -fdata-sections with unique names, as rustc's target machine emits them;
        the C API cannot set those options, so each function and global gets its section explicitly:
        .text[.unlikely].<name> for functions (CodeGenPrepare's prefix for cold functions) and
        <.rodata|.data.rel.ro|.data|.bss>.<name> for globals. Returns the number of functions."""
        lib, count = self.lib, 0
        fn = lib.LLVMGetFirstFunction(mod)
        while fn:
            if not lib.LLVMIsDeclaration(fn) and not lib.LLVMGetSection(fn):
                cold = lib.LLVMGetEnumAttributeAtIndex(fn, 0xFFFFFFFF, self.cold)  # LLVMAttributeFunctionIndex
                lib.LLVMSetSection(fn, (b'.text.unlikely.' if cold else b'.text.') + self._name(fn))
                count += 1
            fn = lib.LLVMGetNextFunction(fn)
        layout = lib.LLVMGetModuleDataLayout(mod)
        gv = lib.LLVMGetFirstGlobal(mod)
        while gv:
            if not lib.LLVMIsDeclaration(gv) and not lib.LLVMGetSection(gv):
                prefix = self._data_prefix(gv, layout)
                if prefix:
                    lib.LLVMSetSection(gv, prefix + b'.' + self._name(gv))
            gv = lib.LLVMGetNextGlobal(gv)
        return count

    def replay(self, src: str, out: str, edits=(), missing_ok=False) -> int:
        """Post-link pipeline and object emission for one module; returns the number of functions emitted.

        edits: ('captures-none', SYMBOL, ARG) or ('define', SYMBOL). With missing_ok, an edit whose SYMBOL is
        not in the module is skipped."""
        lib, err = self.lib, ctypes.c_char_p()
        ctx = lib.LLVMContextCreate()
        buf, mod = ctypes.c_void_p(), ctypes.c_void_p()
        if lib.LLVMCreateMemoryBufferWithContentsOfFile(str(src).encode(), ctypes.byref(buf), ctypes.byref(err)):
            raise RuntimeError(f'{src}: {err.value!r}')
        if lib.LLVMParseBitcodeInContext2(ctx, buf, ctypes.byref(mod)):
            raise RuntimeError(f'{src}: bitcode parse failed')
        for kind, sym, *arg in edits:
            fn = lib.LLVMGetNamedFunction(mod, sym.encode())
            if not fn:
                if missing_ok:
                    continue
                raise RuntimeError(f'{sym} is not in {src}')
            if kind == 'captures-none':
                index = arg[0] + 1  # LLVMAttributeIndex: 0 is the return value, parameters start at 1
                lib.LLVMRemoveEnumAttributeAtIndex(fn, index, self.captures)
                lib.LLVMAddAttributeAtIndex(fn, index, lib.LLVMCreateEnumAttribute(ctx, self.captures, 0))
            elif kind == 'define':
                if lib.LLVMIsDeclaration(fn) or lib.LLVMGetLinkage(fn) != 1:  # LLVMAvailableExternallyLinkage
                    raise RuntimeError(f'{sym} is not an available_externally import in {src}')
                lib.LLVMSetLinkage(fn, 0)  # LLVMExternalLinkage; the hidden visibility is kept
            else:
                raise ValueError(kind)
        opts = lib.LLVMCreatePassBuilderOptions()
        for setter in ('LoopInterleaving', 'LoopVectorization', 'SLPVectorization', 'LoopUnrolling',
                       'MergeFunctions'):
            getattr(lib, 'LLVMPassBuilderOptionsSet' + setter)(opts, 1)
        tm = lib.LLVMCreateTargetMachine(self.target, TRIPLE, CPU, b'', 3, 2, 0)  # Aggressive, PIC, default
        failure = lib.LLVMRunPasses(mod, PIPELINE, tm, opts)
        if failure:
            raise RuntimeError('passes: ' + ctypes.string_at(lib.LLVMGetErrorMessage(failure)).decode())
        if lib.LLVMVerifyModule(mod, 2, ctypes.byref(err)):  # LLVMReturnStatusAction
            raise RuntimeError(f'verifier: {err.value!r}')
        count = self.assign_sections(mod)
        if lib.LLVMTargetMachineEmitToFile(tm, mod, str(out).encode(), 1, ctypes.byref(err)):  # object file
            raise RuntimeError(f'emit: {err.value!r}')
        lib.LLVMDisposeTargetMachine(tm)
        lib.LLVMDisposePassBuilderOptions(opts)
        lib.LLVMDisposeModule(mod)
        lib.LLVMDisposeMemoryBuffer(buf)
        lib.LLVMContextDispose(ctx)
        return count


def main(argv):
    if len(argv) < 4:
        raise SystemExit(__doc__)
    edits, rest = [], argv[4:]
    while rest:
        if rest[0] not in ('--captures-none', '--define') or len(rest) < 2:
            raise SystemExit(__doc__)
        if rest[0] == '--define':
            edits.append(('define', rest[1]))
        else:
            sym, arg = rest[1].rsplit(':', 1)
            edits.append(('captures-none', sym, int(arg)))
        rest = rest[2:]
    n = Replayer(argv[1]).replay(argv[2], argv[3], edits)
    print(f'{argv[2]} -> {argv[3]}: {n} functions; edits {edits or "none"}')


if __name__ == '__main__':
    main(sys.argv)
