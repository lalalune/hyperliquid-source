# SPDX-License-Identifier: MIT
"""Lower locally generated Rust IR with rustc's own LLVM. Never run the object."""
import ctypes as c
from pathlib import Path
import subprocess

from stage import need

PTR = c.c_void_p
STR = c.c_char_p
INT = c.c_int
TRIPLE = b"x86_64-unknown-linux-gnu"


def check(status, error):
    if status:
        raise ValueError((error.value or b"LLVM failure").decode())


class Backend:
    def __init__(self):
        version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
        need("LLVM version: 22.1.2" in version, "unexpected LLVM version")
        root = Path(subprocess.check_output(
            ["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip())
        self.lib = c.CDLL(str(root / "lib/libLLVM.so.22.1-rust-1.95.0-stable"))
        for step in ("TargetInfo", "Target", "TargetMC", "AsmPrinter", "AsmParser"):
            self.api("InitializeX86" + step, None)()
        target, error = PTR(), STR()
        status = self.api("GetTargetFromTriple", INT, STR, PTR, PTR)(
            TRIPLE, c.byref(target), c.byref(error))
        check(status, error)
        # Aggressive optimization, PIC, default code model.
        self.machine = self.api("CreateTargetMachine", PTR, PTR, STR, STR, STR, INT, INT, INT)(
            target, TRIPLE, b"x86-64", b"", 3, 2, 0)
        need(self.machine, "no x86-64 target machine")

    def api(self, name, result, *args):
        fn = getattr(self.lib, "LLVM" + name)
        fn.argtypes, fn.restype = args, result
        return fn

    def sections(self, mod):
        # Keep each definition and each named Rust constant in its own
        # section. The earlier checker requires unambiguous zero-offset
        # section references, including the reset string.
        for kind in ("Function", "Global"):
            item = self.api("GetFirst" + kind, PTR, PTR)(mod)
            while item:
                name = self.api("GetValueName2", STR, PTR, PTR)(item, c.byref(c.c_size_t()))
                if not self.api("IsDeclaration", INT, PTR)(item):
                    if kind == "Function":
                        self.api("SetSection", None, PTR, STR)(item, b".text." + name)
                    elif name.startswith(b"alloc_") and self.api("IsGlobalConstant", INT, PTR)(item):
                        self.api("SetSection", None, PTR, STR)(item, b".rodata." + name)
                item = self.api("GetNext" + kind, PTR, PTR)(item)

    def lower(self, source):
        ctx = self.api("ContextCreate", PTR)()
        error, mod, out = STR(), PTR(), PTR()
        data = source.encode()
        try:
            mem = self.api("CreateMemoryBufferWithMemoryRangeCopy", PTR, STR, c.c_size_t, STR)(
                data, len(data), b"model.ll")
            status = self.api("ParseIRInContext", INT, PTR, PTR, PTR, PTR)(
                ctx, mem, c.byref(mod), c.byref(error))
            check(status, error)
            status = self.api("VerifyModule", INT, PTR, INT, PTR)(mod, 2, c.byref(error))
            check(status, error)
            self.sections(mod)
            status = self.api("TargetMachineEmitToMemoryBuffer", INT, PTR, PTR, INT, PTR, PTR)(
                self.machine, mod, 0, c.byref(error), c.byref(out))
            check(status, error)
            assembly = c.string_at(self.api("GetBufferStart", PTR, PTR)(out),
                                   self.api("GetBufferSize", c.c_size_t, PTR)(out))
        finally:
            if out:
                self.api("DisposeMemoryBuffer", None, PTR)(out)
            if mod:
                self.api("DisposeModule", None, PTR)(mod)
            self.api("ContextDispose", None, PTR)(ctx)
        # Use the emitted assembly verbatim. The default MC setting
        # generates GOTPCRELX, which would fail the prior call checks.
        return subprocess.check_output(
            ["llvm-mc", "--triple=" + TRIPLE.decode(), "--filetype=obj",
             "--relax-relocations=false", "-o", "-"], input=assembly)

    def close(self):
        self.api("DisposeTargetMachine", None, PTR)(self.machine)
