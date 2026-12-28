# SPDX-License-Identifier: MIT
"""Use rustc's LLVM on the freshly generated ThinLTO unit. No target input."""

import ctypes as ct
from pathlib import Path
import subprocess

from elftools.elf.elffile import ELFFile

PTR, STR, INT, SIZE = ct.c_void_p, ct.c_char_p, ct.c_int, ct.c_size_t
REF = ct.byref
TRIPLE = b"x86_64-unknown-linux-gnu"


def require(test, reason):
    if not test:
        raise ValueError(reason)


def check(status, message):
    if status:
        raise ValueError((message.value or b"LLVM failure").decode())


class Backend:
    def __init__(self):
        version = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
        require("LLVM version: 22.1.2" in version, "unexpected LLVM")
        root = Path(subprocess.check_output(
            ["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip())
        self.lib = ct.CDLL(str(root / "lib/libLLVM.so.22.1-rust-1.95.0-stable"))
        flags = [b"llc", b"-trap-unreachable", b"-no-trap-after-noreturn"]
        self.api("ParseCommandLineOptions", None, INT, PTR, STR)(
            len(flags), (STR * len(flags))(*flags), None)
        for task in ("TargetInfo", "Target", "TargetMC", "AsmPrinter", "AsmParser"):
            self.api("InitializeX86" + task, None)()
        target, error = PTR(), STR()
        check(self.api("GetTargetFromTriple", INT, STR, PTR, PTR)(
            TRIPLE, REF(target), REF(error)), error)
        # Aggressive optimization, PIC, default code model.
        self.machine = self.api("CreateTargetMachine", PTR, PTR, STR, STR, STR, INT, INT, INT)(
            target, TRIPLE, b"x86-64", b"", 3, 2, 0)
        require(self.machine, "no x86-64 target machine")

    def api(self, name, result, *args):
        fn = getattr(self.lib, "LLVM" + name)
        fn.argtypes, fn.restype = args, result
        return fn

    def sections(self, mod, ordinary):
        # Preserve rustc's separate sections for anonymous constants that
        # cannot be merged. Take only the section names from the local object.
        with ordinary.open("rb") as f:
            labels = {s.name.split(".L", 1)[1].encode(): s.name.encode()
                      for s in ELFFile(f).iter_sections()
                      if s.name.startswith((".data.rel.ro..Lanon.", ".rodata..Lanon."))}
        for kind in ("Function", "Global"):
            item = self.api("GetFirst" + kind, PTR, PTR)(mod)
            while item:
                name = self.api("GetValueName2", STR, PTR, PTR)(item, REF(SIZE()))
                if not self.api("IsDeclaration", INT, PTR)(item):
                    if kind == "Function":
                        self.api("SetSection", None, PTR, STR)(item, b".text." + name)
                    elif name in labels:
                        require(self.api("IsGlobalConstant", INT, PTR)(item), "mutable data")
                        self.api("SetSection", None, PTR, STR)(item, labels.pop(name))
                item = self.api("GetNext" + kind, PTR, PTR)(item)
        require(not labels, "unresolved constant sections")

    def convert(self, source, ordinary=None):
        """Read bitcode as text, or lower text to ELF with the same backend."""
        ctx = self.api("ContextCreate", PTR)()
        error, mod, out = STR(), PTR(), PTR()
        data = source.encode() if isinstance(source, str) else source
        try:
            mem = self.api("CreateMemoryBufferWithMemoryRangeCopy", PTR, STR, SIZE, STR)(
                data, len(data), b"selector.ll")
            check(self.api("ParseIRInContext", INT, PTR, PTR, PTR, PTR)(
                ctx, mem, REF(mod), REF(error)), error)
            check(self.api("VerifyModule", INT, PTR, INT, PTR)(mod, 2, REF(error)), error)
            if ordinary is None:
                text = self.api("PrintModuleToString", PTR, PTR)(mod)
                try:
                    return ct.string_at(text).decode()
                finally:
                    self.api("DisposeMessage", None, PTR)(text)
            self.sections(mod, ordinary)
            check(self.api("TargetMachineEmitToMemoryBuffer", INT, PTR, PTR, INT, PTR, PTR)(
                self.machine, mod, 0, REF(error), REF(out)), error)
            asm = ct.string_at(self.api("GetBufferStart", PTR, PTR)(out),
                               self.api("GetBufferSize", SIZE, PTR)(out))
        finally:
            if out:
                self.api("DisposeMemoryBuffer", None, PTR)(out)
            if mod:
                self.api("DisposeModule", None, PTR)(mod)
            self.api("ContextDispose", None, PTR)(ctx)
        # MC consumes the compiler assembly verbatim. Keep GOTPCREL
        # instead of permitting the linker to rewrite instructions.
        return subprocess.check_output(
            ["llvm-mc", "--triple=" + TRIPLE.decode(), "--filetype=obj",
             "--relax-relocations=false", "-o", "-"], input=asm)

    def close(self):
        self.api("DisposeTargetMachine", None, PTR)(self.machine)
