"""Schedule independent LLVM PHIs in rustc 1.95.0 bitcode and emit an ELF object.

This build step has no node input, symbol list, addresses or byte expectations.
"""
import ctypes as c
from pathlib import Path
import subprocess
import sys

P, S, I = c.c_void_p, c.c_char_p, c.c_int
sysroot = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
library, = (Path(sysroot) / "lib").glob("libLLVM.so.*")
llvm = c.CDLL(str(library))


def api(name, result, *args):
    func = getattr(llvm, "LLVM" + name)
    func.argtypes = args
    func.restype = result
    return func


def walk(parent, kind):
    item = api("GetFirst" + kind, P, P)(parent)
    advance = api("GetNext" + kind, P, P)
    while item:
        yield item
        item = advance(item)


def schedule(builder, block):
    # Stable partition. Definitions used only on outgoing paths go last.
    # PHIs in a block are simultaneous. No operands or CFG edges change.
    group = []
    for inst in walk(block, "Instruction"):
        if not api("IsAPHINode", P, P)(inst):
            break
        group.append(inst)
    if len(group) < 2:
        return
    parent = api("GetInstructionParent", P, P)
    user = api("GetUser", P, P)
    local = [any(parent(user(u)) == block for u in walk(phi, "Use")) for phi in group]
    for phi, used_here in zip(group, local):
        if not used_here:
            api("InstructionRemoveFromParent", None, P)(phi)
            api("PositionBuilderBefore", None, P, P)(builder, inst)
            api("InsertIntoBuilder", None, P, P)(builder, phi)


def main():
    for part in ("TargetInfo", "Target", "TargetMC", "AsmParser", "AsmPrinter"):
        api("InitializeX86" + part, None)()
    flags = [b"llc", b"-trap-unreachable", b"-no-trap-after-noreturn"]
    api("ParseCommandLineOptions", None, I, P, S)(len(flags), (S * len(flags))(*flags), None)
    triple = b"x86_64-unknown-linux-gnu"
    target, mod, err = P(), P(), P()
    if api("GetTargetFromTriple", I, S, P, P)(triple, c.byref(target), c.byref(err)):
        raise ValueError(c.string_at(err))
    # Aggressive optimization, PIC, default code model.
    machine = api("CreateTargetMachine", P, P, S, S, S, I, I, I)(
        target, triple, b"x86-64", b"", 3, 2, 0)
    ctx = api("ContextCreate", P)()
    builder = api("CreateBuilderInContext", P, P)(ctx)
    src = Path("writers.bc").read_bytes()
    buf = api("CreateMemoryBufferWithMemoryRangeCopy", P, S, c.c_size_t, S)(src, len(src), b"writers")
    if api("ParseIRInContext", I, P, P, P, P)(ctx, buf, c.byref(mod), c.byref(err)):
        raise ValueError(c.string_at(err))
    # Separate sections retain per-function and per-constant relocation ownership.
    for kind in ("Function", "Global"):
        for value in walk(mod, kind):
            if api("IsDeclaration", I, P)(value):
                continue
            name = api("GetValueName", S, P)(value)
            if kind == "Function":
                prefix = b".text."
                if sys.argv[1] == "scheduled":
                    for block in walk(value, "BasicBlock"):
                        schedule(builder, block)
            else:
                initializer = api("GetInitializer", P, P)(value)
                literal = api("IsConstantString", I, P)(initializer)
                prefix = b".rodata." if literal else b".data.rel.ro."
            api("SetSection", None, P, S)(value, prefix + name)
    if api("VerifyModule", I, P, I, P)(mod, 2, c.byref(err)):
        raise ValueError(c.string_at(err))
    if api("TargetMachineEmitToFile", I, P, P, S, I, P)(
            machine, mod, b"writers.o", 1, c.byref(err)):
        raise ValueError(c.string_at(err))


if __name__ == "__main__":
    if sys.argv[1:] not in (["scheduled"], ["baseline"]):
        raise SystemExit("expected scheduled or baseline")
    main()
