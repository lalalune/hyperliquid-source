"""RE-005 #3912. Diagnostic code generation on the Rust probe only, before linking."""
import ctypes as ct
import os
from pathlib import Path
import subprocess
import sys

if not __debug__:
    raise RuntimeError("assertions required")

P = ct.c_void_p
S = ct.c_char_p
I = ct.c_uint


def api(name, result, *args):
    fn = getattr(lib, "LLVM" + name)
    fn.argtypes, fn.restype = args, result
    return fn


def walk(owner, kind):
    item = api("GetFirst" + kind, P, P)(owner)
    advance = api("GetNext" + kind, P, P)
    while item:
        yield item
        item = advance(item)


def identify(fn):
    """Find the two reserve(1) calls reached on equality with a merged length."""
    blocks = list(walk(fn, "BasicBlock"))
    successors = {}
    for block in blocks:
        term = api("GetBasicBlockTerminator", P, P)(block)
        successors[block] = [api("GetSuccessor", P, P, I)(term, k)
                             for k in range(api("GetNumSuccessors", I, P)(term))]
    operand = api("GetOperand", P, P, I)
    edges = {}
    for block, exits in successors.items():
        if len(exits) != 2:
            continue
        branch = api("GetBasicBlockTerminator", P, P)(block)
        assert api("IsABranchInst", P, P)(branch)
        cmp = api("GetCondition", P, P)(branch)
        if not api("IsAICmpInst", P, P)(cmp) or api("GetICmpPredicate", I, P)(cmp) != 32:
            continue  # LLVMIntEQ
        cap, length = operand(cmp, 0), operand(cmp, 1)
        if not (api("IsALoadInst", P, P)(cap) and api("IsAPHINode", P, P)(length)):
            continue
        full, spare = exits
        call = api("GetFirstInstruction", P, P)(full)
        if not api("IsACallInst", P, P)(call):
            continue
        callee = api("GetCalledValue", P, P)(call)
        if b"do_reserve_and_handle" not in api("GetValueName", S, P)(callee):
            continue
        # The operands of the equality are defined for a defined branch.
        # Reusing the loaded value is valid only on this single incoming edge.
        assert full != spare and [b for b in blocks if full in successors[b]] == [block]
        assert successors[full] == [spare]
        assert api("GetNumArgOperands", I, P)(call) == 5
        assert operand(call, 0) == operand(cap, 0) and operand(call, 1) == length
        for k in (2, 3, 4):
            v = operand(call, k)
            assert api("IsAConstantInt", P, P)(v)
            assert api("ConstIntGetZExtValue", ct.c_uint64, P)(v) == 1
        n = api("CountIncoming", I, P)(length)
        # Verify which byte follows the join, without using instruction addresses.
        store = next(ins for ins in walk(spare, "Instruction") if api("IsAStoreInst", P, P)(ins))
        byte = operand(store, 0)
        assert api("IsAConstantInt", P, P)(byte)
        assert api("ConstIntGetZExtValue", ct.c_uint64, P)(byte) == {2: 34, 3: 125}[n]
        assert n not in edges
        edges[n] = (call, cap)
    assert set(edges) == {2, 3}
    return edges


def emit(module, machine, path):
    msg = S()
    assert not api("VerifyModule", I, P, I, P)(module, 2, ct.byref(msg)), msg.value
    assert not api("TargetMachineEmitToFile", I, P, P, S, I, P)(
        machine, module, bytes(path), 1, ct.byref(msg)), msg.value


def sources(path):
    msg, target, buf, module = S(), P(), P(), P()
    for suffix in ("TargetInfo", "Target", "TargetMC", "AsmPrinter", "AsmParser"):
        api("InitializeX86" + suffix, None)()
    opts = [b"probe", b"--trap-unreachable", b"--no-trap-after-noreturn"]
    api("ParseCommandLineOptions", None, I, P, S)(len(opts), (S * len(opts))(*opts), b"")
    triple = b"x86_64-unknown-linux-gnu"
    assert not api("GetTargetFromTriple", I, S, P, P)(triple, ct.byref(target), ct.byref(msg))
    machine = api("CreateTargetMachine", P, P, S, S, S, I, I, I)(
        target, triple, b"x86-64", b"", 3, 2, 0)
    assert machine
    assert not api("CreateMemoryBufferWithContentsOfFile", I, S, P, P)(
        bytes(path), ct.byref(buf), ct.byref(msg)), msg.value
    assert not api("ParseBitcode2", I, P, P)(buf, ct.byref(module))
    # Separate input sections, as in the normal rustc object, in all four runs.
    for kind, prefix in (("Function", b".text."), ("Global", b".rodata.")):
        for value in walk(module, kind):
            name = api("GetValueName", S, P)(value)
            if name and not name.startswith(b"llvm.") and not api("IsDeclaration", I, P)(value):
                api("SetSection", None, P, S)(value, prefix + name)
    for mode, incoming in (("control", ()), ("opening", (2,)), ("closing", (3,)), ("both", (2, 3))):
        copy = api("CloneModule", P, P)(module)
        writer, = [fn for fn in walk(copy, "Function")
                   if b"TrailingStopOrderAction" in api("GetValueName", S, P)(fn)]
        edges = identify(writer)
        for n in incoming:
            call, cap = edges[n]
            api("SetOperand", None, P, I, P)(call, 1, cap)
        yield mode, copy, machine


def link(args):
    """Run the regular link, then repeat with one complete probe CGU recompiled."""
    invoke = ["cc", *args]
    subprocess.run(invoke, check=True)
    exe = Path(invoke[invoke.index("-o") + 1])
    bc, = exe.parent.glob("tagged_arm_rmp.tagged_arm_rmp.*cgu.0.rcgu.thin-lto-after-pm.bc")
    obj = Path(str(bc).removesuffix(".thin-lto-after-pm.bc") + ".o")
    for mode, module, machine in sources(bc):
        directory = exe.parent / mode
        directory.mkdir()
        emit(module, machine, directory / obj.name)
        repeat = invoke.copy()
        repeat[invoke.index(str(obj))] = str(directory / obj.name)
        repeat[invoke.index("-o") + 1] = str(directory / exe.name)
        subprocess.run([*repeat, "-Wl,--no-relax"], check=True)


if __name__ == "__main__":
    lib = ct.CDLL(os.environ["LIBLLVM"])
    link(sys.argv[1:])
