"""Place guards with an unwind edge after their shared continuation in LLVM IR."""
import ctypes as c
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.with_name(
    "RE-008-node115-consensus-identity-batch-1")))
from compile import api, walk, I, P, S

terminator = api("GetBasicBlockTerminator", P, P)
is_invoke = api("IsAInvokeInst", P, P)
successor = api("GetSuccessor", P, P, I)
count = api("GetNumSuccessors", I, P)


def conditional(block):
    term = terminator(block)
    if api("IsABranchInst", P, P)(term) and count(term) == 2:
        return successor(term, 0), successor(term, 1)


def layout(module):
    for function in walk(module, "Function"):
        for block in list(walk(function, "BasicBlock")):
            branch = conditional(block)
            if not branch:
                continue
            continuation, guard = branch
            if api("GetNextBasicBlock", P, P)(block) != guard:
                continue
            exits = conditional(guard)
            if exits and continuation in exits and any(is_invoke(terminator(b)) for b in exits):
                api("MoveBasicBlockAfter", None, P, P)(guard, continuation)


def main():
    context = api("ContextCreate", P)()
    src = Path("writers.bc").read_bytes()
    buf = api("CreateMemoryBufferWithMemoryRangeCopy", P, S, c.c_size_t, S)(src, len(src), b"liner")
    module, error = P(), P()
    if api("ParseIRInContext", I, P, P, P, P)(context, buf, c.byref(module), c.byref(error)):
        raise ValueError(c.string_at(error))
    layout(module)
    if api("VerifyModule", I, P, I, P)(module, 2, c.byref(error)):
        raise ValueError(c.string_at(error))
    if api("WriteBitcodeToFile", I, P, S)(module, b"writers.bc"):
        raise ValueError("bitcode write")


if __name__ == "__main__":
    main()
