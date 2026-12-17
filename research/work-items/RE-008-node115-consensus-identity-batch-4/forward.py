"""Forward loads of a private, initialized pair of pointers across lock acquisition."""
import ctypes as c
import importlib.util
from pathlib import Path
import re

BASE = Path(__file__).resolve().parent.with_name("RE-008-node115-consensus-identity-batch-1")
spec = importlib.util.spec_from_file_location("compiler", BASE / "compile.py")
compiler = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compiler)
api, P, S, I = compiler.api, compiler.P, compiler.S, compiler.I


def forward(function):
    # This is deliberately narrow. The allocation must be local, both
    # stores in the entry block, and neither address exposed before its
    # last read, even across exceptional control flow.
    lines = function.splitlines()
    entry = function.split(" invoke ", 1)[0]
    stores = re.findall(r"^  store ptr (%\d+), ptr (%\d+), align 8,", entry, re.M)
    (first, base), (second, next_ptr) = stores
    if f"  {base} = alloca [16 x i8], align 8\n" not in entry:
        raise ValueError("private pair")
    if f"  {next_ptr} = getelementptr inbounds nuw i8, ptr {base}, i64 8\n" not in entry:
        raise ValueError("second pointer")
    if re.search(r"^\d+:", entry, re.M):
        raise ValueError("initialization outside entry")
    fields = {base: first, next_ptr: second}
    block = None
    graph = {}
    read_blocks = set()
    escape = None
    substitutions = {}
    for line in lines:
        label = re.match(r"^(\d+):", line)
        if label:
            block = label[1]
        graph.setdefault(block, set()).update(re.findall(r"label %(\d+)", line))
        for ptr, source in fields.items():
            if not re.search(re.escape(ptr) + r"\b", line):
                continue
            if line.startswith((f"  {ptr} = ", f"  store ptr {source}, ptr {ptr},")):
                if block is not None:
                    raise ValueError("write outside entry")
                continue
            if line.startswith(f"  {next_ptr} = getelementptr") and ptr == base:
                continue
            if re.fullmatch(r"  call void @llvm.lifetime\.(start|end)\.p0\(ptr nonnull " + base + r"\)", line):
                continue
            load = re.match(r"  (%\d+) = load ptr, ptr " + ptr + r", align 8,", line)
            if load and block is not None:
                substitutions[load[1]] = source
                read_blocks.add(block)
                continue
            if (ptr == next_ptr and escape is None and line.startswith("  invoke void @")
                    and "drop_slow" in line and f"dereferenceable(8) {ptr})" in line):
                escape = block
                continue
            raise ValueError("unexpected address use: " + line)
    if escape is None or len(substitutions) != 3:
        raise ValueError("capture shape")
    todo, seen = {escape}, set()
    while todo:
        current = todo.pop()
        seen.add(current)
        todo.update(graph[current] - seen)
    if read_blocks & seen:
        raise ValueError("read reachable after escape")
    # Keep definitions for the LLVM parser's numeric SSA numbering.
    # LLVM DCE then removes just the redundant, nonvolatile loads.
    return re.sub(r"%\d+\b(?! = )", lambda m: substitutions.get(m[0], m[0]), function)


def main():
    mod, err = P(), P()
    ctx = api("ContextCreate", P)()
    src = Path("writers.bc").read_bytes()
    buf = api("CreateMemoryBufferWithMemoryRangeCopy", P, S, c.c_size_t, S)(src, len(src), b"unit")
    if api("ParseIRInContext", I, P, P, P, P)(ctx, buf, c.byref(mod), c.byref(err)):
        raise ValueError(c.string_at(err))
    ir = api("PrintModuleToString", S, P)(mod).decode()
    fn, = re.findall(r"^define [^\n]*9rpc_probe5store17[^\n]*\n.*?^}", ir, re.S | re.M)
    result = forward(fn)
    try:
        forward(fn.replace("store ptr", "store volatile ptr", 1))
    except ValueError:
        pass
    else:
        raise ValueError("volatile store accepted")
    new = ir.replace(fn, result).encode()
    buf = api("CreateMemoryBufferWithMemoryRangeCopy", P, S, c.c_size_t, S)(new, len(new), b"unit")
    ctx = api("ContextCreate", P)()
    if api("ParseIRInContext", I, P, P, P, P)(ctx, buf, c.byref(mod), c.byref(err)):
        raise ValueError(c.string_at(err))
    options = api("CreatePassBuilderOptions", P)()
    if api("RunPasses", P, P, S, P, P)(mod, b"dce", None, options):
        raise ValueError("LLVM DCE")
    if api("WriteBitcodeToFile", I, P, S)(mod, b"writers.bc"):
        raise ValueError("bitcode output")


if __name__ == "__main__":
    main()
