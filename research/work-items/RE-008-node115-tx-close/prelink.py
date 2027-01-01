"""Read rustc's saved ThinLTO inputs with the same toolchain's LLVM C API."""
import ctypes as c
from pathlib import Path
import subprocess
import sys

sysroot = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip())
library, = sorted((sysroot/"lib").glob("libLLVM.so.22*-rust-1.95.0-*"))
llvm = c.CDLL(str(library))
PTR = c.c_void_p


def bind(name, result, *args):
    fun = getattr(llvm, "LLVM"+name)
    fun.restype, fun.argtypes = result, args
    return fun


def functions(path):
    buf, module = PTR(), PTR()
    if bind("CreateMemoryBufferWithContentsOfFile", c.c_int, c.c_char_p, PTR, PTR)(
            bytes(path), c.byref(buf), None):
        raise ValueError(path)
    if bind("ParseBitcode2", c.c_int, PTR, PTR)(buf, c.byref(module)):
        raise ValueError(path)
    first = bind("GetFirstFunction", PTR, PTR)
    name = bind("GetValueName2", c.c_char_p, PTR, PTR)
    decl = bind("IsDeclaration", c.c_int, PTR)
    advance = bind("GetNextFunction", PTR, PTR)
    fn = first(module)
    found = {}
    while fn:
        n = name(fn, c.byref(c.c_size_t())).decode()
        if ("chan..Tx" in n and "drop..Drop" in n) or ("mpsc5block" in n and "4grow17h" in n):
            found[n] = bool(decl(fn))
        fn = advance(fn)
    bind("DisposeModule", None, PTR)(module)
    bind("DisposeMemoryBuffer", None, PTR)(buf)
    return found


def inspect(path):
    left, right = [functions(p) for p in sorted(path.glob("channels.channels.*.rcgu.thin-lto-input.bc"))]
    drops = {n for n, declaration in left.items() if not declaration and "chan..Tx" in n}
    imports = {n for n, declaration in left.items() if declaration and "4grow17h" in n}
    growth = {n for n, declaration in right.items() if not declaration and "4grow17h" in n}
    if not (len(drops) == len(growth) == 11 and imports == growth and left.keys() == right.keys()
            and len(left) == 22 and all(right[n] for n in drops)):
        raise ValueError("unexpected Tx/grow partition")
    return left, right


if __name__ == "__main__":
    folder = Path(sys.argv[1])
    if inspect(folder/"first") != inspect(folder/"second"):
        raise ValueError("unstable ThinLTO inputs")
    print("both ThinLTO inputs: CGU 0 defines 11 Tx drops and declares 11 Block::grow,"
          " CGU 1 defines those 11 Block::grow and declares the drops")
