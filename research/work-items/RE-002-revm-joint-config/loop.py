"""Read saved, unlinked ThinLTO IR using the pinned compiler's LLVM library."""
import ctypes as c
from pathlib import Path
import re
import subprocess
from elftools.elf.elffile import ELFFile

from joint import SHA, INIT, DIS, read, digest

root = subprocess.check_output(['rustc', '+1.95.0', '--print', 'sysroot'], text=True).strip()
lib, = sorted(Path(root, 'lib').glob('libLLVM.so.22*-rust-1.95.0-stable'))
llvm = c.CDLL(str(lib))
llvm.LLVMPrintModuleToString.restype = c.c_void_p


def functions(path):
    buf, module = c.c_void_p(), c.c_void_p()
    assert llvm.LLVMCreateMemoryBufferWithContentsOfFile(bytes(path), c.byref(buf), None) == 0
    assert llvm.LLVMParseBitcode2(buf, c.byref(module)) == 0
    out = c.c_void_p(llvm.LLVMPrintModuleToString(module))
    ir = c.string_at(out).decode()
    llvm.LLVMDisposeMessage(out)
    llvm.LLVMDisposeModule(module)
    llvm.LLVMDisposeMemoryBuffer(buf)
    return re.findall(r'^define [^\n]+.*?^}', ir, re.M | re.S)


def find(functions, key):
    result, = [s for s in functions if key in s.splitlines()[0]]
    return result


def excerpt(body):
    return [(i.address, i.mnemonic, i.op_str) for i in DIS.disasm(body, 0) if 866 <= i.address < 895]


print('Linux x86-64 node #115', SHA, hex(INIT))
target = read(0x5beb600, 1201, '.text')
print('0x5beb600', excerpt(target))
for n in (15, 16):
    folder = Path('work/i22joint/abase', str(n)+'b')
    obj, = sorted(folder.glob('*revm_precompile-*-cgu.01.rcgu.o.rcgu.o'))
    last = Path('work/i16b/release/deps', obj.name)
    assert last.read_bytes() == obj.read_bytes()
    with obj.open('rb') as f:
        elf = ELFFile(f)
        section, = [s for s in elf.iter_sections() if s.name.startswith('.text.') and 'bn254_g1_mul17h' in s.name]
        code = section.data()
    print(n, 'CGUs', digest(code), excerpt(code))
    assert (excerpt(code) == excerpt(target)) == (n == 15)
    imported = functions(last.with_suffix('.thin-lto-after-import.bc'))
    mul = find(imported, 'bn254_g1_mul17h')
    forward = find(imported, 'AffineRepr$GT$10mul_bigint17h')
    inner = find(imported, 'SWCurveConfig10mul_affine17h')
    assert 'AffineRepr$GT$10mul_bigint17h' in mul and 'SWCurveConfig10mul_affine17h' in forward
    calls = [s.strip().split('(')[0] for s in inner.splitlines() if 'call ' in s and 'BitIteratorBE' in s]
    print('mul_affine after import', len(inner.splitlines()), 'lines', calls,
          'logical shifts', inner.count('lshr i64'), 'bounds check', 'panic_bounds_check' in inner)
    assert len(calls) == (2 if n == 15 else 0)
    assert ('panic_bounds_check' in inner) == (n == 16)
    final = find(functions(last.with_suffix('.thin-lto-after-pm.bc')), 'bn254_g1_mul17h')
    assert all(k not in final for k in ['10mul_bigint17h', '10mul_affine17h', 'BitIteratorBE'])
    print('bn254_g1_mul after optimization', len(final.splitlines()), 'lines')
