#!/usr/bin/env python3
"""RE-005 / issue #3912: codegen-unit placement and capture attributes on the noop path of one rebuild (MIT).

  python3 ir_probe.py LIBLLVM BUILD_DIR

Disassembles the -Csave-temps bitcode of the comparison crate (re005_action_serialize.re005_action_serialize.*)
with the toolchain's own libLLVM (LLVM 22.1.2, through its C API; the system llvm-dis is LLVM 18 and
rejects this bitcode with "Unknown attribute kind (102)"). Prints tab-separated rows:

  placement     <function>                 <codegen unit:linkage of each pre-link module that defines it>
  write_str     own <cgu> <stage>          <capture attribute of write_str::<Vec<u8>>'s writer parameter>
  write_str     entry <cgu> <stage>        <linkage>,<capture attribute of the same parameter>
  compound      entry <cgu> after-pm       <capture attribute of serialize_entry's compound parameter>

"own" is write_str's own module; "entry" is serialize_entry's module. Stages are rustc's save-temps names:
input (pre-link optimized module), after-import (ThinLTO import done, input of the post-link pipeline) and
after-pm (after the post-link pipeline).
"""
import ctypes
import re
import sys
from pathlib import Path

STEM = 're005_action_serialize.re005_action_serialize.'
# Legacy symbol names; identical in every build of this crate name (rustc 1.95.0, no -Cmetadata).
NAMES = {
    'serialize_entry::<str, str>': '_ZN10serde_core3ser12SerializeMap15serialize_entry17h5ca6f8dc6db4ce24E',
    'write_str::<Vec<u8>>': '_ZN3rmp6encode3str9write_str17ha2ccc7cb84e2cae0E',
    'write_str::<&mut FallibleWriter>': '_ZN3rmp6encode3str9write_str17hfca0b9f5788f159aE',
    'write_marker::<Vec<u8>>': '_ZN3rmp6encode12write_marker17h7b6eb97159314363E',
    'Vec::<u8>::extend_from_slice': '_ZN5alloc3vec16Vec$LT$T$C$A$GT$17extend_from_slice17hb1ca4c4aafbe062dE',
    'do_reserve_and_handle': ('_ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle'
                              '17h4f2af0f81776a0c2E'),
    'TaggedSerializer::serialize_unit_struct': (
        '_ZN94_$LT$serde..private..ser..TaggedSerializer$LT$S$GT$$u20$as$u20$serde_core..ser..Serializer'
        '$GT$21serialize_unit_struct17h464d5f3defb6a6f6E'),
    'Marker::to_u8': '_ZN3rmp6marker6Marker5to_u817h36a00f0a35d986caE',
}
ENTRY, WRITE_STR = NAMES['serialize_entry::<str, str>'], NAMES['write_str::<Vec<u8>>']


class LLVM:
    def __init__(self, path):
        lib = ctypes.CDLL(path)
        vp, cp = ctypes.c_void_p, ctypes.c_char_p
        lib.LLVMContextCreate.restype = vp
        lib.LLVMCreateMemoryBufferWithContentsOfFile.argtypes = [cp, ctypes.POINTER(vp), ctypes.POINTER(cp)]
        lib.LLVMParseBitcodeInContext2.argtypes = [vp, vp, ctypes.POINTER(vp)]
        lib.LLVMPrintModuleToString.argtypes = [vp]
        lib.LLVMPrintModuleToString.restype = ctypes.POINTER(ctypes.c_char)
        lib.LLVMDisposeMessage.argtypes = [ctypes.POINTER(ctypes.c_char)]
        for f in ('LLVMDisposeModule', 'LLVMDisposeMemoryBuffer', 'LLVMContextDispose'):
            getattr(lib, f).argtypes = [vp]
        self.lib = lib

    def text(self, bc: Path) -> str:
        lib, vp, cp = self.lib, ctypes.c_void_p, ctypes.c_char_p
        ctx = lib.LLVMContextCreate()
        buf, mod, err = vp(), vp(), cp()
        if lib.LLVMCreateMemoryBufferWithContentsOfFile(str(bc).encode(), ctypes.byref(buf), ctypes.byref(err)):
            raise RuntimeError(f'{bc}: {err.value!r}')
        if lib.LLVMParseBitcodeInContext2(ctx, buf, ctypes.byref(mod)):
            raise RuntimeError(f'{bc}: bitcode parse failed')
        raw = lib.LLVMPrintModuleToString(mod)
        out = ctypes.string_at(raw).decode()
        lib.LLVMDisposeMessage(raw)
        lib.LLVMDisposeModule(mod)
        lib.LLVMDisposeMemoryBuffer(buf)
        lib.LLVMContextDispose(ctx)
        return out


def params(text: str) -> list:
    """Top-level parameters of the parenthesised list that starts text."""
    depth, cur, out = 0, '', []
    for ch in text:
        if ch == '(':
            depth += 1
            if depth == 1:
                continue
        elif ch == ')':
            depth -= 1
            if depth == 0:
                return out + [cur.strip()]
        if depth == 1 and ch == ',':
            out.append(cur.strip())
            cur = ''
        else:
            cur += ch
    raise ValueError('unterminated parameter list')


def signature(ir: str, sym: str):
    """(kind, parameters, linkage) of sym's define/declare line, or None. kind is declare,
    available_externally or define; linkage is internal or external."""
    for line in ir.splitlines():
        if line.startswith(('define ', 'declare ')):
            for spelled in (f'@{sym}(', f'@"{sym}"('):
                if spelled in line:
                    kind = 'declare' if line.startswith('declare') else (
                        'available_externally' if ' available_externally ' in line else 'define')
                    linkage = 'internal' if re.match(r'define (internal|private) ', line) else 'external'
                    return kind, params(line[line.index(spelled) + len(spelled) - 1:]), linkage
    return None


def captures(param: str) -> str:
    m = re.search(r'captures\([^)]*\)', param)
    return m.group(0) if m else 'no-captures-attribute'


def probe(lib_path: str, build: Path) -> list:
    llvm = LLVM(lib_path)
    cgus = sorted({re.search(r'-(cgu\.\d+)\.rcgu', p.name).group(1)
                   for p in sorted(build.glob(STEM + '*-cgu.*.rcgu.thin-lto-input.bc'))})
    if not cgus:
        raise RuntimeError(f'no save-temps bitcode under {build}')
    ir = {(c, stage): llvm.text(next(sorted(build.glob(f'{STEM}*-{c}.rcgu.thin-lto-{stage}.bc'))))
          for c in cgus for stage in ('input', 'after-import', 'after-pm')}
    rows, home = [], {}
    for key, sym in NAMES.items():
        found = [(c, s[2]) for c in cgus if (s := signature(ir[(c, 'input')], sym)) and s[0] == 'define']
        home[key] = [c for c, _ in found]
        rows.append(['placement', key, ','.join(f'{c}:{linkage}' for c, linkage in found) or '-'])
    for c in home['write_str::<Vec<u8>>']:
        for stage in ('input', 'after-import', 'after-pm'):
            s = signature(ir[(c, stage)], WRITE_STR)
            rows.append(['write_str', f'own {c} {stage}', captures(s[1][0]) if s else 'absent'])
    for c in home['serialize_entry::<str, str>']:
        for stage in ('input', 'after-import', 'after-pm'):
            s = signature(ir[(c, stage)], WRITE_STR)
            rows.append(['write_str', f'entry {c} {stage}', f'{s[0]},{captures(s[1][0])}' if s else 'absent'])
        s = signature(ir[(c, 'after-pm')], ENTRY)  # absent when serialize_entry was inlined everywhere
        rows.append(['compound', f'entry {c} after-pm', captures(s[1][1]) if s and s[0] != 'declare' else 'absent'])
    return rows


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    for row in probe(sys.argv[1], Path(sys.argv[2])):
        print('\t'.join(row))
