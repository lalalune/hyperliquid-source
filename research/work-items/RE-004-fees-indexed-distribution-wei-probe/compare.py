#!/usr/bin/env python3
"""Build distribution variants against the Wei stand-in crate and compare them with node 115 0x3c1ae50 (static only).

usage: compare.py [VARIANT ...]   (default: every file in probe/variants; needs cargo/rustc +1.95.0 and the vendored
crates of src/node115-fees/indexed-credit available offline). Nothing from the capture is executed.
For each variant it prints the compiled size, the number of differing bytes outside relocation fields, the instruction
counts, the number of indirect (GOT) calls and the number of normalized instruction diff lines.
"""
import difflib, glob, os, re, shutil, struct, subprocess, sys, tempfile
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CRATE = ROOT/'src/node115-fees/indexed-credit'
NODE = (ROOT/'artifacts/node/115/hl-node').read_bytes()
LO, HI = 0x3c1ae50, 0x3c1b378
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def node_bytes(va, n):
    shoff = struct.unpack_from('<Q', NODE, 40)[0]
    count = struct.unpack_from('<H', NODE, 60)[0]
    for i in range(count):
        _, kind, _, addr, off, size = struct.unpack_from('<IIQQQQ', NODE, shoff+64*i)
        if addr and addr <= va < addr+size and kind != 8:
            return NODE[off+va-addr:off+va-addr+n]
    raise SystemExit('address %x not in a section' % va)


def norm(code, base):
    out = []
    for i in CS.disasm(code, base):
        s = i.mnemonic+' '+i.op_str
        if i.mnemonic.startswith('j') or i.mnemonic == 'call':
            s = re.sub(r'0x[0-9a-f]+', 'X', s)
        out.append(re.sub(r'rip [+-] 0x[0-9a-f]+|rip\b', 'RIP', s))
    return out


def distribute(obj):
    elf = ELFFile(open(obj, 'rb'))
    for sym in elf.get_section_by_name('.symtab').iter_symbols():
        if sym['st_info']['type'] == 'STT_FUNC' and sym['st_size'] and 'distribution' in sym.name and '10distribute' in sym.name:
            sec = elf.get_section(sym['st_shndx'])
            code = sec.data()[sym['st_value']:sym['st_value']+sym['st_size']]
            mask = set()
            for rel in elf.iter_sections():
                if isinstance(rel, RelocationSection) and elf.get_section(rel['sh_info']).name == sec.name:
                    for r in rel.iter_relocations():
                        o = r['r_offset']-sym['st_value']
                        if 0 <= o < len(code):
                            mask.update(range(o, o+4))
            return code, mask
    raise SystemExit('no distribute symbol in %s' % obj)


def rela_targets(offsets):
    """Addends of R_X86_64_RELATIVE (type 8) entries of .rela.dyn at the given offsets."""
    shoff = struct.unpack_from('<Q', NODE, 40)[0]
    count, shstrndx = struct.unpack_from('<HH', NODE, 60)
    names = struct.unpack_from('<IIQQQQ', NODE, shoff+64*shstrndx)[4]
    for i in range(count):
        name, kind, _, addr, off, size = struct.unpack_from('<IIQQQQ', NODE, shoff+64*i)
        if NODE[names+name:names+name+10] == b'.rela.dyn\0':
            found = {}
            for r_off, info, addend in struct.iter_unpack('<QQq', NODE[off:off+size]):
                if r_off in offsets and info & 0xffffffff == 8:
                    found[r_off] = addend
            return found
    raise SystemExit('no .rela.dyn')


def alert_sites():
    """Print each GOT call of the node body with its edi value and the Location passed in rsi."""
    insns = list(CS.disasm(node_bytes(LO, HI-LO), LO))
    rows = []
    for k, i in enumerate(insns):
        m = re.match(r'qword ptr \[rip \+ (0x[0-9a-f]+)\]', i.op_str)
        if i.mnemonic != 'call' or not m:
            continue
        slot = i.address+i.size+int(m.group(1), 16)
        edi = loc = None
        for j in insns[max(0, k-4):k]:
            if j.op_str in ('edi, edi',) and j.mnemonic == 'xor':
                edi = 0
            elif j.mnemonic == 'mov' and j.op_str.startswith('edi, '):
                edi = int(j.op_str.split(', ')[1], 0)
            mm = re.match(r'rsi, \[rip \+ (0x[0-9a-f]+)\]', j.op_str)
            if j.mnemonic == 'lea' and mm:
                loc = j.address+j.size+int(mm.group(1), 16)
        rows.append((i.address, slot, edi, loc))
    ptrs = rela_targets({loc for _, _, _, loc in rows if loc})
    for addr, slot, edi, loc in rows:
        text = ''
        if loc in ptrs:
            n, line, col = struct.unpack('<QII', node_bytes(loc+8, 16))
            text = '%s:%d:%d' % (node_bytes(ptrs[loc], n).decode(), line, col)
        print('  call %x via GOT %x, edi=%s, rsi Location %s %s' % (addr, slot, edi, hex(loc) if loc else None, text))


def main(names):
    tmp = Path(tempfile.mkdtemp(prefix='wei-probe-'))
    try:
        r = subprocess.run(['cargo', '+1.95.0', 'build', '-j4', '--release', '--offline', '--locked', '-q',
                        '--manifest-path', str(CRATE/'Cargo.toml'), '--target-dir', str(tmp/'deps')], capture_output=True, text=True)
        if r.returncode:
            raise SystemExit(r.stderr)
        deps = tmp/'deps/release/deps'
        flags = ['rustc', '+1.95.0', '--edition=2021', '-O', '-Coverflow-checks=yes', '-Ccodegen-units=1', '-L', 'dependency=%s' % deps]
        subprocess.run(flags+['--crate-name', 'hl_qtys', '--crate-type', 'rlib', 'l1/src/qtys/mod.rs', '--out-dir', str(tmp/'q')],
                       cwd=HERE/'probe', check=True)
        ext = ['--extern', 'hl_qtys=%s' % (tmp/'q/libhl_qtys.rlib')]
        for n in ('indexmap', 'node115_base', 'node115_assets', 'node115_fees'):
            libs = glob.glob(str(deps/('lib%s-*.rlib' % n)))
            assert len(libs) == 1, libs
            ext += ['--extern', '%s=%s' % (n, libs[0])]
        node = node_bytes(LO, HI-LO)
        b = norm(node, LO)
        print('node %x..%x %d B, %d insns, %d GOT calls' % (LO, HI, HI-LO, len(b), sum(1 for l in b if l.startswith('call qword ptr [RIP'))))
        alert_sites()
        print('node split loop and credits, 0x3c1b121..0x3c1b31a:')
        for i in CS.disasm(node_bytes(0x3c1b121, 0x3c1b31a-0x3c1b121), 0x3c1b121):
            m = re.search(r'\[rip ([+-]) (0x[0-9a-f]+)\]', i.op_str)
            note = ''
            if m and i.mnemonic in ('movsd', 'movapd', 'subpd', 'punpckldq'):
                va = i.address+i.size+int(m.group(2), 16)*(1 if m.group(1) == '+' else -1)
                note = '   ; [%x] = %r' % (va, struct.unpack('<d', node_bytes(va, 8))[0])
            print('    %x  %s %s%s' % (i.address, i.mnemonic, i.op_str, note))
        for name in names:
            out = tmp/name
            out.mkdir()
            (out/'lib.rs').write_text((CRATE/'src/lib.rs').read_text(encoding="utf-8")+'pub mod distribution;\n', encoding="utf-8")
            shutil.copy(HERE/'probe/variants'/(name+'.rs'), out/'distribution.rs')
            subprocess.run(flags+ext+['--crate-name', 'ledger', '--crate-type', 'rlib', '--emit=obj', str(out/'lib.rs'), '--out-dir', str(out)],
                           check=True, stderr=subprocess.DEVNULL)
            code, mask = distribute(out/'ledger.o')
            n = min(len(code), len(node))
            diff = [i for i in range(n) if i not in mask and code[i] != node[i]] + list(range(n, max(len(code), len(node))))
            a = norm(code, 0)
            lines = [l for l in difflib.unified_diff(a, b, 'probe', 'node', n=0, lineterm='') if l[:1] in '+-' and l[:3] not in ('+++', '---')]
            got = sum(1 for l in a if l.startswith('call qword ptr [RIP'))
            print('  %-10s probe %4d B, %d differing bytes outside relocations, %d/%d insns, %d GOT calls, %d diff lines'
                  % (name, len(code), len(diff), len(a), len(b), got, len(lines)))
    finally:
        shutil.rmtree(tmp)


if __name__ == '__main__':
    main(sys.argv[1:] or sorted(p.stem for p in (HERE/'probe/variants').glob('*.rs')))
