"""Offline reachability experiment over fresh Linux Cargo archives, no execution."""
from collections import Counter
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile
from audit import TARGET, LOCK, check, digest

TRIPLE = 'x86_64-unknown-linux-gnu'
# Select exported roots by exact Rust name apart from Cargo's crate hash.
ROOTS = {
    'listener': ('mio', r'_ZN3mio3net3tcp8listener11TcpListener4bind17h[0-9a-f]{16}E', set()),
    'driver': ('tokio', r'_ZN5tokio7runtime2io6driver6Driver3new17h[0-9a-f]{16}E',
               {'epoll_create1', 'eventfd'}),
    'spawn': ('std', r'_RNvMsk_NtCsjrHSEGnQ3l9_3std7processNtB5_7Command5spawn',
              {'pidfd_spawnp', 'posix_spawn_file_actions_addchdir_np', 'posix_spawnp',
               'pidfd_getpid', 'pipe2'}),
    'copy': ('std', r'_RNvNtNtCsjrHSEGnQ3l9_3std3sys2fs4copy', {'splice', 'copy_file_range'}),
}


def output(*cmd):
    return subprocess.check_output(cmd, text=True).strip()


def expected(rows):
    # The eleven selected libc slots and their fully decoded #115 uses.
    baseline = Counter()
    check('fresh-target ' + TARGET + ' ' in rows, 'target digest')
    check('hl-node-lock ' + LOCK in rows, 'lock digest')
    for line in rows.splitlines():
        parts = line.split()
        if parts[0] == 'slot':
            key = parts[2:9]
        elif parts[0] == 'ref' and key[0] == 'libc.so.6':
            name, binding, rel = key[2], key[3], key[5]
            # cmp RIP-disp32,imm8 has one extra byte after disp32.
            addend = -5 if parts[-1] == 'cmp' else -4
            baseline[name, binding, {'6': 9, '7': 4}[rel], addend] += 1
    check(sum(baseline.values()) == 38, 'libc field count')
    return baseline


def selected_relocations(path, selected):
    found = Counter()
    with path.open('rb') as f:
        elf = ELFFile(f)
        check(elf['e_type'] == 'ET_REL' and elf['e_machine'] == 'EM_X86_64', 'object')
        symbols = elf.get_section_by_name('.symtab')
        for sec in elf.iter_sections():
            if not sec.name.startswith('.rela.text'):
                continue
            for ref in sec.iter_relocations():
                sym = symbols.get_symbol(ref['r_info_sym'])
                if sym.name not in selected:
                    continue
                check(sym['st_shndx'] == 'SHN_UNDEF', 'expected external symbol')
                key = (sym.name, sym['st_info']['bind'], ref['r_info_type'], ref['r_addend'])
                print(' field', sec.name, hex(ref['r_offset']), *key)
                found[key] += 1
    return found


def main():
    directory = Path(sys.argv[1])
    baseline = expected(Path(sys.argv[2]).read_text())
    check(digest(Path('src/hl-node/Cargo.lock').read_bytes()) == LOCK, 'changed lock')
    print('target', TARGET, 'lock', LOCK)
    rustc = ['rustc', '+1.95.0']
    host = output(*rustc, '-vV').split('host: ')[1].splitlines()[0]
    lld = Path(output(*rustc, '--print', 'sysroot')) / 'lib/rustlib' / host / 'bin/rust-lld'
    std = Path(output(*rustc, '--target', TRIPLE, '--print', 'target-libdir'))
    print(output(*rustc, '-V'))
    print(output(lld, '-flavor', 'gnu', '--version'))
    archives = {}
    symbols = {}
    for crate in ('tokio', 'mio', 'std'):
        search = std if crate == 'std' else directory / TRIPLE / 'release/deps'
        archive, = search.glob(f'lib{crate}-*.rlib')
        archives[crate] = archive
        print('archive', archive.name, digest(archive.read_bytes()))
        proc = subprocess.run(['nm', '-g', '--defined-only', archive], capture_output=True,
                              text=True, check=True)
        check(all('lib.rmeta: no symbols' in s for s in proc.stderr.splitlines()), 'nm errors')
        symbols[crate] = [s.split()[-1] for s in proc.stdout.splitlines() if ' T ' in s]
    matched = Counter()
    with tempfile.TemporaryDirectory(dir=directory) as out:
        path = Path(out) / 'selected.o'
        for label, (crate, pattern, selected) in ROOTS.items():
            root, = [s for s in symbols[crate] if re.fullmatch(pattern, s)]
            print('root', label, root)
            subprocess.run([lld, '-flavor', 'gnu', '-m', 'elf_x86_64', '-r', '--gc-sections',
                            '-u', root, '-o', path, *archives.values()], check=True)
            actual = selected_relocations(path, {k[0] for k in baseline})
            check(actual == Counter({k: v for k, v in baseline.items() if k[0] in selected}),
                  'root selection mismatch')
            print(' fields', sum(actual.values()), 'symbols', len({k[0] for k in actual}))
            matched.update(actual)
    print('matched', sum(matched.values()), 'of', sum(baseline.values()),
          'source field signatures', len({k[0] for k in matched}), 'of 11 symbols')
    print('unexplained by three archives', sorted((baseline - matched).items()))


if __name__ == '__main__':
    main()
