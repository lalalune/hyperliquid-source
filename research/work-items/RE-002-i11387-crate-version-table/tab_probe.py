#!/usr/bin/env python3
"""RE-002 #11387: which column rustc 1.95.0 puts in a panic Location on a tab-indented line.

MIT. Builds and runs a two-crate program of its own; nothing of #115 is executed.
The library is indented with two tabs. `expect` starts at character column 5 and,
with tabs four wide, at display column 11.
"""
from pathlib import Path
import subprocess
import tempfile

LIB = '''pub fn own(v: Option<u8>) -> u8 {
\t\tv.expect("own")
}
pub fn generic<T>(v: Option<T>) -> T {
\t\tv.expect("generic")
}
'''
MAIN = '''fn main() {
    std::panic::set_hook(Box::new(|info| {
        let l = info.location().unwrap();
        println!("{}:{}:{}", l.file(), l.line(), l.column());
    }));
    let _ = std::panic::catch_unwind(|| dep::own(std::hint::black_box(None)));
    let _ = std::panic::catch_unwind(|| dep::generic::<u8>(std::hint::black_box(None)));
}
'''
EXPECTED = ['dep.rs:2:11', 'dep.rs:5:5']


def main():
    rustc = ['rustc', '+1.95.0']
    print(subprocess.run([*rustc, '-V'], check=True, capture_output=True, text=True).stdout.strip())
    for level in '03':
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, 'dep.rs').write_text(LIB, encoding="utf-8")
            Path(tmp, 'main.rs').write_text(MAIN, encoding="utf-8")
            flags = [*rustc, f'-Copt-level={level}']
            subprocess.run([*flags, '--crate-type=rlib', 'dep.rs'], cwd=tmp, check=True)
            subprocess.run([*flags, '--extern', 'dep=libdep.rlib', 'main.rs'], cwd=tmp, check=True)
            got = subprocess.run([str(Path(tmp, 'main'))], check=True, capture_output=True, text=True).stdout.split()
        print(f'opt-level {level}: own body {got[0]}, instantiated downstream {got[1]}')
        if got != EXPECTED:
            raise SystemExit(f'expected {EXPECTED}')
    print('PASS')


if __name__ == '__main__':
    main()
