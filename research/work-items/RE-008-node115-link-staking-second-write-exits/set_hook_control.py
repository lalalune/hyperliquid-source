#!/usr/bin/env python3
"""Control for the set_hook message test: does Rust 1.95.0 embed the message only when a hook API is linked?

Compiles three independently written programs with the pinned toolchain into a
scratch directory and reports whether each output contains the message bytes.
It does not read or run the captured node.
"""
import argparse
import subprocess
import tempfile
from pathlib import Path

MESSAGE = b'cannot modify the panic hook from a panicking thread'
PROGRAMS = {
    'set_hook': 'fn main() { std::panic::set_hook(Box::new(|_| {})); let v: Vec<u8> = std::env::args().map(|a| a.len() as u8).collect(); std::process::exit(v.len() as i32); }\n',
    'take_hook': 'fn main() { let h = std::panic::take_hook(); drop(h); let v: Vec<u8> = std::env::args().map(|a| a.len() as u8).collect(); std::process::exit(v.len() as i32); }\n',
    'no_hook': 'fn main() { let v: Vec<u8> = std::env::args().map(|a| a.len() as u8).collect(); if v.len() > 3 { panic!("x") } std::process::exit(v.len() as i32); }\n',
}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--rustc', default='rustc')
    ap.add_argument('--toolchain', default='+1.95.0')
    args = ap.parse_args()
    version = subprocess.run([args.rustc, args.toolchain, '--version'], check=True, capture_output=True, text=True).stdout.strip()
    print(version)
    with tempfile.TemporaryDirectory() as tmp:
        for name, src in PROGRAMS.items():
            for opt in ('-Copt-level=3', '-Copt-level=3 -Clto=fat'):
                s = Path(tmp) / f'{name}.rs'
                s.write_text(src)
                out = Path(tmp) / f'{name}.bin'
                subprocess.run([args.rustc, args.toolchain, '--edition=2021', *opt.split(), '-o', str(out), str(s)],
                               check=True, capture_output=True)
                present = MESSAGE in out.read_bytes()
                print(f'{name}\t{opt}\tmessage_present={present}')


if __name__ == '__main__':
    main()
