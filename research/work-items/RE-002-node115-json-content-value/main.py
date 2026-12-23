"""main.py DRIVER,DRIVER,... : main.rs that takes the address of each named driver function."""
from pathlib import Path
import sys

harness = Path(__file__).resolve().parent / 'harness'
names = sys.argv[1].split(',')
sys.stdout.write((harness / 'head.rs').read_text() + 'fn main(){' + ''.join(f'bb({n} as *const ());' for n in names) + '}\n'
                 + ''.join((harness / 'roots' / f'{n}.rs').read_text() for n in names))
