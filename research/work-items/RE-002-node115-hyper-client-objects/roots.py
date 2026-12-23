"""roots.py PROBE ROOT,ROOT,... : main.rs that takes the address of the chosen driver functions."""
from pathlib import Path
import sys

harness = Path(__file__).resolve().parent / 'harness' / sys.argv[1]
calls = items = ''
for name in sys.argv[2].split(','):
    head, body = (harness / 'roots' / f'{name}.rs').read_text().split('\n', 1)
    calls += '    ' + head.split('//main:', 1)[1].strip() + '\n'
    items += body + '\n'
sys.stdout.write((harness / 'base.rs').read_text() + 'fn main() {\n' + calls + '}\n' + items)
