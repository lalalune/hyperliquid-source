"""Probe sizes of newest_epoch across ThinLTO import limits (README, build devices)."""
import importlib.util, sys
from pathlib import Path
P = Path('research/work-items/RE-008-i3928-staking-newest-epoch-115')
spec = importlib.util.spec_from_file_location('v', P / 'verify.py'); v = importlib.util.module_from_spec(spec); spec.loader.exec_module(v)
probe, types = (P / 'probe.rs').read_text(), (P / 'base.rs').read_text()
for lim in (40, 50, 60, 70, 80, 90, 95, 96, 97, 98, 99, 100):
    code, rel = v.build(probe, types, [f'-Cllvm-args=-import-instr-limit={lim}'])
    print(f'import-instr-limit={lim}: {len(code)} bytes, {len(rel)} relocations')
