"""Vary ThinLTO imports only in the final link. Never run the drivers."""
from pathlib import Path
import runpy

dirs = runpy.run_path(str(Path(__file__).resolve().parents[1]/'directory/build.py'))
drop = dirs['drop']

if __name__ == '__main__':
    net = drop['unified']['seconds']['single_unit']()
    for label, limit, factor in [('a', 140, 0.6), ('b', 140, 0.6), ('low', 120, 0.6),
                                 ('shallow', 140, 0.5), ('deep', 140, 0.7)]:
        flags = [f'-Cllvm-args=-import-instr-limit={limit}',
                 f'-Cllvm-args=-import-instr-evolution-factor={factor}']
        drop['build']('report-env-'+label, net, prepare_dirs=dirs['retained'], driver_flags=flags)
