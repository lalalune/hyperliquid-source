"""Retain the ET_REL files of the existing file_n_lines ThinLTO probe. No program runs."""
from contextlib import nullcontext
import argparse
import importlib.util
import os
from pathlib import Path
import subprocess
from types import SimpleNamespace

ap=argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
ap.add_argument('out', type=Path)
ap.add_argument('--control', choices=['neg_cold_message','neg_return','neg_split','neg_inline_new'])
args=ap.parse_args()
out=args.out.resolve()
out.mkdir(parents=True)
os.environ.update(CARGO_HOME=str(out/'empty-home'), CARGO_NET_OFFLINE='true', CARGO_BUILD_JOBS='1',
                  RUSTUP_TOOLCHAIN='1.95.0', RAYON_NUM_THREADS='1', PYTHONDONTWRITEBYTECODE='1')
(out/'empty-home').mkdir()
subprocess.run(['rustc','+1.95.0','-vV'], check=True)
wi=Path('research/work-items')
p=wi/'RE-009-i3910-storage-dec24-file-line-count/verify.py'
spec=importlib.util.spec_from_file_location('line_count',p)
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
module.v.tempfile=SimpleNamespace(TemporaryDirectory=lambda: nullcontext(str(out)))
module.v.build([args.control] if args.control else [])
print('retained',len(list(out.glob('*.o'))),'objects',args.control or 'primary')
