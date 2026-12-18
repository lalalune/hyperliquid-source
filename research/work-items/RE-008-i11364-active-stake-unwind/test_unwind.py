"""Rebuild metadata and exercise the existing projection boundary tests."""
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def test_fresh_unwind_records():
    subprocess.run([sys.executable, str(HERE / 'verify.py'), '--rebuild'], check=True)


def test_projection_boundaries():
    subprocess.run([sys.executable, '-m', 'pytest', '-q',
                    str(HERE.parent / 'RE-008-i3928-current-stakes-115/test_projection.py'),
                    str(HERE.parent / 'RE-008-i3928-active-signer-filter-115/test_filter.py')], check=True)
