"""Offline replay: recompile every candidate; accept no cached-body substitution."""
from pathlib import Path
import subprocess
import sys


def test_rebuilt_candidate_and_controls():
    p = Path(__file__).with_name('verify.py')
    subprocess.run([sys.executable, str(p), '--rebuild'], check=True, capture_output=True, text=True)
