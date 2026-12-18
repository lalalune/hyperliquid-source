"""Rebuild data and exercise three semantic mutants plus three corrupt inputs."""
import subprocess
import sys
from pathlib import Path

def test_target_bound_alphabet():
    subprocess.run([sys.executable,str(Path(__file__).with_name('verify.py')),'--rebuild'],check=True)
