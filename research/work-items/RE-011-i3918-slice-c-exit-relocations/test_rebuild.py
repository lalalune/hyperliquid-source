"""Rebuild real compiler output and exercise target/semantic corruption controls."""
import subprocess
import sys
from pathlib import Path

def test_rebuild():
    p=Path(__file__).with_name('verify.py')
    subprocess.run([sys.executable,str(p),'--rebuild'],check=True)
