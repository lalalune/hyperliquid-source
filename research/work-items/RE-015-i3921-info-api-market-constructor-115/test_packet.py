import subprocess
import sys
from pathlib import Path

def test_rebuild_and_controls():
    subprocess.run([sys.executable,str(Path(__file__).with_name('verify.py')),'--rebuild','--self-test'],check=True)
