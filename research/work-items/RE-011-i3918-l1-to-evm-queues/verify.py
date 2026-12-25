#!/usr/bin/env python3
"""Derives states.tsv and cases.tsv again from the target and runs the byte-patch controls."""
import subprocess
import sys
from pathlib import Path

sys.exit(subprocess.call([sys.executable, "-B", str(Path(__file__).with_name("emulate.py")), "--self-test"]))
