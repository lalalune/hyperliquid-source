#!/usr/bin/env python3
"""Check every data record of this packet against node #115, with the checks of RE-002-node115-data-objects-rerun/verify.py.

No build is needed; the node is only read. See that file for what is checked and which changed inputs are refused.
"""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('rerun_verify', HERE.parent / 'RE-002-node115-data-objects-rerun/verify.py')
checks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checks)
checks.HERE = HERE
check, controls, Node = checks.check, checks.controls, checks.Node

if __name__ == '__main__':
    checks.main()
