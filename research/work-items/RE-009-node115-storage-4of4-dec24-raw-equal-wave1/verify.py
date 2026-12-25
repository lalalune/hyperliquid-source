#!/usr/bin/env python3
"""Blind relocation placement of storage windows of node #115: verify.py [--self-test] [--rebuild] [--write]"""
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-4of4-dec24-raw-equal-wave1'))
import raw_equal  # noqa: E402

spec = importlib.util.spec_from_file_location(
    'storage_unwind_closure', HERE.parent / 'RE-009-node115-storage-unwind-closure-dec24/verify.py')
unwind = importlib.util.module_from_spec(spec)
spec.loader.exec_module(unwind)
# window -> (harness, unit of the linked program, literal the function names)
WINDOWS = {0x232ae70: ('archive-index-clone', None, None)}
HARNESSES = {'archive-index-clone': (unwind.HARNESSES['archive-index-clone'], 'archive_index_clone')}

if __name__ == '__main__':
    sys.exit(raw_equal.main(HERE, 'verify', 'storage', WINDOWS, HARNESSES))
