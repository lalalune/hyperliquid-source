#!/usr/bin/env python3
"""Describe every relocation field of the rebuilt bodies, with the reader-links extractor.

The extractor finds each frozen window's body among the objects under <root>/<packet>/ (the build directory is named
after the packet in the window's evidence path) and writes symbols.json and the trimmed previous.json here.
It never opens the target."""
import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
SPEC = importlib.util.spec_from_file_location(
    'reader_links_extract', ROOT / 'research/work-items/RE-010-i3919-exchange-reader-links/extract.py')
BASE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BASE)
BASE.HERE = HERE

if __name__ == '__main__':
    BASE.main(sys.argv[1])
