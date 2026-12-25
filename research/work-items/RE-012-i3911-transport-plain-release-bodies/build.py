#!/usr/bin/env python3
"""build.py collect|again: compile the harnesses of the four packets below, unchanged and with their own build functions, and
read the eighteen functions of cases.json from the objects. "collect" writes compiled/*.json, "again" compares a further build.
Scratch space: $CARGO_TARGET_DIR. Nothing is linked or run."""
import importlib.util
import os
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PACKETS = {'polls': 'lz4-release', 'peer': 'peer-ip-serializer', 'greeting': 'greeting-decoder', 'channels': 'channel-constructors'}


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    how = sys.argv[1]
    assert how in ('collect', 'again')
    scratch = Path(os.environ['CARGO_TARGET_DIR'])
    verify = load('own_verify', HERE / 'verify.py')
    for name, packet in PACKETS.items():
        theirs = load(name, HERE.parent / f'RE-006-node115-transport-4of4-dec24-{packet}/verify.py')
        out, home = scratch / name, scratch / 'home'
        shutil.rmtree(out, ignore_errors=True)
        out.mkdir(parents=True)
        home.mkdir(exist_ok=True)
        folder, = getattr(theirs, name)(out, theirs.closure.environment(home))
        verify.collect(name, str(folder), again=how == 'again')
        shutil.rmtree(out)


if __name__ == '__main__':
    main()
