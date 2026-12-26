#!/usr/bin/env python3
"""build.py OUT: build the harness of every packet in steps.tsv with that packet's own verify.py and leave the objects in OUT/PACKET.

Needs rustc 1.95.0 with the x86_64-unknown-linux-gnu standard library; offline. Nothing is linked or run."""
import importlib.util
import os
from pathlib import Path
import shutil
import sys

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'research/byte-windows.json').is_file())


def main(out):
    out = Path(out).resolve()
    packets = {}
    for line in (HERE / 'steps.tsv').read_text().splitlines()[1:]:
        _, packet, build = line.split('\t')
        packets.setdefault(packet, set()).add(build)
    for packet, builds in sorted(packets.items()):
        os.environ.pop('HLM_CLEAN', None)
        spec = importlib.util.spec_from_file_location('packet', ROOT / 'research/work-items' / packet / 'verify.py')
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        for build in sorted(builds):
            target = out / 'target'
            tool.rebuild(build, target)
            case = out / packet.replace('RE-010-node115-', '') / build
            case.mkdir(parents=True, exist_ok=True)
            for stale in case.glob('*.rcgu.o'):
                stale.unlink()  # objects of an earlier build must not be read as this build's
            objects = sorted((target / packet / build / 'objects').glob('*.rcgu.o'))
            if not objects:
                raise SystemExit('%s %s: the build left no objects' % (packet, build))
            for o in objects:
                shutil.copy(o, case)
            print(packet, build, len(objects), 'objects')


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main(sys.argv[1])
