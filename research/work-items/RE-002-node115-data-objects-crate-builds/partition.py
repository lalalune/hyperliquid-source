#!/usr/bin/env python3
"""partition.py OUT: the 21 builds of RE-002-hyper-partition-search, with the objects kept in OUT/o/<number> instead of deleted."""
import importlib.util
import json
from pathlib import Path
import shutil
import sys

path = Path(__file__).resolve().parents[1] / 'RE-002-hyper-partition-search/packet.py'
spec = importlib.util.spec_from_file_location('partition_search', path)
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)
out = Path(sys.argv[1]).resolve()
(out / 'o').mkdir()


class Keep:
    copytree, copy, which = shutil.copytree, shutil.copy, shutil.which

    @staticmethod
    def rmtree(source):
        target = out / 'o' / str(len(list(sorted((out / 'o').iterdir()))))
        target.mkdir()
        for name in sorted(source.glob('driver.*rcgu.o')):
            name.rename(target / name.name)
        shutil.rmtree(source)


packet.shutil = Keep
packet.rebuild(packet.S.Image(packet.S.NODE.read_bytes()), json.loads((packet.HERE / 'plan.json').read_text()), out / 'build')
