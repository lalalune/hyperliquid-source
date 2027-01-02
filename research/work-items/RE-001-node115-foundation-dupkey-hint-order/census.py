#!/usr/bin/env python3
"""Compare the selected functions of the patched harness with node #115.

Selection, controls, registration and the thread-local check are those of
RE-005-node115-serialization-keyed-map-visitors/census.py; only the packet, the registry shard and the object names differ.

census.py --write OUT      select the rows of windows.tsv from fresh objects, write bodies.bin and census.json
census.py --verify [OUT]   recheck the saved bodies (and, with OUT, that fresh objects still give them)
census.py --register       write this packet's registry shard
"""
import importlib.util, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('keyed_census', HERE.parent / 'RE-005-node115-serialization-keyed-map-visitors/census.py')
k = importlib.util.module_from_spec(spec)
spec.loader.exec_module(k)
u = k.u
u.HERE, u.SHARD, u.PREFIX = HERE, 'research/byte-windows/foundation-dupkey-hint-order.json', 'node115-foundation-dupkey-hint-'
u.base.objects = lambda out, crate: sorted(Path(out).glob(f'{crate}*.{crate}*.rcgu.o.rcgu.o'))

def main(argv):
    modes = {'--write': u.write, '--verify': u.verify, '--register': u.register}
    if not argv or argv[0] not in modes:
        raise SystemExit('usage: census.py --write OUT | --verify [OUT] | --register')
    modes[argv[0]](*argv[1:])


if __name__ == '__main__':
    main(sys.argv[1:])
