#!/usr/bin/env python3
"""RE-002 #11364 elf-layout-data w3: .eh_frame_hdr search-table entries of this packet's FDEs.

MIT. The method is RE-002-i11364-elf-layout-data-w2-eh-frame-hdr/register.py, run unchanged with
this packet's records.tsv as its only input and its own shards, so the w2 shard is not rewritten.
An entry is (initial_location - H, fde_address - H) for an FDE that lies inside a registered
raw-equal .eh_frame window, with initial_location decoded from that window's source bytes and
equal to the start of a registered .text window. The 8 bytes must equal the node's slot that names
the FDE.

Each wave has its own folder and shard, so a later wave adds lines and never moves published ones:
wave 1 hdr/ and elf-layout-data-w3-eh-frame-hdr.json, wave N hdr-wN/ and
elf-layout-data-w3-eh-frame-hdr-wN.json. An import writes the last wave. Entries that an earlier
wave registered are left out there as entries of another shard.

  hdr.py              import into the last wave
  hdr.py --check      verify every committed entry of every wave against the node again
  hdr.py --self-test  the w2 corruption controls on the entries of every wave
"""
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
WAVES = (1, 2, 3, 4, 5, 6, 7)


def load(wave):
    """The w2 register module, set up for one wave of this packet."""
    spec = importlib.util.spec_from_file_location(
        f'w2_register_{wave}', ROOT / 'research/work-items/RE-002-i11364-elf-layout-data-w2-eh-frame-hdr/register.py')
    w2 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(w2)
    folder = 'hdr' if wave == 1 else f'hdr-w{wave}'
    w2.HERE = HERE / folder
    w2.PACKET = f'research/work-items/{HERE.name}/{folder}'
    w2.SHARD = 'research/data-windows/elf-layout-data-w3-eh-frame-hdr{}.json'.format('' if wave == 1 else f'-w{wave}')
    w2.INPUTS = ('research/work-items/' + HERE.name,)
    build, prefix = w2.build, f'"id":"node115-elf-layout-w3-hdr-{"" if wave == 1 else f"w{wave}-"}'

    def renamed(*args):
        files, shard = build(*args)
        return files, shard.replace('"id":"node115-elf-layout-w2-hdr-', prefix)

    w2.build = renamed
    return w2


def main():
    args = sys.argv[1:]
    if args and args[0] in ('--check', '--self-test'):
        for wave in WAVES:
            print(f'wave {wave}:')
            load(wave).main()
        return
    w2 = load(WAVES[-1])
    w2.HERE.mkdir(exist_ok=True)
    w2.main()


if __name__ == '__main__':
    main()
