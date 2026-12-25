"""Replay the previous directory mapping and isolate the three mismatches."""
from replay import entry, fields, location, root, target_data
from pathlib import Path
import tempfile


def compare(elf):
    target, fdes = target_data()
    parent = entry.analyse(elf, target, fdes)
    start = parent["helpers"]["0x3ee6e80"]["compiled_start"]
    failed = []
    for off, kind, _, _, addr, _ in fields(elf, start, 300):
        if kind != 2:
            continue
        dest = entry.dest(target.read(0x3ee6e80, 300), 0x3ee6e80, off)
        left, right = location(elf, addr), location(target, dest)
        assert left[1:] == right[1:]
        if left != right:
            failed.append(off)
            assert left[0].replace(b"/hashbrown/", b"/hashbrown-0.15.2/") == right[0]
        print(off, left, right)
    assert failed == [226, 261, 290]


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=root/"work") as tmp:
        compare(entry.build(Path(tmp)))
