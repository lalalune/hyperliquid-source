"""RE-008: follow the selected signer sort through scratch allocation."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "signer-sort-dispatch"))
from check import (body, cmp_slot, compare, copy_slot, drift, got, main, quick,
                   resume, root, short)

got(0x64df480, 0x6355830)
got(0x64df498, 0x141e264)
error = ("handle_error", 0x64df498)
free = ("_rjem_sdallocx", 0x64df4a0)
compare(root, 0x3bcb9a0, [
    ("SpecFromIter", 0x3dbfff0), ("dedup_by", 0x3d99000),
    ("BTreeMap", 0x388de40), ("shrink_to", 0x4563680),
    (short[1], 0x436ca80), (main[1], 0x64e92c8), free, resume])
compare(main, 0x36f4e20, [
    error, ("_rjem_malloc", 0x64df480), (drift[1], 0x3e8e7a0),
    free, error, resume, free, resume])
q = quick[1], 0x64ea318
compare(drift, 0x3e8e7a0, [
    q, cmp_slot, cmp_slot, cmp_slot, copy_slot, q, q, copy_slot, cmp_slot, cmp_slot, q])
wrapper = body(0x36f4e20)
for i, slot in [(0x7f, 0x64df480), (0xc1, 0x64df4a0), (0x106, 0x64df4a0)]:
    assert wrapper[i:i+2] == b"\xff\x15"
    assert 0x36f4e20 + i + 6 + int.from_bytes(wrapper[i+2:i+6], "little", signed=True) == slot
    print("allocation edge", hex(0x36f4e20+i), hex(slot))
