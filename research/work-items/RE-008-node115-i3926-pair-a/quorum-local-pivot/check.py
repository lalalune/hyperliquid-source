# SPDX-License-Identifier: MIT
"""Compare the local and cross-unit recursive pivot in the same Rust quorum build."""
import contextlib
import io
from pathlib import Path
import runpy
import subprocess

p = Path(__file__).parent.parent / 'quorum-drift-cycle'
with contextlib.redirect_stdout(io.StringIO()) as log:
    old = runpy.run_path(str(p / 'check.py'))
assert log.getvalue() == (p / 'trace.log').read_text(encoding="utf-8")
wide, g, refs, read = (old[k] for k in ('wide', 'g', 'refs', 'read'))
print('RE-008 #3926 Linux x86-64', wide['ctx']['digest'])
pivot = wide['edge'](old['quick'], 0x112, 'median3_rec')
obj, sec = wide['resolve'](pivot)
before = sec.data()
assert len(before) == 224 and before[71:75].hex() == '4c890424'
assert before[97:101] == before[127:131] == bytes.fromhex('4c8b0424')
assert list(refs(obj, sec.name)) == [
    (i, 4, pivot, -4) for i in (76, 102, 132)
] + [(i, 9, 'memcmp', -4) for i in (142, 193)]
print('external pivot', before.hex())
archives = [g['w'] / run / 'four/libvote.a' for run in 'ab']
wide['objects'].clear()
for ar in archives:
    names = subprocess.check_output(['ar', 't', ar], text=True).splitlines()
    members = [n for n in names if n.startswith('libvote.libbase.base.')]
    assert len(members) == 4
    if ar == archives[0]:
        first = members
    assert members == first
for member in first:
    a, b = [subprocess.check_output(['ar', 'p', ar, member]) for ar in archives]
    assert a == b
    print('both', member, g['sha'](a))
    wide['objects'].append(wide['ELFFile'](io.BytesIO(a)))

quick = wide['resolve'](old['quick_name'])
median = wide['resolve'](pivot)
assert median[0] is quick[0]
assert wide['edge'](quick, 0x10a, 'median3_rec') == median[1].name
wide['call'](0x4e776f9, 0x4e65cd0)
for i in (62, 84, 110):
    wide['call'](0x4e65cd0+i, 0x4e65cd0)
wide['compare'](median, 0x4e65cd0, 203, [(i, 9, 'memcmp', 0x64dfb50) for i in (121, 172)])

fields = [(i-8 if i in (0x112, 0x16a) else i, k, n, dst)
          for i, k, n, dst in sorted(old['fields'])]
for i, k, n, add in refs(quick[0], quick[1].name):
    if k != 2:
        continue
    if i == 0x58e:
        assert quick[0].get_section_by_name(n).data() == read(0x91885c, 9) == b'mid > len'
        continue
    record = quick[0].get_section_by_name(n).data()
    (ptr,) = refs(quick[0], n)
    assert ptr == (0, 1, ".rodata.str1.1", 80)
    path = quick[0].get_section_by_name(ptr[2]).data()[80:176]
    assert int.from_bytes(record[8:16], "little") == len(path)-1 == 95
    print("pool", ptr)
    loc = {0x595: 0x649db48, 0x5a7: 0x649db60}[i]
    assert record == read(loc, 24) and path == read(0x440d59, len(path))
    print('panic', hex(loc), record.hex(), path)
assert wide['edge'](quick, 0x55e, 'drift4sort') == old['drift_name']
assert old['indirect'](quick, 0x348, 'quicksort') == old['quick_name']
wide['compare'](quick, 0x4e775f0, 1463, fields)

drift = wide['resolve'](old['drift_name'])
assert drift[1].data() == old['drift'][1].data()
assert list(refs(drift[0], drift[1].name)) == list(refs(old['drift'][0], old['drift'][1].name))
cells = {old['quick_name']: 0x64eb418, 'memcmp': 0x64dfb50, 'memcpy': 0x64df508}
wide['compare'](drift, 0x4f67a40, 1763,
                [(i, 9, n, cells[n]) for i, k, n, a in refs(drift[0], drift[1].name)])
