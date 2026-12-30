"""Second copy of the IpSemaphore compute-observer closure and its call_once shim.

Usage: python3 -B check.py [--write]
Profile::compute is inline(always), so its closure is generated once per user.
Node 0x5ab2500 (body) and 0x5a35410 (shim) repeat 0x4771660 and 0x476fee0. The
bytes are records 1 and 2 of RE-012-node115-ip-semaphore-constructor, which come
from a build of committed source with relocations from its object files. This
script compares those bytes and relocation masks with the second copy, and checks
that every relocation in both copies binds to the same referent.
The exceptions are the String Display pointer, whose two copies must be identical
bodies through one GOT slot, and the shim's body call, which must map body to body.
"""
import hashlib, importlib.util, json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress as bp

spec = importlib.util.spec_from_file_location(
    'rw_check', ROOT / 'research/work-items/RE-012-node115-rw-tracking-ctor/check.py')
elf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(elf)

CANON = ROOT / 'research/work-items/RE-012-node115-ip-semaphore-constructor'
# (record index in CANON/records.json, canonical start, twin start, size)
PAIRS = [(1, 0x4771660, 0x5ab2500, 239), (2, 0x476fee0, 0x5a35410, 99)]
DISPLAY = (0x476f480, 0x59dbfb0)


def display_twins(node, secs, slots, a, b):
    # Both are 20-byte bodies ending in jmp [rip+disp32] to one GOT slot.
    x, y = elf.read_va(node, secs, a, 20), elf.read_va(node, secs, b, 20)
    sa = int.from_bytes(x[16:20], 'little', signed=True) + a + 20
    sb = int.from_bytes(y[16:20], 'little', signed=True) + b + 20
    return x[:16] == y[:16] == bytes.fromhex('4889f0488b7708488b57104889c7ff25') and sa == sb and sa in slots


def main():
    node = elf.NODE.read_bytes()
    assert hashlib.sha256(node).hexdigest() == elf.SHA256
    secs = elf.sections(node)
    slots = elf.got_slots(node, secs)
    canon = json.loads((CANON / 'records.json').read_text(encoding="utf-8"))['records']
    blob = bytes.fromhex((CANON / 'rebuilt.hex').read_text(encoding="utf-8").strip())
    body_map = {PAIRS[0][1]: PAIRS[0][2]}
    records = []
    for index, cstart, tstart, size in PAIRS:
        rec = canon[index]
        assert rec['start'] == cstart and rec['source_size'] == size
        code = blob[rec['source_offset']:rec['source_offset'] + size]
        assert hashlib.sha256(code).hexdigest() == rec['source_body_sha256']
        native = elf.read_va(node, secs, tstart, size)
        comparison = bp.compare(code, native, rec['relocations'])
        referents, consistent = [], True
        for r in rec['relocations']:
            c = elf.referent(node, secs, slots, cstart, r['offset'], r['kind'])
            t = elf.referent(node, secs, slots, tstart, r['offset'], r['kind'])
            if c == t:
                how = 'equal'
            elif (c, t) == DISPLAY and display_twins(node, secs, slots, c, t):
                how = 'identical String Display copies through one GOT slot'
            elif body_map.get(c) == t:
                how = 'canonical body -> twin body'
            else:
                how, consistent = 'DIFFERENT', False
            referents.append(dict(offset=r['offset'], kind=r['kind'], canonical=hex(c) if isinstance(c, int) else c,
                                  twin=hex(t) if isinstance(t, int) else t, relation=how))
        sites_c, sites_t = elf.call_sites(node, secs, cstart), elf.call_sites(node, secs, tstart)
        records.append(dict(start=tstart, end=tstart + size, canonical_start=cstart,
                            source_path=str((CANON / 'rebuilt.hex').relative_to(ROOT)),
                            source_offset=rec['source_offset'], source_size=size,
                            source_body_sha256=rec['source_body_sha256'],
                            target_body_sha256=hashlib.sha256(native).hexdigest(),
                            relocations=rec['relocations'], referents=referents,
                            referents_consistent=consistent, call_sites=sites_t,
                            call_sites_equal_canonical=sites_c == sites_t, comparison=comparison))
    text = json.dumps(dict(target_sha256=elf.SHA256, records=records), indent=1) + '\n'
    if '--write' in sys.argv:
        (HERE / 'records.json').write_text(text, encoding="utf-8")
    else:
        assert (HERE / 'records.json').read_text(encoding="utf-8") == text, 'records.json differs'
    for r in records:
        c = r['comparison']
        print(json.dumps(dict(start=hex(r['start']), canonical=hex(r['canonical_start']), bytes=c['bytes'],
                              raw_equal_bytes=c['raw_equal_bytes'], relocation_bytes=c['relocation_bytes'],
                              relocation_qualified=c['relocation_qualified'],
                              referents_consistent=r['referents_consistent'],
                              call_sites_equal_canonical=r['call_sites_equal_canonical'])))


if __name__ == '__main__':
    main()
