"""Seven further copies of the net_utils channel sender drop (one-pointer item).

Usage: python3 -B check.py [--write]
RE-012-node115-channel-forwarder-workers matched 0x2dd8a20 (record 4) from a
build of committed source and listed seven FDEs with the same code. This script
compares that build's bytes and relocation mask with each copy. It requires every
call target and every rip-relative referent of each copy to equal those of 0x2dd8a20
exactly, and the LSDA call-site table of each copy to equal that of 0x2dd8a20.
"""
import hashlib, importlib.util, json, re, struct, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress as bp

spec = importlib.util.spec_from_file_location(
    'rw_check', ROOT / 'research/work-items/RE-012-node115-rw-tracking-ctor/check.py')
elf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(elf)

CANON = ROOT / 'research/work-items/RE-012-node115-channel-forwarder-workers'
CANON_START, SIZE, RECORD = 0x2dd8a20, 270, 4
COPIES = [0x1c54130, 0x22fa5f0, 0x2428dc0, 0x24aa600, 0x26a8640, 0x2775670, 0x2a94a40]


def operands(node, secs, start):
    """Every rel32 call/jump leaving the function and every rip-relative referent, in order."""
    out = subprocess.run(['objdump', '-d', '--no-show-raw-insn', '--start-address=%d' % start,
                          '--stop-address=%d' % (start + SIZE), str(elf.NODE)],
                         capture_output=True, text=True, check=True).stdout
    refs = []
    for line in out.splitlines():
        m = re.search(r'# ([0-9a-f]+)', line)
        if m:
            refs.append(('rip', int(m.group(1), 16)))
            continue
        m = re.match(r'^ *[0-9a-f]+:\t(call|jmp|j[a-z]+) +([0-9a-f]+)', line)
        if m and not start <= int(m.group(2), 16) < start + SIZE:
            refs.append(('branch', int(m.group(2), 16)))
    return refs


def main():
    node = elf.NODE.read_bytes()
    assert hashlib.sha256(node).hexdigest() == elf.SHA256
    secs = elf.sections(node)
    rec = json.loads((CANON / 'records.json').read_text(encoding="utf-8"))['records'][RECORD]
    assert rec['start'] == CANON_START and rec['bytes'] == SIZE
    assert sorted(int(a, 16) for a in rec["equal_fdes"]) == sorted(COPIES + [CANON_START])
    code = (CANON / 'rebuilt.bin').read_bytes()[rec['source_offset']:rec['source_offset'] + SIZE]
    assert hashlib.sha256(code).hexdigest() == rec['source_body_sha256']
    canon_refs = operands(node, secs, CANON_START)
    canon_sites = elf.call_sites(node, secs, CANON_START)
    records = []
    for start in COPIES:
        native = elf.read_va(node, secs, start, SIZE)
        refs = operands(node, secs, start)
        sites = elf.call_sites(node, secs, start)
        records.append(dict(start=start, end=start + SIZE, canonical_start=CANON_START,
                            source_offset=rec['source_offset'], source_size=SIZE,
                            source_body_sha256=rec['source_body_sha256'],
                            target_body_sha256=hashlib.sha256(native).hexdigest(),
                            relocations=rec['relocations'],
                            referents=[[k, hex(v)] for k, v in refs],
                            referents_equal_canonical=refs == canon_refs,
                            call_sites=sites, call_sites_equal_canonical=sites == canon_sites,
                            comparison=bp.compare(code, native, rec['relocations'])))
    text = json.dumps(dict(target_sha256=elf.SHA256, canonical_referents=[[k, hex(v)] for k, v in canon_refs],
                           records=records), indent=1) + '\n'
    if '--write' in sys.argv:
        (HERE / 'records.json').write_text(text, encoding="utf-8")
    else:
        assert (HERE / 'records.json').read_text(encoding="utf-8") == text, 'records.json differs'
    for r in records:
        c = r['comparison']
        print(json.dumps(dict(start=hex(r['start']), bytes=c['bytes'], raw_equal_bytes=c['raw_equal_bytes'],
                              relocation_qualified=c['relocation_qualified'],
                              referents_equal_canonical=r['referents_equal_canonical'],
                              call_sites_equal_canonical=r['call_sites_equal_canonical'])))


if __name__ == '__main__':
    main()
