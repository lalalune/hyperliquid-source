"""Compile three counterexamples and compare the complete unplaced scan sections."""
import io
import json
import subprocess
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile
from census import DIGEST, FLAGS, HERE, ROOT, check, sha


def scan(source):
    # Altered layouts can also change the tree step's length and relocations.
    # Read only the full conflict section, without assumptions about that helper.
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        Path(tmp, 'probe.rs').write_text(source)
        subprocess.run(FLAGS, cwd=tmp, check=True)
        bodies = []
        for path in sorted(Path(tmp).glob('lib.probe.*.rcgu.o')):
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            section = obj.get_section_by_name('.text.conflict')
            if section is not None:
                bodies.append(section.data())
        body, = bodies
        return body


if __name__ == '__main__':
    doc = json.loads((HERE / 'census.json').read_text())
    source = (HERE / 'probe.rs').read_text()
    check(doc['target'] == DIGEST and sha(source.encode()) == doc['source'], 'inputs')
    raw = bytes.fromhex(doc['records'][0]['raw'])
    check(scan(source) == raw, 'positive control')
    reloc = {i for at, *_ in doc['records'][0]['fields'] for i in range(at, at + 4)}
    for label, old, new in [
        ('require self', 'owner != actor', 'owner == actor'),
        ('inspect key', '|(_, entry)| entry.owner', '|(key, _)| *key'),
        ('owner at +16', 'sequence: u64,', 'sequence: [u64; 2],'),
    ]:
        check(source.count(old) == 1, label)
        bad = scan(source.replace(old, new))
        check(len(bad) != len(raw) or any(a != b and i not in reloc
              for i, (a, b) in enumerate(zip(raw, bad))), label)
        print('REJECT', label, len(bad), sha(bad))
