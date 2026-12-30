"""Committed evidence for RE-008-node115-foundation-rpc-invalid-tx-error-display (node 115, issue 3906). No binary execution."""
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-008-node115-foundation-rpc-invalid-tx-error-display'
REL = PACKET.relative_to(ROOT).as_posix()
SHARD = ROOT / 'research/byte-windows/foundation-rpc-invalid-tx-error-display.json'
START, END = 0x5bd8880, 0x5bd8e66


def sha(b):
    return hashlib.sha256(b).hexdigest()


def target_bytes():
    from elftools.elf.elffile import ELFFile
    path = ROOT / 'artifacts/node/115/hl-node'
    with open(path, 'rb') as f:
        elf = ELFFile(f)
        for seg in elf.iter_segments():
            if seg['p_type'] == 'PT_LOAD' and seg['p_vaddr'] <= START and END <= seg['p_vaddr'] + seg['p_filesz']:
                f.seek(seg['p_offset'] + START - seg['p_vaddr'])
                return f.read(END - START)
    raise AssertionError('no segment')


class RpcInvalidTxErrorDisplay(unittest.TestCase):
    def test_manifest(self):
        listed = dict(reversed(line.split('  ', 1)) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines())
        present = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual(set(listed), present - {'MANIFEST.sha256'})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-node115-foundation-rpc-invalid-tx-error-display/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bindings.py', 'build.sh', 'check.py', 'control.sh', 'offline.log', 'rebuilt.bin', 'records.json', 'revert/Cargo.toml', 'revert/src/lib.rs', 'src/lib.rs', 'src/main.rs'])
        for path, expected in listed.items():
            self.assertEqual(sha((PACKET / path).read_bytes()), expected, path)

    def test_window_equal_outside_fields(self):
        report = json.loads((PACKET / 'records.json').read_text())
        row, = report['records']
        code = (PACKET / 'rebuilt.bin').read_bytes()
        native = target_bytes()
        self.assertEqual(len(code), END - START)
        self.assertEqual(native.hex(), row['target_hex'])
        mask = {f['offset'] + i for f in row['relocations'] for i in range(4)}
        self.assertEqual(len(row['relocations']), 61)
        self.assertEqual([i for i in range(len(code)) if i not in mask and code[i] != native[i]], [])
        self.assertEqual(len(code) - len(mask), 1266)
        roles = [b['role'] for b in row['bindings']]
        self.assertEqual(roles.count('template') + roles.count('literal'), 37)
        self.assertEqual([b['target_slot'] for b in row['bindings'] if b['role'] == 'got-jmp'], [0x64ec268])
        table, = [b for b in row['bindings'] if b['role'] == 'jump-table']
        self.assertEqual(len(table['arms']), 38)
        self.assertEqual(row['component'], 'foundation')

    def test_registered_once(self):
        windows = json.loads(SHARD.read_text())['windows']
        self.assertEqual([(w['start'], w['end'], w['component']) for w in windows], [(START, END, 'foundation')])
        self.assertEqual(windows[0]['dependency'], 'vendored-crates')
        w, = windows
        self.assertEqual(w['source']['body_sha256'], sha((PACKET / 'rebuilt.bin').read_bytes()))
        self.assertEqual(w['target_body_sha256'], sha(target_bytes()))
        index = json.loads((ROOT / 'research/byte-windows.json').read_text())
        self.assertIn(SHARD.relative_to(ROOT).as_posix(), index['shards'])
        for name in ('rebuilt.bin', 'records.json'):
            self.assertEqual(index['evidence_sha256'][REL + '/' + name], sha((PACKET / name).read_bytes()))


if __name__ == '__main__':
    unittest.main()
