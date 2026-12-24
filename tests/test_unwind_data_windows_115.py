"""RE-002 #11364: .eh_frame and .gcc_except_table data windows from rebuilt unwind records."""
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-node115-unwind-data-windows'
COMPARISON = ROOT / 'research/work-items/RE-002-node115-unwind-comparison'
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as unwind  # noqa: E402

SPEC = importlib.util.spec_from_file_location('unwind_data_windows', PACKET / 'register.py')
register = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(register)


class UnwindDataWindows(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.layout = register.Layout(unwind.load_target())
        cls.windows = register.text_windows()
        cls.rows, cls.stale = register.committed(cls.layout, cls.windows)

    def test_committed_files_reproduce(self):
        skipped = json.loads((PACKET / 'summary.json').read_text())['left_out']
        files, shards = register.outputs(self.layout, self.rows, register.Counter(skipped))
        for name, blob in files.items():
            self.assertEqual((PACKET / name).read_bytes(), blob, name)
        for path, doc in shards.items():
            self.assertEqual(json.loads((ROOT / path).read_text()), doc, path)
        self.assertEqual(list(shards), [register.SHARDS['.eh_frame']])

    def test_only_identifying_equal_records(self):
        results = [line.split('\t') for line in (COMPARISON / 'results.tsv').read_text().splitlines()[1:]]
        usable = {int(r[0], 16) for r in results if r[1] == 'equal' and int(r[4]) >= 8}
        starts = {r[3] for r in self.rows}
        self.assertLessEqual(starts, usable)
        left = {int(r[0], 16) for r in results if r[1] in ('padding', 'call-site-ranges')}
        self.assertFalse(starts & left)

    def test_filled_fields_depend_on_the_addresses(self):
        fde = next(r for r in self.rows if r[0] == '.eh_frame' and self.layout.target.fdes[r[3]]['lsda'])
        section, va, blob, start, owner, fields = fde
        node = self.layout.target.fdes[start]
        compiled = bytearray(blob)
        for field in fields:
            offset, _, _, value = field.split(':')
            register.put(compiled, int(offset), int(value))
        cie = int(fields[0].split(':')[2], 16)
        want = self.layout.bytes('.eh_frame', va, len(blob))
        self.assertEqual(register.fill_fde(compiled, va, start, cie, node['lsda']), want)
        # A function bound one byte off, another CIE or another table no longer compares equal.
        self.assertNotEqual(register.fill_fde(compiled, va, start + 1, cie, node['lsda']), want)
        other = next(c for c in self.layout.cies if c != cie)
        self.assertNotEqual(register.fill_fde(compiled, va, start, other, node['lsda']), want)
        self.assertNotEqual(register.fill_fde(compiled, va, start, cie, node['lsda'] + 4), want)
        # The compiled record itself is not the node's: its link fields hold other values.
        self.assertNotEqual(bytes(compiled), want)

    def test_type_entries_depend_on_the_slot(self):
        # The arithmetic of a type entry, on a node table with one (rocksdb OptionTypeInfo::Parse).
        target, start = self.layout.target, 0x60bedc0
        frame, va = target.frame(start), target.fdes[start]['lsda']
        zeroed = frame['lsda']  # the reader zeroes the type entries
        delta, pos = unwind.uleb(zeroed, 2, len(zeroed))
        entries = [(pos + delta - 4 * (i + 1), self.layout.slot(name)) for i, name in enumerate(frame['types']) if name]
        self.assertTrue(entries and all(slot for _, slot in entries))
        want = self.layout.bytes('.gcc_except_table', va, len(zeroed))
        self.assertEqual(register.fill_lsda(zeroed, va, entries), want)
        self.assertNotEqual(register.fill_lsda(zeroed, va, [(at, slot + 8) for at, slot in entries]), want)
        self.assertNotEqual(register.fill_lsda(zeroed, va + 4, entries), want)

    def test_only_fdes_are_registered(self):
        self.assertEqual(register.REGISTERED, ('.eh_frame',))
        doc = json.loads((ROOT / 'research/data-windows.json').read_text())
        self.assertNotIn(register.SHARDS['.gcc_except_table'], doc['shards'])
        shard = json.loads((ROOT / register.SHARDS['.eh_frame']).read_text())['data_windows']
        self.assertTrue(shard and all(w['section'] == '.eh_frame' and w['relocations'] is None for w in shard))

    def test_owner_change_alone_passes(self):
        # Owners are a copy taken at registration: another owner for one function is reported, not refused.
        start = self.rows[0][3]
        windows = dict(self.windows)
        end, component, dependency = windows[start]
        windows[start] = (end, 'some-other-component', dependency)
        rows, stale = register.committed(self.layout, windows)
        self.assertEqual(stale, self.stale + sum(r[3] == start for r in self.rows))
        self.assertEqual([r[2] for r in rows], [r[2] for r in self.rows])
        rows, _ = register.committed(self.layout, windows, refresh=True)
        self.assertTrue(all(r[4][0] == 'some-other-component' for r in rows if r[3] == start))

    def test_function_window_change_fails(self):
        start = self.rows[0][3]
        for change in ('moved', 'gone'):
            windows = dict(self.windows)
            if change == 'gone':
                del windows[start]
            else:
                end, *owner = windows[start]
                windows[start] = (end + 1, *owner)
            with self.assertRaises(ValueError, msg=change):
                register.committed(self.layout, windows)

    def test_byte_edit_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            for name in ('records.tsv', 'fde.bin', 'lsda.bin'):
                shutil.copy(PACKET / name, Path(folder) / name)
            blob = bytearray((Path(folder) / 'fde.bin').read_bytes())
            blob[20] ^= 1  # inside the first FDE's call-frame program
            (Path(folder) / 'fde.bin').write_bytes(blob)
            here, register.HERE = register.HERE, Path(folder)
            try:
                with self.assertRaises(ValueError):
                    register.committed(self.layout, self.windows)
            finally:
                register.HERE = here

    def test_no_bytes_registered_twice(self):
        others = register.other_data_windows()
        shard = json.loads((ROOT / register.SHARDS['.eh_frame']).read_text())['data_windows']
        self.assertFalse([w['id'] for w in shard if register.overlaps(others, w['address'], w['address'] + w['size'])])
        self.assertTrue(register.overlaps(([10], [20]), 15, 16) and not register.overlaps(([10], [20]), 20, 30))

    def test_summary_counts_filled_bytes(self):
        summary = json.loads((PACKET / 'summary.json').read_text())['sections']
        for section in register.SHARDS:
            rows = [r for r in self.rows if r[0] == section]
            filled = 4 * sum(len(r[5]) for r in rows)
            self.assertEqual(summary[section]['filled_link_field_bytes'], filled)
            self.assertEqual(summary[section]['bytes'], sum(len(r[2]) for r in rows))
        fde = summary['.eh_frame']
        self.assertGreaterEqual(fde['filled_link_field_bytes'], 8 * fde['records'])


if __name__ == '__main__':
    unittest.main()
