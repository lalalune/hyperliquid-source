"""RE-001-i3914-l1-shared-data-objects: the tests of the rerun packet, applied to the objects that l1-shared code reads."""
import bisect
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('i3914_data_objects_checks', HERE / 'test_node115_data_objects_rerun.py')
checks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checks)
checks.PACKET = HERE.parent / 'research/work-items/RE-001-i3914-l1-shared-data-objects'
checks.TAIL = '-i3914-data-objects.json'


class L1SharedDataObjects(checks.DataObjectsRerun):
    def test_every_unwind_record_has_a_window(self):
        """In this packet's shards or in another's: two packets once gave up their copies of the same five records."""
        root, spans = HERE.parent, []
        index = json.loads((root / 'research/data-windows.json').read_text())
        for doc in [index] + [json.loads((root / shard).read_text()) for shard in index['shards']]:
            spans += [(w['address'], w['address'] + w['size']) for w in doc.get('data_windows') or [] if w['target'] == 'node115']
        spans.sort()
        rows = (checks.PACKET / 'unwind/records.tsv').read_text().splitlines()[1:]
        for section, start, size, *_ in (row.split('\t') for row in rows):
            at = int(start, 16)
            i = bisect.bisect_right(spans, (at, 1 << 64)) - 1
            self.assertTrue(i >= 0 and at + int(size) <= spans[i][1], f'{section} {start}')
