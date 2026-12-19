"""Registry rows for the #3927 packets that add node-runtime windows."""
import json
from pathlib import Path
import re
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry  # noqa: E402
sys.path.append(str(ROOT / 'research/work-items/RE-001-node115-function-owners'))
from moved import restore  # noqa: E402  owners the packet was built with (moved-windows.tsv)

ITEMS = ROOT / 'research/work-items'
# Functions without a node type carry no first-party credit.
PACKETS = {'RE-012-node115-node-error-release': 'rows', 'RE-012-node115-node-disabler-launch': 'state',
           'RE-012-node115-node-checkpoint-worker': None,
           'RE-012-node115-node-time-lock-directory': None, 'RE-012-node115-abci-latency-record': None,
           'RE-012-node115-json-line-writer': None, 'RE-012-node115-tuple-line-writers': None,
           'RE-012-node115-hl-node-arguments': None, 'RE-012-node115-node-runtime-rejection-task': None}

# Greeting drops published first by RE-012-i3927-node-runtime-first-party-logic-wave7.
WAVE7 = (0x5a50710, 0x5638bd0, 0x2c9d340, 0x2ab9810)


def recorded(row, evidence):
    """The row itself, or the candidate it replaced once later placements filled in its operands."""
    prior = row.get('prior_candidate')
    if row['evidence'] == evidence or not prior:
        return row
    if 'pointer' in prior:
        document = json.loads((ROOT / prior['path']).read_bytes())
        for key in prior['pointer']:
            document = document[key]
        prior = document
    return recorded({**{k: row[k] for k in ('component', 'end')}, **prior}, evidence)


class NodeRuntimeRegistration(unittest.TestCase):
    def test_rows_are_the_recorded_bodies(self):
        rows = {w['start']: w for w in restore(load_registry(ROOT)['windows'])}
        for packet, dependency in PACKETS.items():
            for record in json.loads((ITEMS / packet / 'records.json').read_bytes())['records']:
                if record['function'] in ('earlier_startup', 'wallet', 'maps') \
                        or record['start'] in WAVE7:  # Other packets register these.
                    continue
                with self.subTest(packet=packet, start=hex(record['start'])):
                    row = rows[record['start']]
                    self.assertEqual((row['component'], row['end']),
                                     (record.get('component', 'node-runtime'), record['end']))
                    evidence = f'research/work-items/{packet}/records.json'
                    dependent = row.get('dependency')
                    row = recorded(row, evidence)
                    self.assertEqual(row['evidence'], evidence)
                    self.assertEqual(row['relocations'] is None, 'linked_body_sha256' in record)
                    self.assertEqual(row['source']['body_sha256'],
                                     record.get('linked_body_sha256', record.get('source_body_sha256')))
                    expected = 'rust-alloc' if record['function'] == dependency else None
                    self.assertEqual(dependent, record.get('dependency', expected))

    def test_output_option_names_are_the_target_literals(self):
        # The packet masks these operands, so a wrong name of the right length would pass there.
        packet = ITEMS / 'RE-012-i3927-hl-node-cli-validators-and-opts'
        target = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        record = json.loads((packet / 'records.json').read_bytes())['records'][0]
        source = (packet / 'node_lib.rs').read_text()
        body = source[source.index('fn parse_non_validator_opts'):]
        names = re.findall(r'(?:is_present|value_of)\(matches, "([^"]+)"\)', body)
        self.assertEqual(len(names), 14)
        # Each lookup loads its name, then its length (lea rsi; mov edx). In .text file offset = VA - 0x1000.
        code = target[record['start'] - 0x1000:record['end'] - 0x1000]
        found = [(at.end() - 5, *struct.unpack('<ixI', at[0][3:])) for at in
                 re.finditer(rb'\x48\x8d\x35.{4}\xba.{4}', code, re.S)]
        self.assertEqual([target[(va := record['start'] + at + distance):va + size].decode()
                          for at, distance, size in found], names)


if __name__ == '__main__':
    unittest.main()
