"""Offline replay of the #115 Serde name arrays, with corrupted records as controls."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-serde-name-arrays'


def load(name):
    spec = importlib.util.spec_from_file_location(f'serde_arrays_{name}', PACKET / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


census, source = load('census'), load('source_lists')


class SerdeNameArrays115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = census.own.Image(census.own.TARGET.read_bytes())
        cls.fdes = dict(census.own.load_fdes(cls.image.data))
        cls.sites, cls.arrays = census.load()

    def rejects(self, message, sites=None, arrays=None):
        with self.assertRaisesRegex(ValueError, message):
            census.check(self.image, self.fdes, sites or self.sites, arrays or self.arrays)

    def changed(self, field, by):
        site = list(self.sites[0])
        site[field] += by
        return [tuple(site), *self.sites[1:]]

    def test_records_replay(self):
        totals = census.check(self.image, self.fdes, self.sites, self.arrays)
        self.assertEqual(totals, (2229, 4516, 836, 308))

    def test_changed_sites_are_rejected(self):
        self.rejects('not a whole function', self.changed(1, -1))
        self.rejects('does not load', self.changed(2, 1))
        self.rejects('paired register', self.changed(3, 1))
        self.rejects('does not load', self.changed(4, 16))
        self.rejects('does not load', self.changed(5, 1))

    def test_changed_arrays_are_rejected(self):
        address, count, functions, names = self.arrays[0]
        self.rejects('arrays differ', arrays=[(address, count, functions, names[::-1]), *self.arrays[1:]])
        self.rejects('arrays differ', arrays=self.arrays[1:])

    def test_source_reader_follows_serde_order(self):
        text = '''#[derive(Deserialize)] #[serde(rename_all = "camelCase")]
        pub struct Order { #[serde(rename = "a", alias = "asset")] pub asset: u32, pub is_buy: Vec<(u8, u8)>,
                           #[serde(skip)] cache: u8 }
        #[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
        enum Role { Question, StandaloneOutcome { side_names: u8 } }'''
        self.assertEqual(list(source.lists(text)),
                         [('a', 'asset', 'isBuy'), ('question', 'standaloneOutcome'), ('sideNames',)])


if __name__ == '__main__':
    unittest.main()
