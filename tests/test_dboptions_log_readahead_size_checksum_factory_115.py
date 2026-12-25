"""Regression: file_checksum_gen_factory survives the DBOptions ->
ImmutableDBOptions -> DBOptions path in node #115.

ImmutableDBOptions ctor 0x60a3b60: the {object, control} pair moves from
DBOptions+0x228 to +0x1a8 (0x60a40d7 load, 0x60a40e6 store).
ImmutableDBOptions copy ctor 0x5da6bc0: +0x1a8 -> +0x1a8 (0x5da7140,
0x5da714a). BuildDBOptions 0x60c2e20: +0x1a8 -> DBOptions+0x228
(0x60c333d, 0x60c3344), control word through 0x60c334b.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

import dboptions_log_readahead_size_115 as m


class ChecksumFactoryPath(unittest.TestCase):
    def setUp(self):
        self.factory = object()
        self.db = m.DBOptions()
        self.db.file_checksum_gen_factory = self.factory

    def test_immutable_ctor_copies_factory(self):
        imm = m.ImmutableDBOptions(self.db)
        self.assertIs(imm.file_checksum_gen_factory, self.factory)

    def test_immutable_copy_ctor_copies_factory(self):
        imm = m.ImmutableDBOptions(self.db).copy()
        self.assertIs(imm.file_checksum_gen_factory, self.factory)

    def test_build_db_options_restores_factory(self):
        out = m.build_db_options(m.ImmutableDBOptions(self.db),
                                 m.MutableDBOptions())
        self.assertIs(out.file_checksum_gen_factory, self.factory)

    def test_configurable_immutable_view_has_factory(self):
        conf = m.DBOptionsConfigurable(self.db)
        self.assertIs(conf.immutable.file_checksum_gen_factory, self.factory)

    def test_null_factory_stays_null(self):
        imm = m.ImmutableDBOptions(m.DBOptions())
        self.assertIsNone(imm.file_checksum_gen_factory)
        out = m.build_db_options(imm, m.MutableDBOptions())
        self.assertIsNone(out.file_checksum_gen_factory)


if __name__ == "__main__":
    unittest.main()
