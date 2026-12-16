"""Exact-input controls for the gossip response record model (no capture run)."""
import sys
from pathlib import Path
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import gossip_response_record as subject

PARAMS={'readCharge':8,'readThreshold':8,'markerFloor':251,'someMarker':1,'flagCharge':1,'flagLimitCondition':'jae'}

class GossipResponseRecordTests(unittest.TestCase):
    def test_pinned_tables_are_read_only(self):
        for table in (subject.EXTENTS,subject.CONTEXT,subject.SLOTS,subject.TABLES,subject.ANCHORS):
            with self.assertRaises(TypeError):
                table[0]=0
        with self.assertRaises(TypeError):
            subject.TABLES[0x935bdc][0]=0

    def test_relation_reads_inputs_exactly(self):
        exact=subject.relation(bytes(5),False,0,0,dict(PARAMS))
        self.assertTrue(exact.startswith('ok:0:0:0:0:-|'))
        for source,limited,charged,limit,p in [
            (bytearray(5),False,0,0,dict(PARAMS)),
            (bytes(5),'false',0,0,dict(PARAMS)),
            (bytes(5),False,True,0,dict(PARAMS)),
            (bytes(5),False,0,1.5,dict(PARAMS)),
            (bytes(5),False,-1,0,dict(PARAMS)),
            (bytes(5),False,0,subject.U64+1,dict(PARAMS)),
            (bytes(5),False,0,0,{**PARAMS,'readCharge':True}),
            (bytes(5),False,0,0,{**PARAMS,'flagLimitCondition':'jae '}),
            (bytes(5),False,0,0,{k:v for k,v in PARAMS.items() if k!='someMarker'}),
        ]:
            with self.assertRaises(ValueError):
                subject.relation(source,limited,charged,limit,p)

    def test_forms_reads_value_exactly(self):
        self.assertEqual(subject.forms(0)[0],bytes([0]))
        for value in (True,1.5,-1,subject.U64+1,'1'):
            with self.assertRaises(ValueError):
                subject.forms(value)

if __name__=='__main__':
    unittest.main()
