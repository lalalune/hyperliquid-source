import importlib,importlib.util,os,sys,types
from pathlib import Path
class _ToolError(Exception): pass
class _Done(Exception): pass
class _Image:
 file_offset=staticmethod(lambda *a:0); fetch=staticmethod(lambda *a:None)
 fde_of=staticmethod(lambda *a:(0,0)); read_only=staticmethod(lambda *a:True)
class _Dummy: pass
class _Stub(types.ModuleType):
 def __getattr__(self,name): return _Dummy if name[:1].isupper() else 0
for _n,_a in [("artifacts",{"ROOT":Path("/tmp"),"check":lambda *a:None,"manifest_item":lambda *a:{}}),("fde_extents",{"eh_frame_records":lambda d,s:({},{}) ,"fde_extents":lambda d:(None,[],None),"uleb":lambda d,o:(0,1)}),("freeze_snapshot_115",{"RELATIVE":"artifacts/node/115/hl-node","SHA256":"0"*64,"TARGET":Path("/tmp"),"read_va":lambda *a:b"","relative_relocations":lambda d:{},"direct_calls":lambda *a:[],"fixed":lambda *a:None,"frame":lambda *a:None,"rip_target":lambda *a:0,"text":lambda *a:b""}),("elf_index",{"sections":lambda d:[],"unwind_index":lambda *a:[]}),("decimal_scaled_u64",{"ToolError":_ToolError,"Done":_Done,"U64":(1<<64)-1,"INPUT":0x100000,"STACK":0x200000,"Image":_Image}),("capstone",{}),("weighted_comparison_static",{}),("gas_auction_price",{"to_bits":lambda v:0}),("decimal_from_f64_115",{"spec_kernel":lambda *a:None})]:
 _m=_Stub(_n)
 for _k,_v in _a.items():setattr(_m,_k,_v)
 sys.modules[_n]=_m
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

import unittest
m=load('question_registry')
class T(unittest.TestCase):
    def _ledger(self):
        return {'schema_version': 1, 'coordinator': 'coord', 'updated_at': '2026-01-01T00:00:00Z', 'grants': [{'question_id': 'qcp-a', 'definition_revision': 'r1', 'owner': 'alice', 'reservation_revision': 1, 'granted_at': '2026-01-02T00:00:00Z', 'expires_at': '2026-01-03T00:00:00Z', 'handoff_url': 'https://github.com/lalalune/hyperliquid-source/pull/1', 'supersedes': None, 'prior_work': []}]}
    def test_renew_before_grant_rejected(self):
        with self.assertRaises(ValueError):
            m.renew_reservation(self._ledger(), question_id='qcp-a', reservation_revision=1, new_expires_at='2026-01-04T00:00:00Z', now='2026-01-01T12:00:00Z', known_question_ids={'qcp-a'})
    def test_pin(self):
        out = m.renew_reservation(self._ledger(), question_id='qcp-a', reservation_revision=1, new_expires_at='2026-01-04T00:00:00Z', now='2026-01-02T12:00:00Z', known_question_ids={'qcp-a'})
        self.assertEqual(out['expires_at'], '2026-01-04T00:00:00Z')
