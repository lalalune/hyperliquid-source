import importlib.util, json, shutil, sys, tempfile, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "research/work-items/RE-012-node115-agy-runtime-batch5/verify.py"
tmp = Path(tempfile.mkdtemp())/"research/work-items/RE-012-node115-agy-runtime-batch5"; tmp.mkdir(parents=True); shutil.copy(SRC, tmp/"verify.py")
(tmp/"cases.json").write_text(json.dumps({"cases":[]}))
spec = importlib.util.spec_from_file_location("agy_batch5_verify", tmp/"verify.py")
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
class T(unittest.TestCase):
    def test_without_hashes_only_symbols(self):
        a={"label":"CsABC_x","id":"anon."+"a"*32,"symbol":"_ZN3foo17h"+"a"*16+"E",
           "fields":[{"symbol":"_RCsABC_3foo"}]}
        b={"label":"CsXYZ_x","id":"anon."+"b"*32,"symbol":"_ZN3foo17h"+"b"*16+"E",
           "fields":[{"symbol":"_RCsXYZ_3foo"}]}
        self.assertNotEqual(mod.without_hashes(a),mod.without_hashes(b))
        c=dict(a,label=b["label"],id=b["id"]); c["symbol"]=b["symbol"]; c["fields"]=b["fields"]
        # differing only in symbol hashes still matches a
        d={**a,"symbol":b["symbol"],"fields":b["fields"]}
        self.assertEqual(mod.without_hashes(a),mod.without_hashes(d))
    def test_argv(self):
        old=sys.argv
        try:
            for argv in (["--bogus"],["--write","--rebuild"],["--controls","--controls"]):
                sys.argv=["verify.py"]+argv
                with self.assertRaises(SystemExit) as cm: mod.main()
                self.assertIn("usage",str(cm.exception))
        finally: sys.argv=old
if __name__=="__main__": unittest.main()
