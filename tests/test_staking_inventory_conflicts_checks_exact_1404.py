import importlib.util, json, sys, tempfile, types
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
ST=ROOT/"research/work-items/RE-001-node115-staking-binary-inventory"
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m
def test_conflicts_empty_control():
    inv=types.ModuleType("inventory"); tmp=Path(tempfile.mkdtemp())
    inv.HERE=tmp; inv.ROOT=tmp; inv.ME="staking"; inv.counted=lambda r: True
    inv.read=lambda name: []; inv.text=lambda c,r: ""
    sys.modules["inventory"]=inv
    (tmp/"conflicts.json").write_text(json.dumps({"other":"x"})); (tmp/"conflicts.tsv").write_text("h\n")
    m=load("conflicts63",ST/"conflicts.py")
    m.compare=lambda: ([],[],{"other":"x"}); m.load=lambda p: []
    m.main()
def test_checks_duplicate_difference():
    inv=types.ModuleType("inventory"); inv.ME="staking"; inv.HERE=Path("."); inv.ROOT=Path(".")
    inv.Decider=object
    inv.read=lambda name: [{"starts":"0x10 0x20","here":"staking"},{"starts":"0x10","here":"other"}]
    inv.differences=lambda saved: ({"0x20"},{"0x10"})
    sys.modules["inventory"]=inv
    m=load("checks63",ST/"checks.py")
    try:
        m.differ([])
    except SystemExit:
        return
    raise AssertionError("duplicate start in differences.tsv accepted")
if __name__=="__main__":
    test_conflicts_empty_control(); test_checks_duplicate_difference(); print("ok")
