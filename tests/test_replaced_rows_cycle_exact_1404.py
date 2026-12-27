import importlib.util, itertools
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("replaced_rows63",ROOT/"tests/replaced_rows.py")
m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
m.owner_moved=lambda prior,row: False
def cyclic():
    a={"id":"w1","target":"node115","start":0,"end":4,"target_body_sha256":"x","component":"c","dependency":None,
       "evidence":"research/work-items/p-relocations-final/comparison.json","source":{}}
    b=dict(a); a["prior_candidate"]=b; b["prior_candidate"]=a; return a
def test_chain_cycle():
    chain=m.ReplacedRows.__new__(m.ReplacedRows)
    try:
        list(itertools.islice(chain.chain(cyclic()),10))
    except AssertionError:
        return
    raise AssertionError("chain() looped on a prior_candidate cycle")
def test_unfilled_cycle():
    try:
        m.unfilled(cyclic())
    except AssertionError:
        return
    raise AssertionError("unfilled() looped on a prior_candidate cycle")
if __name__=="__main__":
    test_chain_cycle(); test_unfilled_cycle(); print("ok")
