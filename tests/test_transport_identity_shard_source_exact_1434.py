import importlib.util, json, tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def load():
    spec=importlib.util.spec_from_file_location("transport64",ROOT/"research/work-items/RE-006-node115-agy-transport-identity-closure/verify.py")
    m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m
def raises(fn):
    try: fn()
    except ValueError: return
    raise AssertionError("accepted")
def test_exact():
    m=load(); tmp=Path(tempfile.mkdtemp()); (tmp/"research").mkdir()
    (tmp/"research/byte-windows.json").write_text(json.dumps({"windows":[],"shards":["research/byte-windows/missing.json"]}))
    raises(lambda: m.load_all_code_windows(tmp))
    (tmp/"research/data-windows.json").write_text(json.dumps({"data_windows":[],"shards":["research/data-windows/missing.json"]}))
    raises(lambda: m.load_all_data_spans(tmp))
    w={"start":0,"end":2,"source":{"path":"x","offset":-2,"length":2}}
    raises(lambda: m.read_window_source(tmp,w,{"x":b"0123456789"}))
    vas=list(range(237))+[0]
    for rel,head in [("research/work-items/RE-012-i3911-transport-binary-inventory/transport.tsv","start\tcounted"),
                     ("research/work-items/RE-006-node115-transport-4of4-dec24-identity-ledger/ledger.tsv","start"),
                     ("research/work-items/RE-012-i3911-transport-identity-closure/functions.tsv","start")]:
        f=tmp/rel; f.parent.mkdir(parents=True,exist_ok=True)
        rows=[f"{v}\tyes" if "counted" in head else str(v) for v in vas]
        f.write_text(head+"\n"+"\n".join(rows)+"\n")
    raises(lambda: m.load_pinned_inventory(tmp))
if __name__=="__main__":
    test_exact(); print("ok")
