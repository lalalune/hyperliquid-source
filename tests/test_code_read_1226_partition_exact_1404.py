import hashlib, importlib.util, json, shutil, sys, tempfile, types
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
CR=ROOT/"research/work-items/RE-011-i3922-code-read-1226"
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m
def test_load_partition():
    bp=types.ModuleType("byte_progress"); bp.compare=lambda *a: {}; sys.modules["byte_progress"]=bp
    tmp=Path(tempfile.mkdtemp())/"a"/"b"/"c"; tmp.mkdir(parents=True); (tmp/"cases.json").write_text('{"cases":[]}')
    shutil.copy(CR/"verify.py",tmp/"verify.py"); m=load("coderead63",tmp/"verify.py")
    models=[]
    for addr in ("0x1","0x2"):
        models.append({"address":addr,"source_offset":0,"bytes":2,"body_sha256":hashlib.sha256(b"ab").hexdigest(),
                       "fields":[],"cfi":"","lsda":"","augmentation":""})
    (tmp/"records.json").write_text(json.dumps({"models":models})); (tmp/"bodies.bin").write_bytes(b"abcd")
    m.HERE=tmp
    try:
        m.load()
    except SystemExit:
        return
    raise AssertionError("overlapping source_offset models accepted; tail bytes unchecked")
def test_place_exact():
    tmp=Path(tempfile.mkdtemp()); shutil.copy(CR/"place.py",tmp/"place.py")
    (tmp/"bodies.bin").write_bytes(bytes(16))
    field={"offset":0,"target":"0x1000","addend":0}
    (tmp/"records.json").write_text(json.dumps({"models":[{"address":"0x1000","fields":[field,dict(field)]}]}))
    m=load("place63",tmp/"place.py")
    try:
        m.place()
    except ValueError:
        pass
    else:
        raise AssertionError("duplicate field offset accepted")
    (tmp/"records.json").write_text(json.dumps({"models":[{"address":"0x1000","fields":[field]}]*2}))
    try:
        m.place()
    except ValueError:
        return
    raise AssertionError("second model silently ignored")
if __name__=="__main__":
    test_load_partition(); test_place_exact(); print("ok")
