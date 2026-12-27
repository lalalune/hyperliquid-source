import hashlib, importlib.util, json, sys, tempfile, types
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def load():
    bp=types.ModuleType("byte_progress")
    bp.compare=lambda body,target,fields: {"body":body}
    bp.digest=lambda b: hashlib.sha256(b).hexdigest()
    bp.load_registry=lambda root: {"windows":[]}
    bp.loads_evidence=lambda b: json.loads(b)
    sys.modules["byte_progress"]=bp
    ei=types.ModuleType("elf_index"); ei.sections=lambda b: []; sys.modules["elf_index"]=ei
    spec=importlib.util.spec_from_file_location("packet_files63",ROOT/"tools/packet_files.py")
    m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m
def test_shard_exact():
    m=load(); tmp=Path(tempfile.mkdtemp())
    row={"id":"w1","evidence":"research/work-items/p/e.json"}
    shard=tmp/"shard.json"; shard.write_text(json.dumps({"schema_version":1,"windows":[row]}))
    m.SHARDS=str(tmp)+"/"; m.INDEX="research/byte-windows.json"
    dup=json.dumps({"schema_version":1,"windows":[row,row]}).encode()
    assert m.unchanged(shard,dup) is False, "duplicate expected window id accepted"
    extra=json.dumps({"schema_version":1,"windows":[row],"note":"lost"}).encode()
    assert m.unchanged(shard,extra) is False, "expected top-level field silently dropped"
def test_negative_offset():
    m=load(); data=b"0123456789"
    m._read=lambda path: data; m._target=lambda row: b"89"
    row={"id":"w1","start":0,"end":2,"source":{"path":"x","offset":-2,"length":2,
         "body_sha256":hashlib.sha256(b"89").hexdigest()}}
    try:
        m.measure(row)
    except ValueError:
        return
    raise AssertionError("negative source offset wrapped to the tail")
if __name__=="__main__":
    test_shard_exact(); test_negative_offset(); print("ok")
