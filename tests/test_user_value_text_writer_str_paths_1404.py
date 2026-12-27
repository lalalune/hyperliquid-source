import importlib.util, sys, tempfile, types
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def test_str_paths():
    art=types.ModuleType("artifacts"); art.ROOT=ROOT; art.check=lambda b,i: None
    art.manifest_item=lambda root,rel: {"sha256":"a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"}
    sys.modules["artifacts"]=art
    ei=types.ModuleType("elf_index"); ei.sections=lambda b: []; ei.unwind_index=lambda b: {}
    sys.modules["elf_index"]=ei
    spec=importlib.util.spec_from_file_location("user_value63",ROOT/"tools/user_value_text_writer_115.py")
    m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    m.bind=lambda data: {"pins":1,"chain":{"path":[]},"json_reader":{"matcher":{"function":"f"}}}
    m.render=lambda result: b"{}\n"
    tmp=Path(tempfile.mkdtemp()); binary=tmp/"node"; binary.write_bytes(b"x"); out=tmp/"packet"
    result=m.generate(binary=str(binary),output=str(out))
    assert result["pins"]==1 and (out/"evidence.json").read_bytes()==b"{}\n"
if __name__=="__main__":
    test_str_paths(); print("ok")
