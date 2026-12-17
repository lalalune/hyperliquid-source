from pathlib import Path
from tempfile import TemporaryDirectory
from subprocess import check_output
import runpy
import sys
sys.dont_write_bytecode=True
packet=Path(__file__).resolve().parent
support=runpy.run_path(str(packet.parent/"ack-document"/"replay.py"))
with TemporaryDirectory(dir="work") as tmp:
    root=Path(tmp)
    cmd=support["build"](root,packet/"check.rs",binary=True)
    check_output(cmd)
    obj=root/"check.o"
    code=obj.read_bytes()
    check_output(cmd)
    assert obj.read_bytes()==code
    print("repeat object",support["digest"](code))
    print(check_output(["objdump","-r","-j",".text.foundation_extension_eq",obj],text=True).split("RELOCATION RECORDS")[-1].strip())
    check_output(["objcopy","--dump-section",f".text.foundation_extension_eq={root}/body",obj,root/"copy"])
    check_output(["objcopy","--dump-section",f".rodata.cst16={root}/constants",obj,root/"copy"])
    pool=(root/"constants").read_bytes()
    for line in check_output(["objdump","-t",obj],text=True).splitlines():
        if ".LCPI151_" in line:
            assert ".rodata.cst16" in line
            off=int(line.split()[0],16)
            print("constant",line.split()[-1],pool[off:off+16].hex())
    print("direct Rust",support["digest"]((root/"body").read_bytes()),(root/"body").read_bytes().hex())
    print(check_output([root/"check"],text=True).strip())
