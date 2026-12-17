"""Compile the independent caller in isolation and retain its complete section."""
import json
from hashlib import sha256
from pathlib import Path
from subprocess import check_output
from tempfile import TemporaryDirectory

def digest(data):
    return sha256(data).hexdigest()

image = Path("artifacts/node/115/hl-node").read_bytes()
assert __debug__ and digest(image) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
target = image[0x15701c0:0x157031e]
assert digest(target) == "c9f12010bb3c9d0fda9c9f10a0852ee37e06837d5d3de61bcc025847c13700e4"
label = "foundation_fixed_items"
with TemporaryDirectory(dir="work") as tmp:
    root = Path(tmp)
    args = ["rustc","--edition=2024","-O","-C","overflow-checks=yes",
            "--crate-type=rlib","-L",root,"--out-dir",root]
    for name in ("node115_daycount_date signed_days clock_shift clock_writer date_writer stamp_writer "
                 "stamp_subtract epoch_fallback parsed_stamp ordinal_stamp civil_stamp split_stamp "
                 "iso_stamp week_stamp parsed_record fixed_items").split():
        src = Path("src/node115-date-time-display/src") / (name + ".rs")
        if name == "node115_daycount_date":
            src = Path("src/node115-daycount-date/src/lib.rs")
        cmd = [*args,"--crate-name",name,src]
        if name == "fixed_items":
            break
        check_output(cmd)
        args.extend(["--extern",f"{name}={root}/lib{name}.rlib"])
    obj = root/"fixed_items.o"
    check_output([*cmd,"--emit=obj"])
    data = obj.read_bytes()
    check_output([*cmd,"--emit=obj"])
    assert obj.read_bytes() == data
    section = ".text." + label
    raw = root/"body"
    check_output(["objcopy","--dump-section",f"{section}={raw}",obj,root/"copy.o"])
    code = raw.read_bytes()
    symbol, = [r.split() for r in check_output(["nm","-S",obj],text=True).splitlines()
               if r.endswith(" "+label)]
    assert int(symbol[0],16)==0 and int(symbol[1],16)==len(code)
    assert len(code)!=len(target)
    print(json.dumps(dict(label=label,dependency="independent adapter, Chrono dependency semantics",
        target_sha256=digest(image),va="0x15711c0",size=len(target),target_body_sha256=digest(target),
        source=str(src),source_sha256=digest(src.read_bytes()),object_sha256=digest(data),
        section=section,offset=0,compiled_size=len(code),compiled_sha256=digest(code),
        result="extent-mismatch",raw_equal=False,compiler_hex=code.hex(),
        relocations=check_output(["objdump","-r","-j",section,obj],text=True).splitlines()[4:]),
        indent=2))
