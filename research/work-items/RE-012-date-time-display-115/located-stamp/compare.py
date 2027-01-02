"""Compile the independent caller in isolation and retain its complete section."""
import json
import sys
from hashlib import sha256
from pathlib import Path
from subprocess import check_output
from tempfile import TemporaryDirectory

def digest(data):
    return sha256(data).hexdigest()

image = Path("artifacts/node/115/hl-node").read_bytes()
assert __debug__ and digest(image) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
results=[]
with TemporaryDirectory(dir="work") as tmp:
    root = Path(tmp)
    flags = ["rustc","--edition=2024","-O","-C","overflow-checks=yes"]
    deps = []
    args = [*flags,
            "--crate-type=rlib","-L",root,"--out-dir",root]
    for name in ("node115_daycount_date signed_days clock_shift clock_writer date_writer stamp_writer "
                 "stamp_subtract epoch_fallback parsed_stamp ordinal_stamp civil_stamp split_stamp "
                 "iso_stamp week_stamp parsed_record fixed_items parse_message owned_stamp node115_json_error_position node115_json_string_scanner located_stamp").split():
        src = Path("src/node115-date-time-display/src") / (name + ".rs")
        if name == "node115_json_string_scanner":
            src = Path("src/node115-json-string-scanner/lib.rs")
        if name == "node115_json_error_position":
            src = Path("src/node115-json-error-position/lib.rs")
        if name == "node115_daycount_date":
            src = Path("src/node115-daycount-date/src/lib.rs")
        cmd = [*args,"--crate-name",name,src,*deps]
        if name == "located_stamp":
            break
        check_output(cmd)
        deps.extend(["--extern",f"{name}={root}/lib{name}.rlib"])
    obj = root/"located_stamp.o"
    check_output([*cmd,"--emit=obj"])
    data = obj.read_bytes()
    check_output([*cmd,"--emit=obj"])
    assert obj.read_bytes() == data
    for label,a,z in [("foundation_read_stamp",0x15961f0,0x159632c),
                      ("foundation_locate_stamp",0x159ce10,0x159ce65),
                      ("foundation_rebox_stamp",0x15766c0,0x1576707)]:
        target=image[a-4096:z-4096]
        section = ".text." + label
        raw = root/label
        check_output(["objcopy","--dump-section",f"{section}={raw}",obj,root/"copy.o"])
        code = raw.read_bytes()
        symbol, = [r.split() for r in check_output(["nm","-S",obj],text=True).splitlines()
                   if r.endswith(" "+label)]
        assert int(symbol[0],16)==0 and int(symbol[1],16)==len(code)
        assert len(code)!=len(target)
        results.append(dict(label=label,dependency="independent adapter, Chrono and serde_json dependency semantics",
            target_sha256=digest(image),va=hex(a),size=len(target),target_body_sha256=digest(target),
            source=str(src),source_sha256=digest(src.read_bytes()),object_sha256=digest(data),
            section=section,offset=0,compiled_size=len(code),compiled_sha256=digest(code),
            result="extent-mismatch",raw_equal=False,compiler_hex=code.hex(),
            relocations=check_output(["objdump","-r","-j",section,obj],text=True).splitlines()[4:]))
    print(json.dumps(results,indent=2))
    if __name__ == "__main__" and len(sys.argv)>1:
        oracle=Path(sys.argv[1])/"src/node115-base"
        check_output(["cargo","build","--release","--offline","--locked","--manifest-path",oracle/"Cargo.toml","-p","chrono","--target-dir",root.resolve()])
        libs=root/"release/deps"
        chrono,=sorted(libs.glob("libchrono-*.rlib"))
        check_output(cmd)
        check_output([*flags,"-L",root,"-L",libs,*deps,"--extern",f"located_stamp={root}/liblocated_stamp.rlib","--extern",f"chrono={chrono}",Path(__file__).with_name("check.rs"),"-o",root/"test"])
        print(check_output([root/"test"],text=True).strip(),file=sys.stderr)
