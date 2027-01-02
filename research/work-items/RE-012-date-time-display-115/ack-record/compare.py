"""Compile the independent caller in isolation and retain its complete section."""
import json
import os
import struct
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
    check_output(["cargo","build","--manifest-path","src/node-runtime/Cargo.toml","--locked","--offline",
                  "--release","-p","chrono","-p","serde_json","-p","serde_core","--target-dir",root.resolve()], env=dict(os.environ,CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS='true',CARGO_PROFILE_RELEASE_LTO='thin'))
    libs=root/"release/deps"
    deps = ["-L",libs,"-Cpanic=abort"]
    for name in ("serde_json","serde_core"):
        deps.extend(["--extern",f"{name}={root}/release/lib{name}.rlib"])
    args = [*flags,
            "--crate-type=rlib","-L",root,"--out-dir",root]
    for name in ("node115_daycount_date signed_days clock_shift clock_writer date_writer stamp_writer "
                 "stamp_subtract epoch_fallback parsed_stamp ordinal_stamp civil_stamp split_stamp "
                 "iso_stamp week_stamp parsed_record fixed_items parse_message expected_stamp token_stamp").split():
        src = Path("src/node115-date-time-display/src") / (name + ".rs")
        if name == "node115_daycount_date":
            src = Path("src/node115-daycount-date/src/lib.rs")
        cmd = [*args,"--crate-name",name,src,*deps]
        if name == "token_stamp":
            break
        check_output(cmd)
        deps.extend(["--extern",f"{name}={root}/lib{name}.rlib"])
    serde, = sorted(libs.glob("libserde-*.rlib"))
    deps.extend(["--extern",f"serde={serde}"])
    cmd = [*flags, "-L", root, *deps, "--extern", f"chrono={root}/release/libchrono.rlib",
           Path(__file__).with_name("check.rs"), "-Cllvm-args=-inline-threshold=35",
           "--emit=obj,link", "--out-dir", root]
    obj = root/"check.o"
    check_output(cmd)
    data = obj.read_bytes()
    check_output(cmd)
    assert obj.read_bytes() == data
    label = "foundation_bug_ack"
    a,z = 0x1596860,0x15972b3
    target = image[a-4096:z-4096]
    section = ".text."+label
    raw = root/label
    check_output(["objcopy","--dump-section",f"{section}={raw}",obj,root/"copy.o"])
    code = raw.read_bytes()
    symbol, = [r.split() for r in check_output(["nm","-S",obj],text=True).splitlines()
               if r.endswith(" "+label)]
    assert (int(symbol[0],16),int(symbol[1],16))==(0,len(code))
    relocs = [r for r in check_output(["objdump","-r","-j",section,obj],text=True).splitlines()
              if "R_X86_64" in r]
    assert len(code)!=len(target)
    assert sum("15deserialize_str" in r for r in relocs)==2
    src = src.with_name("bug_ack.rs")
    sources = [src,src.with_name("token_stamp.rs"),Path(__file__).with_name("check.rs")]
    print(json.dumps(dict(label=label,dependency="application record with serde derive and serde_json",
        target_sha256=digest(image),va=hex(a),size=len(target),target_body_sha256=digest(target),
        source=str(src),source_sha256=digest(src.read_bytes()),object_sha256=digest(data),
        inputs={str(x.relative_to(Path.cwd()) if x.is_absolute() else x):digest(x.read_bytes()) for x in sources},
        section=section,offset=0,compiled_size=len(code),compiled_sha256=digest(code),
        result="extent-mismatch",raw_equal=False,compiler_hex=code.hex(),relocations=relocs),indent=2))
    print(check_output([root/"check"],text=True).strip())
