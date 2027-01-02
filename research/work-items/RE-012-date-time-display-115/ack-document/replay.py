"""Compile the independent caller in isolation and retain its complete section."""
import json
import os

from hashlib import sha256
from pathlib import Path
from subprocess import check_output
from tempfile import TemporaryDirectory

def digest(data):
    return sha256(data).hexdigest()

image = Path("artifacts/node/115/hl-node").read_bytes()
assert __debug__ and digest(image) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
def build(root, harness, binary=False):
    extra = ["-p","rmp-serde"] if binary else []
    flags = ["rustc","--edition=2024","-O","-C","overflow-checks=yes"]
    check_output(["cargo","build","--manifest-path","src/node-runtime/Cargo.toml","--locked","--offline",
                  "--release",*extra,"-p","chrono","-p","serde_json","-p","serde_core","--target-dir",root.resolve()], env=dict(os.environ,CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS='true',CARGO_PROFILE_RELEASE_PANIC="unwind",CARGO_PROFILE_RELEASE_LTO='thin'))
    libs=root/"release/deps"
    command = [*flags,"--edition=2021","--crate-type=rlib","--crate-name","serde_json","-L",libs,"--out-dir",root]
    command.remove("--edition=2024")
    command.extend(["--cfg",'fast_arithmetic="64"'])
    for lib in ["itoa","memchr","zmij","serde_core"]:
        file,=sorted(libs.glob(f"lib{lib}-*.rlib"))
        command.extend(["--extern",f"{lib}={file}"])
    for feature in ["std","raw_value","unbounded_depth"]:
        command.extend(["--cfg",f'feature="{feature}"'])
    check_output([*command,"src/node-runtime/vendor/serde_json-1.0.154/src/lib.rs"])
    deps = ["-L",libs,"-Cpanic=unwind"]
    deps.extend(["--extern",f"serde_json={root}/libserde_json.rlib"])
    for name in ("serde_core",):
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
    if binary:
        deps.extend(["--extern",f"rmp_serde={root}/release/librmp_serde.rlib"])
    cmd = [*flags, "-L", root, *deps, "--extern", f"chrono={root}/release/libchrono.rlib",
           harness, "-Cllvm-args=-inline-threshold=135",
           "--emit=obj,link", "--out-dir", root]
    return cmd

if __name__=="__main__":
    tmp=TemporaryDirectory(dir="work")
    root=Path(tmp.name)
    cmd=build(root,Path(__file__).with_name("check.rs"))
    obj = root/"check.o"
    check_output(cmd)
    data = obj.read_bytes()
    check_output(cmd)
    assert obj.read_bytes() == data
    section = ".text.foundation_ack_document"
    def relocations(section):
        return [r.split() for r in check_output(["objdump","-r","-j",section,obj],text=True).splitlines()
                if "R_X86_64" in r]
    rows = relocations(section)
    def follow(fragment):
        dest, = [symbol.split("-")[0] for _,_,symbol in rows if fragment in symbol]
        return dest
    results=[]
    for label, start,end in [(section,0x1574d70,0x1574f18),
                             (follow("peek_error"),0x1575390,0x15753f6),
                             (follow("drop_in_place"),0x158b9c0,0x158ba3c)]:
        file = root/"code"
        check_output(["objcopy","--dump-section",f"{label}={file}",obj,root/"copy"])
        code = file.read_bytes()
        target = image[start-4096:end-4096]
        assert len(code)!=len(target)
        results.append(dict(section=label,start=hex(start),end=hex(end),target_size=len(target),
            target_body_sha256=digest(target),source_offset=0,source_size=len(code),
            source_body_sha256=digest(code),compiler_hex=code.hex(),relocations=relocations(label),
            result="extent mismatch"))
    print(json.dumps(dict(object_sha256=digest(data),bodies=results),indent=2))
    check_output([*cmd,"--cfg",'feature="meter"'])
    print(check_output([root/"check"],text=True).strip())
