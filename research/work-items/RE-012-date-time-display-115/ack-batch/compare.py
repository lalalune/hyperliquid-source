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
                  "--release","-p","chrono","-p","serde_json","-p","serde_core","--target-dir",root.resolve()], env=dict(os.environ,CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS='true',CARGO_PROFILE_RELEASE_PANIC="unwind",CARGO_PROFILE_RELEASE_LTO='thin'))
    libs=root/"release/deps"
    deps = ["-L",libs,"-Cpanic=unwind"]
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
           Path(__file__).with_name("check.rs"), "-Cllvm-args=-inline-threshold=135",
           "--emit=obj,link", "--out-dir", root]
    obj = root/"check.o"
    check_output(cmd)
    data = obj.read_bytes()
    check_output(cmd)
    assert obj.read_bytes() == data
    sections = [r.split()[1] for r in check_output(["objdump","-h",obj],text=True).splitlines()
                if len(r.split())>1 and r.split()[1].startswith(".text.")]
    symbols = [r.split() for r in check_output(["nm","-S",obj],text=True).splitlines()]
    src = src.with_name("ack_batch.rs")
    sources = [src,src.with_name("bug_ack.rs"),src.with_name("token_stamp.rs"),Path(__file__).with_name("check.rs")]
    def capture(section,a,z,dep):
        target = image[a-4096:z-4096]
        label = section.removeprefix(".text.").removeprefix("unlikely.")
        raw = root/"body"
        check_output(["objcopy","--dump-section",f"{section}={raw}",obj,root/"copy.o"])
        code = raw.read_bytes()
        sym, = [r for r in symbols if r[-1]==label]
        assert (int(sym[0],16),int(sym[1],16))==(0,len(code))
        relocs = [r for r in check_output(["objdump","-r","-j",section,obj],text=True).splitlines()
                  if "R_X86_64" in r]
        record = dict(label=label,dependency=dep,target_sha256=digest(image),va=hex(a),size=len(target),
            target_body_sha256=digest(target),source=str(src),source_sha256=digest(src.read_bytes()),
            object_sha256=digest(data),section=section,offset=0,compiled_size=len(code),compiled_sha256=digest(code),
            result="extent-mismatch",raw_equal=code==target,compiler_hex=code.hex(),relocations=relocs)
        if a==0x14ca7e0:
            sites=[(0x36,"PLT32","finish_grow",0x14cab60),(0x60,"GOTPCREL","handle_error",0x64df498)]
            assert len(relocs)==2 and code!=target
            placed=bytearray(code)
            for row,(off,kind,name,dest) in zip(relocs,sites):
                pos,typ,symbol=row.split()
                assert int(pos,16)==off and typ=="R_X86_64_"+kind
                assert name in symbol and int(symbol.split("-")[-1],16)==4
                placed[off:off+4]=struct.pack("<i",dest-(a+off+4))
                assert struct.pack("<i",dest+1-(a+off+4))!=target[off:off+4]
            assert placed==target
            placed[0x2e]^=1
            assert placed!=target
            record.update(result="equal after placement",sites=sites,
                          raw_difference_offsets=[i for i,x in enumerate(code) if target[i]!=x])
        else:
            assert len(code)!=len(target)
        results.append(record)
        return relocs

    def edge(rows,pattern):
        dest, = [r.split()[2].split("-")[0] for r in rows if pattern in r]
        assert dest in sections
        return dest

    outer=capture(".text.foundation_ack_batch",0x1595f40,0x15961e4,"serde_json sequence specialization")
    visitor=capture(edge(outer,"AckBatch"),0x151b190,0x151b385,"independent visitor for application records")
    capture(edge(visitor,"grow_one"),0x14ca7e0,0x14ca844,"rustc sysroot alloc")
    capture(edge(visitor,"deserialize_struct"),0x1596860,0x15972b3,"serde_json BugAlertAck specialization")
    print(json.dumps(dict(inputs={x.name:digest(x.read_bytes()) for x in sources},bodies=results),indent=2))
    check_output([*cmd,"--cfg",'feature="meter"'])
    print(check_output([root/"check"],text=True).strip())
