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
results=[]
with TemporaryDirectory(dir="work") as tmp:
    root = Path(tmp)
    args = ["rustc","--edition=2024","-O","-C","overflow-checks=yes",
            "--crate-type=rlib","-L",root,"--out-dir",root]
    for name in ("node115_daycount_date signed_days clock_shift clock_writer date_writer stamp_writer "
                 "stamp_subtract epoch_fallback parsed_stamp ordinal_stamp civil_stamp split_stamp "
                 "iso_stamp week_stamp parsed_record fixed_items parse_message").split():
        src = Path("src/node115-date-time-display/src") / (name + ".rs")
        if name == "node115_daycount_date":
            src = Path("src/node115-daycount-date/src/lib.rs")
        cmd = [*args,"--crate-name",name,src]
        if name == "parse_message":
            break
        check_output(cmd)
        args.extend(["--extern",f"{name}={root}/lib{name}.rlib"])
    obj = root/"parse_message.o"
    check_output([*cmd,"--emit=obj"])
    data = obj.read_bytes()
    check_output([*cmd,"--emit=obj"])
    assert obj.read_bytes() == data
    for label,a,z in [("foundation_tagged_text",0x1571050,0x15711b9),
                      ("foundation_parse_message",0x14a96c0,0x14a97f6)]:
        target=image[a-4096:z-4096]
        section = ".text." + label
        raw = root/label
        check_output(["objcopy","--dump-section",f"{section}={raw}",obj,root/"copy.o"])
        code = raw.read_bytes()
        symbol, = [r.split() for r in check_output(["nm","-S",obj],text=True).splitlines()
                   if r.endswith(" "+label)]
        assert int(symbol[0],16)==0 and int(symbol[1],16)==len(code)
        assert len(code)!=len(target)
        results.append(dict(label=label,dependency="independent adapter, Chrono dependency semantics",
            target_sha256=digest(image),va=hex(a),size=len(target),target_body_sha256=digest(target),
            source=str(src),source_sha256=digest(src.read_bytes()),object_sha256=digest(data),
            section=section,offset=0,compiled_size=len(code),compiled_sha256=digest(code),
            result="extent-mismatch",raw_equal=False,compiler_hex=code.hex(),
            relocations=check_output(["objdump","-r","-j",section,obj],text=True).splitlines()[4:]))
    import struct
    def section_bytes(name):
        out=root/"section"
        out.unlink(missing_ok=True)
        check_output(["objcopy","--dump-section",f"{name}={out}",obj,root/"copy.o"])
        return out.read_bytes()

    table=".data.rel.ro..Lswitch.table.foundation_tagged_text.12"
    lengths=section_bytes(".rodata..Lswitch.table.foundation_tagged_text")
    rows=[line.split() for line in check_output(["objdump","-r","-j",table,obj],text=True).splitlines()
          if "R_X86_64_64" in line]
    assert len(rows)==7 and section_bytes(table)==bytes(56)
    literals=[]
    for k,(offset,reloc,name) in enumerate(rows):
        assert int(offset,16)==8*k and reloc=="R_X86_64_64"
        candidate=section_bytes(name)
        n,=struct.unpack_from("<Q",lengths,8*k)
        assert n==len(candidate)
        t=0x45d8cc
        arm=t+struct.unpack_from("<i",image,t+4*k)[0]-4096
        size,=struct.unpack_from("<I",image,arm+2)
        va=arm+4096+13+struct.unpack_from("<i",image,arm+9)[0]
        target=image[va:va+size]
        assert candidate==target and bytes([candidate[0]^1])+candidate[1:]!=target
        literals.append(dict(kind=k,va=hex(va),size=size,offset=0,section=name,
                             pointer_table=table,relocation=rows[k],compiler_hex=candidate.hex(),
                             target_sha256=digest(target),raw_equal=True,bit_flip_rejected=True))
    results[1]["literals"]=literals
    results[1]["length_table_hex"]=lengths.hex()
    print(json.dumps(results,indent=2))
