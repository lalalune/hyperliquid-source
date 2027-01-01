"""Retain the negative cleanup and member-clone comparisons without byte credit."""
import argparse
import json
import subprocess
import sys
from verify import HERE, OUTDIR, ROOT, TARGET, check, digest, o

sys.path.insert(0,str(HERE.parent/"RE-002-node115-std-census"))
from census import object_functions


def compile_probe(directory):
    directory.mkdir(parents=True,exist_ok=True)
    flags = ["rustc","+1.95.0","--edition=2021","-O","-Coverflow-checks=yes",
             "-Ccodegen-units=1","-Crelocation-model=pie"]
    lib = directory/"libgstatic.rlib"
    obj = directory/"gmain.o"
    subprocess.run([*flags,"--crate-type=lib",HERE/"gstatic.rs","-o",lib],cwd=ROOT,check=True)
    subprocess.run([*flags,"--extern",f"gstatic={lib}","--emit=obj",HERE/"gmain.rs","-o",obj],
                   cwd=ROOT,check=True)
    out = {}
    for symbols,data,relocs in object_functions(obj.read_bytes()):
        for key,pc in [("gmain7cleanup17h",0x2420b60),("core..clone..Clone",0x2463400)]:
            if any(key in name for name in symbols):
                check(pc not in out,"ambiguous probe")
                out[pc] = (data,relocs)
    check(len(out)==2,"missing object symbols")
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save",action="store_true")
    args = parser.parse_args()
    image = o.elf.load_image(expected=TARGET)
    observed = compile_probe(OUTDIR/"a")
    check(observed==compile_probe(OUTDIR/"b"),"layout instability")
    records = []
    for pc,(body,relocs) in observed.items():
        a,b = image.exact_fde(pc)
        start = image.offset(a)
        raw = image.blob[start:start+b-a]
        unequal = [i for i,(old,new) in enumerate(zip(raw,body)) if old!=new]
        check(unequal and len(raw)!=len(body),"reassess comparison")
        records.append(dict(start=hex(pc),end=hex(b),target_length=len(raw),source_length=len(body),
                            raw=raw.hex(),source=body.hex(),source_sha256=digest(body),relocations=relocs,
                            unequal_common_offsets=unequal))
        print(hex(pc),"target",len(raw),"object",len(body),"unequal in common extent",len(unequal))
    text = json.dumps(dict(target=TARGET,masks=[],records=records),indent=2, sort_keys=True)+"\n"
    path = HERE/"negative.json"
    if args.save:
        path.write_text(text)
    check(path.read_text()==text,"probe changed")


if __name__=="__main__":
    main()
