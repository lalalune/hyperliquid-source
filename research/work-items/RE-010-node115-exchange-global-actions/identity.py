"""RE-010. Preserve the negative period-reset object comparisons."""
import argparse
from itertools import product
import json
from pathlib import Path
import subprocess
import sys
from verify import HERE, OUTDIR, TARGET, check, digest, g, o

sys.path.insert(0,str(HERE.parent/"RE-002-node115-std-census"))
from census import object_functions


def dependency():
    run = subprocess.run(["cargo","+1.95.0","build","--release","--offline","--locked",
                          "--manifest-path","src/exchange/Cargo.toml","--target-dir",g.WORK/"build",
                          "--message-format=json","-j3"],cwd=g.ROOT,check=True,stdout=subprocess.PIPE)
    rows = [json.loads(line) for line in run.stdout.splitlines()]
    lib, = [Path(path) for row in rows if row["reason"]=="compiler-artifact"
            and row["target"]["name"]=="chrono" for path in row["filenames"] if path.endswith(".rlib")]
    return lib


def variants():
    rs = (HERE/"bucket.rs").read_text()
    for flag in ("no","yes"):
        yield ("library",flag,"-O"),rs
    for by_value,early,op in product([False,True],[False,True],[".max(0) as u64",".try_into().unwrap_or(0)"]):
        s = rs.replace(".max(0) as u64",op).replace("let millis =", "let millis: u64 =")
        if by_value:
            s = s.replace("clock: &NaiveDateTime","clock: NaiveDateTime")
        if early:
            s = s.replace("        self.interval_ms = interval_ms;","")
            s = s.replace("let millis:", "self.interval_ms = interval_ms;\n        let millis:")
        s = s.replace("pub fn reset","#[inline(never)]\n    pub fn reset")
        s += "\nfn main(){std::hint::black_box(Bucket::reset as fn(_,_,_));}\n"
        for option in ["-O","-Copt-level=2",*["-Ctarget-cpu="+cpu for cpu in
                      ("x86-64-v3","haswell","znver2","x86-64-v2","skylake","generic","znver4")]]:
            yield (f"by_value={by_value} early={early} {op}","yes",option),s


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save",action="store_true")
    args = parser.parse_args()
    img = o.elf.load_image(expected=TARGET)
    a,b = img.exact_fde(0x469b7e0)
    raw = img.blob[img.offset(a):img.offset(a)+b-a]
    lib = dependency()
    out = OUTDIR/"clock"
    out.mkdir(exist_ok=True,parents=True)
    src, obj = out/"bucket.rs", out/"bucket.o"
    observations, bodies = [],{}
    for (description,overflow,option),source in variants():
        src.write_text(source)
        opts = ["--crate-type=lib"] if description=="library" else ["-Ccodegen-units=1","-Crelocation-model=pie"]
        if option.startswith("-Ctarget"):
            opts.append("-O")
        opts.extend([option,"-Coverflow-checks="+overflow])
        subprocess.run(["rustc","+1.95.0","--edition=2021","--emit=obj",*opts,
                        "-L",f"dependency={lib.parent}","--extern",f"chrono={lib}",
                        src,"-o",obj],check=True)
        (body,relocs), = [(body,relocs) for names,body,relocs in object_functions(obj.read_bytes())
                          if any("5reset17h" in name for name in names)]
        check(body!=raw and not relocs,"reassess probe")
        key = digest(body)
        observations.append(dict(description=description,options=opts,body=key))
        if key not in bodies:
            unequal = [i for i,(x,y) in enumerate(zip(body,raw)) if x!=y]
            bodies[key] = dict(raw=body.hex(),length=len(body),relocations=relocs,
                               unequal_common_offsets=unequal)
    record = dict(target=TARGET,start=hex(a),end=hex(b),raw=raw.hex(),masks=[],
                  variants=observations,bodies=bodies)
    text = json.dumps(record,indent=2)+"\n"
    p = HERE/"negative.json"
    if args.save:
        p.write_text(text)
    check(p.read_text()==text,"archive")
    print(len(observations),"builds,",len(bodies),"different FUNC bodies, no raw match")
    print(b-a,"target bytes vs",sorted({item["length"] for item in bodies.values()}))
    print("Default library",bodies[observations[0]["body"]]["length"],"bytes")


if __name__=="__main__":
    main()
