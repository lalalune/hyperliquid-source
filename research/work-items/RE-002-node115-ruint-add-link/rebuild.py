"""Rebuild the two unregistered ruint::Uint<256,4>::overflowing_add candidates."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT/"tools"))
from fde_extents import eh_frame_records

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REGISTRY = "f432db0858df29a16f90833e0eaf449b66076f2895a1592e40d846d6366cb330"
MACRO = "ruint-macro-1.2.1"
ARCHIVES = {
    MACRO: "48fd7bd8a6377e15ad9d42a8ec25371b94ddc67abe7c8b9127bec79bebaaae18",
    "ruint-1.18.0": "0298da754d1395046b0afdc2f20ee76d29a8ae310cd30ffa84ed42acba9cb12a",
    "ruint-1.21.1": "a0de3fa9b4dac39cc2bd65679bacf9f531899d933605e2963b40c2129cdb55f2"
}
RUSTC = ["rustc","+1.95.0"]
FLAGS = ["-Copt-level=3","-Coverflow-checks=yes","--target=x86_64-unknown-linux-gnu"]


def require(ok,message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def unpack(tmp,cache):
    for name,h in ARCHIVES.items():
        paths = [p for p in cache.rglob(name+".crate") if digest(p.read_bytes())==h]
        require(paths,"missing authenticated package "+name)
        source = sorted(paths)[0].read_bytes()
        with tarfile.open(fileobj=BytesIO(source)) as tf:
            tf.extractall(tmp,filter="data")


def section_bytes(path,role):
    elf = ELFFile(BytesIO(path.read_bytes()))
    rel = elf.get_section_by_name(".rela."+role)
    entry, = [r for r in rel.iter_relocations() if r["r_info_type"] in (1,4)]
    sym = elf.get_section(rel["sh_link"]).get_symbol(entry["r_info_sym"])
    sec = elf.get_section(sym["st_shndx"])
    name = sec.name.removeprefix(".text.")
    fn, = [s for s in elf.get_section_by_name(".symtab").iter_symbols() if s.name==name]
    require(fn["st_size"]==sec["sh_size"] and fn["st_value"]==0 and
            elf.get_section_by_name(".rela"+sec.name) is None,"complete relocation-free method")
    return name,sec.data()


def build(tmp,version):
    version_root = tmp/version
    out = tmp/(version+"-build")
    out.mkdir()
    subprocess.run(RUSTC+FLAGS+["--crate-type=rlib","--edition=2024","--crate-name=ruint",
                   str(version_root/"src/lib.rs"),"--extern","ruint_macro="+str(tmp/"libruint_macro.so"),
                   "--out-dir",str(out)],check=True)
    base = RUSTC+FLAGS+["--crate-name=arithmetic_check","--crate-type=lib","--edition=2021",
                        "--extern","ruint="+str(out/"libruint.rlib"),"-L","dependency="+str(tmp)]
    ir = out/"names.ll"
    subprocess.run(base+[str(PACKET/"direct.rs"),"--emit=llvm-ir","-Cno-prepopulate-passes","-o",str(ir)],check=True)
    names = sorted(re.findall(r'^define internal .*?@"(_ZN5ruint3add[^"]*15overflowing_add17h[0-9a-f]+E)"',
                              ir.read_text(encoding="utf-8"),re.MULTILINE))
    require(len(names)==2,"both compiler-generated method names")
    variants = {}
    for probe,file in (("normal","direct"),("outlined","direct"),("adapter","local"),("address","add")):
        output = out/(probe+".o")
        extra = ["-Cllvm-args=--force-attribute="+name+":noinline" for name in names] if probe=="outlined" else []
        subprocess.run(base+[str(PACKET/(file+".rs")),"--emit=obj","-o",str(output)]+extra,check=True)
        if probe=="normal":
            elf = ELFFile(BytesIO(output.read_bytes()))
            require(not any("15overflowing_add" in sec.name for sec in elf.iter_sections()),"default inlining")
            variants["inline_caller"] = "caller",elf.get_section_by_name(".text.caller").data()
            continue
        roles = ("data.rel.ro.FOUR","data.rel.ro.SHORT") if probe=="address" else ("text.caller","text.short")
        for bits,role in zip((256,255),roles):
            name,b = section_bytes(output,role)
            if probe!="adapter":
                require(name in names,"named ruint method")
            variants[probe+str(bits)] = name,b
    target = variants["outlined256"][1]
    require(target==variants["adapter256"][1] and len(target)==49,"separate default adapter")
    report = {}
    for kind,(name,b) in sorted(variants.items()):
        mismatch = abs(len(b)-len(target))+sum(x!=y for x,y in zip(b,target))
        require((mismatch==0)==(kind in ("outlined256","adapter256")),"control result")
        report[kind] = dict(symbol=name,length=len(b),sha256=digest(b),raw=b.hex(),mismatches=mismatch)
    return target,dict(source_sha256=digest((version_root/"src/add.rs").read_bytes()),probes=report)


def compile_methods(cache):
    compiler = subprocess.check_output(RUSTC+["--version"],text=True).strip()
    require(compiler=="rustc 1.95.0 (59807616e 2026-04-14)","compiler")
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        unpack(tmp,cache)
        subprocess.run(RUSTC+["--crate-name=ruint_macro","--crate-type=proc-macro","--extern","proc_macro",
                       "--edition=2021",str(tmp/MACRO/"src/lib.rs"),"--out-dir",str(tmp)],check=True)
        variants = {v:build(tmp,v) for v in ARCHIVES if v!=MACRO}
    common, = {b for b,_ in variants.values()}
    return common,dict(compiler=compiler,archives=ARCHIVES,builds={v:r for v,(b,r) in variants.items()})


def compare(args):
    common,evidence = compile_methods(args.cache)
    registry = args.registry.read_bytes()
    require(digest(registry)==REGISTRY,"pinned baseline")
    rows = {r["start"]:r for r in json.loads(registry)["windows"]}
    del registry
    node = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(digest(node)==TARGET,"node #115")
    section = ELFFile(BytesIO(node)).get_section_by_name(".text")
    code = section.data()
    bias = section["sh_addr"]
    frames = {r["start"]:r for r in eh_frame_records(node)[1]}
    hits = []
    i = -1
    while (i:=code.find(common,i+1))>=0:
        hits.append(i+bias)
    require(hits==[0x29fc880,0x4fb12f0],"two unmasked hits in .text")
    records = []
    archive = bytearray()
    for v in hits:
        f = frames[v]
        stop = v+len(common)
        require(f["end"]==stop and f["lsda"] is None and
                all(r["end"]<=v or r["start"]>=stop for r in rows.values()),"disjoint new FDE")
        following = (stop+15)&~15
        require(code[stop-bias:following-bias]==bytes([0xcc])*15,"alignment fill")
        r = rows[following]
        proof = r["source"]
        native = code[following-bias:r["end"]-bias]
        buf = (ROOT/proof["path"]).read_bytes()
        require(r["label"].startswith("ruint ") and "Debug" in r["label"] and
                len(native)==1052 and r["end"]==frames[following]["end"] and
                digest(native)==r["target_body_sha256"]==proof["body_sha256"] and
                buf[proof["offset"]:proof["offset"]+len(native)]==native,"independent next FDE")
        actual = code[v-bias:stop-bias]
        wrong = code[v-bias+1:stop-bias+1]
        mismatches = sum(a!=b for a,b in zip(common,wrong))
        require(common==actual and mismatches,"raw comparison and shifted rejection")
        records.append(dict(id=f"node115-ruint-add-{v:x}",va=v,length=len(common),offset=len(archive),
                            dependency="vendored-crates",crate="ruint",symbol="Uint<256,4>::overflowing_add",
                            fde=f["fde"],control_mismatches=mismatches,fields=[],
                            linked_sha256=digest(common),unlinked_sha256=digest(common),
                            target_body_sha256=digest(actual),after_raw_equal_bytes=len(common),
                            following=dict(va=following,id=r["id"],sha256=digest(native))))
        archive.extend(common)
    report = dict(target_sha256=TARGET,baseline_sha256=REGISTRY,records=records,**evidence)
    return {"linked-code.bin":bytes(archive),
            "linked-comparison.json":(json.dumps(report,indent=2,sort_keys=True)+"\n").encode()}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry",type=Path)
    parser.add_argument("--cache",type=Path,default=Path.home()/".cargo/registry/cache")
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
