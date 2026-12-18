"""Place the book diagnostics using caller pairs and nearby code references."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = "research/work-items/" + HERE.name
sys.path.insert(0, str(ROOT / "tools"))
import byte_windows_io
import fde_extents

NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Paired decoder and error-reporting FDEs. The two chains must converge.
PATHS = {
    "book": ((0x49c4280,0x588b200), (0x4ad3210,0x58822b0)),
    "half": ((0x4a70d20,0x58815b0), (0x4bea210,0x58852b0)),
    "slab": ((0x47ad9e0,0x5881060), (0x47bdd50,0x5884e70)),
    "orders": ((0x47ffe40,0x58df230), (0x4800900,0x58df1a0)),
    "untriggered": ((0x47ec8b0,0x59194c0), (0x47f3fb0,0x5919440)),
    "entry": ((0x58ca5c0,0x591e5a0), (0x58cf3e0,0x591e520)),
    "gated": ((0x49cba40,0x59efae0), (0x4af1510,0x59f05c0)),
    "trigger": ((0x4811d20,0x5a239d0), (0x4812030,0x5a23950)),
    "waiting": ((0x4925b20,0x59f1540), (0x4bbe170,0x59f1370)),
    "schedule": ((0x48f8db0,0x59f08d0), (0x4a0da80,0x59f0090)),
    "tracker": ((0x48d49d0,0x59f20d0), (0x48fa0e0,0x59f2240)),
    "triggered": ((0x49d8030,0x59f1780), (0x4b70950,0x59f0f40)),
    "trailing": ((0x4b8b2c0,0x59f07d0), (0x4bbc9a0,0x59f0320)),
}


def check(ok, what):
    if not ok:
        raise ValueError(what)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build():
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        tmp = Path(tmp)
        (tmp/"expected.rs").write_bytes((HERE/"expected.rs").read_bytes())
        cmd = ["rustc", "+1.95.0", "--edition", "2024", "expected.rs"]
        subprocess.run(cmd+["--test","-o","host"], cwd=tmp, check=True)
        log = subprocess.check_output(["./host","--test-threads=1"], cwd=tmp)
        check(b"1 passed" in log, "host test")
        subprocess.run(cmd+["--crate-type", "rlib", "--emit=obj", "-Copt-level=3",
                            "-Coverflow-checks=yes"], cwd=tmp, check=True)
        return (tmp/"expected.o").read_bytes()


def extract(obj):
    elf = ELFFile(io.BytesIO(obj))
    table = elf.get_section_by_name(".symtab")
    frame = elf.get_section_by_name(".eh_frame").data()
    offsets = {table.get_symbol(r["r_info_sym"])["st_shndx"]:r["r_offset"]-8
               for r in elf.get_section_by_name(".rela.eh_frame").iter_relocations()
               if r["r_info_type"] == 2 and r["r_addend"] == 0}
    result = {}
    for name in PATHS:
        sym, = table.get_symbol_by_name(name)
        idx = sym["st_shndx"]
        sec = elf.get_section(idx)
        check(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0 and
              sec.name == ".text."+name and sym["st_size"] == sec.data_size == 25, "STT_FUNC")
        rel = elf.get_section_by_name(".rela"+sec.name)
        r, = rel.iter_relocations()
        check(rel["sh_info"] == idx and (r["r_offset"],r["r_info_type"],r["r_addend"]) ==
              (14,2,-4) and sec.data()[14:18] == bytes(4), "PC32")
        sym = table.get_symbol(r["r_info_sym"])
        pool = elf.get_section(sym["st_shndx"])
        check(pool.name.startswith(".rodata") and sym["st_value"] == 0, "description section")
        check(len(pool.data()) == struct.unpack_from("<I",sec.data(),19)[0], "length")
        off = offsets[idx]
        size,back,pc,n = struct.unpack_from("<IIII",frame,off)
        check(size in (16,20) and off+4-back == pc == 0 and n == 25 and
              not any(frame[off+16:off+4+size]), "frame")
        result[name] = sec.data(),pool.data(),frame[off:off+4+size]
    return frame[:24],result


def load(data):
    sections = {}
    elf = ELFFile(io.BytesIO(data))
    for name in (".rodata",".text",".data.rel.ro",".eh_frame"):
        s = elf.get_section_by_name(name)
        sections[name] = s["sh_addr"],s.data()
    relative = {a:d for a,k,d in struct.iter_unpack("<QQq",elf.get_section_by_name(".rela.dyn").data())
                if k == 8}
    fdes = {f["start"]:f for f in fde_extents.eh_frame_records(data)[1]}
    return sections,relative,fdes


def read(sections, section, va, n):
    base,b = sections[section]
    i = va-base
    check(i >= 0 and i+n <= len(b), "section bounds")
    return b[i:i+n]


def predict(sections,relative,fdes,compiled):
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    ro,pool = sections[".rodata"]
    def decode(a):
        n = fdes[a]["end"]-a
        check(n != 25,"held out")
        return md.disasm_lite(read(sections,".text",a,n),a)

    def leas(a):
        for i,n,m,s in decode(a):
            if m == "lea" and n == 7 and "[rip " in s:
                yield i,i+7+struct.unpack("<i",read(sections,".text",i+3,4))[0]

    def path(parent,helper):
        sites = [i for i,_,m,s in decode(parent) if m in ("call","jmp") and s == hex(helper)]
        check(sites, "parent edge")
        tables = []
        for site,v in leas(helper):
            if v+24 not in relative or v in relative:
                continue
            if read(sections,".data.rel.ro",v,24) == struct.pack("<QQQ",0,0,1):
                tables.append((site,v,relative[v+24]))
        check(len(tables) == 1,"single method")
        (site,v,a), = tables
        check(fdes[a]["end"]-a == 25,"Expected FDE")
        return dict(parent=parent,sites=sites,helper=helper,lea=site,vtable=v,method=a)

    links = {name:[path(*p) for p in pair] for name,pair in PATHS.items()}
    starts = set()
    for pair in links.values():
        l,r = pair
        check(l["vtable"] != r["vtable"] and l["method"] == r["method"], "convergence")
        starts.add(l["method"])
    check(len(starts) == len(PATHS), "duplicate")
    # Score distinct adjacent data addresses. Do not inspect any 25-byte code.
    neighborhood = {}
    for a,f in fdes.items():
        if f["end"]-a == 25 or not any(abs(a-b)<0x50000 for b in starts):
            continue
        for site,addr in leas(a):
            if ro <= addr < ro+len(pool):
                neighborhood.setdefault(addr,[]).append(site)
    predictions = {}
    for name,pair in links.items():
        a = pair[0]["method"]
        literal = compiled[name][1]
        scores = {}
        pos = pool.find(literal)
        while pos >= 0:
            d = ro+pos
            # A prefix of another reconstructed description is ambiguous.
            if not any(len(other)>len(literal) and other.startswith(literal) and
                       pool.startswith(other,pos) for _,other,_ in compiled.values()):
                scores[d] = len({v for v,sites in neighborhood.items() if 0<abs(v-d)<=512 and
                                 any(abs(s-a)<0x50000 for s in sites)})
            pos = pool.find(literal,pos+1)
        original = scores.copy()
        scores = {d:n for d,n in scores.items() if pool[d-ro-6:d-ro] != b"tuple "}
        best = max(scores.values())
        check(best > 0,"no neighbors")
        dest, = [d for d,n in scores.items() if n == best]
        witnesses = sorted((v,min(s for s in sites if abs(s-a)<0x50000))
                           for v,sites in neighborhood.items() if 0<abs(v-dest)<=512 and
                           any(abs(s-a)<0x50000 for s in sites))
        check(len(witnesses) == best,"neighbor count")
        predictions[name] = dict(start=a,paths=pair,literal=literal.decode(),scores=original,
                                 dest=dest,nearest=sorted(witnesses,key=lambda w:abs(w[0]-dest))[:4])
    return predictions


def place(raw, a, dest):
    check(len(raw) == 25 and raw[14:18] == bytes(4), "unplaced extent")
    return raw[:14]+struct.pack("<i",dest-4-a-14)+raw[18:]


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write",action="store_true")
    mode.add_argument("--register",action="store_true")
    args = parser.parse_args()
    data = NODE.read_bytes()
    check(sha(data) == SHA, "node digest")
    print(HERE.name, SHA, sys.version.split()[0], capstone.__version__, elftools.__version__)
    print(subprocess.check_output(["rustc","+1.95.0","-vV"], text=True).strip())
    obj = build()
    check(build() == obj, "object reproducibility")
    print("two object builds, two host tests",sha(obj))
    cie,compiled = extract(obj)
    sections,relative,fdes = load(data)
    predictions = predict(sections,relative,fdes,compiled)
    hidden = dict(sections)
    base,text = sections[".text"]
    masked = bytearray(text)
    for f in fdes.values():
        if f["end"]-f["start"] == 25 and base <= f["start"] < base+len(text):
            i = f["start"]-base
            masked[i:i+25] = bytes([0xcc])*25
    hidden[".text"] = base,bytes(masked)
    check(predict(hidden,relative,fdes,compiled) == predictions,"held-out code")
    for row in predictions.values():
        slot = row["paths"][0]["vtable"]+24
        saved = relative.pop(slot)
        try:
            predict(hidden,relative,fdes,compiled)
        except ValueError as err:
            check(str(err) == "single method", "unexpected rejection")
        else:
            raise ValueError("missing vtable method accepted")
        finally:
            relative[slot] = saved
    print("25-byte functions hidden, 13 missing-method controls passed")
    # Only now compare to target bodies and prior registrations.
    shard = json.loads((ROOT/"research/byte-windows/fp-orderbook.json").read_bytes())
    old = {w["start"]:w for w in shard["windows"]}
    changes = {}
    raw_bytes = bytearray()
    linked_bytes = bytearray()
    accepted = 0
    controls = 0
    for name,row in predictions.items():
        a = row["start"]
        raw,literal,frame = compiled[name]
        f = fdes[a]
        target = read(sections,".text",a,25)
        linked = place(raw,a,row["dest"])
        check(linked == target, f"prediction failed {name} {a:#x}")
        check(f["lsda"] is None and read(sections,".eh_frame",f["cie"],24) == cie,"CIE")
        target_frame = read(sections,".eh_frame",f["fde"],20)
        placed_frame = struct.pack("<IIi",16,f["fde"]+4-f["cie"],a-f["fde"]-8)+frame[12:20]
        check(target_frame == placed_frame,"CFI")
        check(len(frame) == 20 or frame[20:] == bytes(4), "CFI padding")
        first = max(row["scores"],key=row["scores"].get)
        if first != row["dest"]:
            check(name == "book" and place(raw,a,first) != target, "preliminary prediction")
            row["rejected_initial"] = dict(destination=first,body=place(raw,a,first).hex())
        for other in set(row["scores"]) | {item["dest"] for item in predictions.values()} | {row["dest"]+8}:
            if other != row["dest"]:
                check(place(raw,a,other) != target,"alternate literal")
                controls += 1
        for i in range(25):
            corrupt = bytearray(target)
            corrupt[i] ^= 1
            check(corrupt != linked,"mutant")
            controls += 1
        item = old[a]
        prior = item["prior_candidate"] if item["evidence"] == REL+"/records.json" else item
        check(prior["source"]["body_sha256"] == sha(raw) and prior["target_body_sha256"] == sha(linked)
              and prior["component"] == "orderbook" and prior["end"] == a+25 and prior["relocations"],"prior")
        src = dict(path=REL+"/placed.bin",encoding="binary",offset=len(linked_bytes),body_sha256=sha(linked))
        new = dict(prior, prior_candidate=prior, source=src, evidence=REL+"/records.json",
                   source_kind="first-party clean-room rebuild", relocations=None,
                   boundary_basis="Complete #115 FDE and rustc 1.95.0 STT_FUNC, dual vtable paths and PC32 placed by neighboring references")
        check(item in (prior,new),"concurrent placement")
        changes[new["id"]] = new
        count = sum(x==y for x,y in zip(raw,target))
        accepted += count
        row.update(frame=f,compiler_frame=frame.hex(),placed_frame=placed_frame.hex(),raw_equal=count,
                   offset=len(linked_bytes),raw_sha256=sha(raw),placed_sha256=sha(linked))
        raw_bytes.extend(raw)
        linked_bytes.extend(linked)
        print(name,hex(a),hex(f["end"]),[hex(path["vtable"]) for path in row["paths"]],
              hex(row["dest"]),row["scores"][row["dest"]],count,"-> 25")
    check("rejected_initial" in predictions["book"],"negative regression")
    print("raw",accepted,"placed",len(linked_bytes),"controls",controls)
    report = dict(node115=SHA,cie=cie.hex(),object_sha256=sha(obj),predictions=predictions,
                  relocation=dict(offset=14,kind=2,addend=-4),controls=controls)
    files = {"records.json":(json.dumps(report,indent=2)+chr(10)).encode(),
             "raw.bin":raw_bytes,"placed.bin":linked_bytes}
    for name,b in files.items():
        if args.write:
            (HERE/name).write_bytes(b)
        check((HERE/name).read_bytes() == b,name)
    if args.register:
        check(HERE == ROOT/REL and len(changes)==13,"registration")
        pins = json.loads((ROOT/"research/byte-windows.json").read_bytes())["evidence_sha256"]
        for name in (*files,"expected.rs","verify.py","README.md","offline.log"):
            pins[REL+"/"+name] = sha((HERE/name).read_bytes())
        byte_windows_io.replace_windows(ROOT, changes, evidence_sha256=pins)


if __name__ == "__main__":
    main()
