"""RE-011 #3918. Follow the cleanup call out of the Alloy RPC constructor. MIT."""
from collections import Counter
from io import BytesIO
import json
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess as sp
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
CALLER = ITEMS/"RE-011-evm-rpc-transaction-16ef450"
probe = runpy.run_path(str(CALLER/"census.py"))
base, tx, q, v, check = [probe[k] for k in ("base","tx","q","v","check")]
DROP = 0x16f2520
TX = 0x16f41f0
SIDECAR = 0x16f4700
OLD = "34766972357928de847af04ac121cf7baa7d85582cd969f9a7a851394ee55e55"


def build(root, old, units):
    cargo = ["cargo", "+1.95.0"]
    src = ITEMS/"RE-011-i3924-eth-rpc-json-writers/crate"
    (root/"src").mkdir(exist_ok=True)
    shutil.copyfile(CALLER/"roots.rs",root/"src/main.rs")
    for name, sha in probe["INPUTS"].items():
        data = (src/name).read_bytes()
        check(tx["sha"](data) == sha, name)
        (root/name).write_bytes(data)
    if old:
        sp.run([*cargo,"update","--offline","-p","bytes","--precise","1.11.1"],cwd=root,check=True)
        check(tx["sha"]((root/"Cargo.lock").read_bytes()) == OLD, "lock delta")
    meta = json.loads(sp.check_output([*cargo,"metadata","--offline","--locked","--format-version=1",
                                       "--filter-platform","x86_64-unknown-linux-gnu"],cwd=root))
    dep, = [Path(p["manifest_path"]).parent for p in meta["packages"]
            if p["name"] == "alloy-rpc-types-eth" and p["version"] == "2.1.1"]
    env = dict(os.environ, RUSTFLAGS=f'--remap-path-prefix={dep}={probe["VENDOR"]}')
    dest = root/"target/release/deps"
    before = set(dest.glob("ev-*.ev.*rcgu.o"))
    sp.run([*cargo,"rustc","--offline","--locked","--release","-j5","--target-dir","target",
            "--","-Csave-temps",f"-Ccodegen-units={units}"],cwd=root,env=env,check=True)
    objects = [p.read_bytes() for p in set(dest.glob("ev-*.ev.*rcgu.o"))-before]
    data, = [d for d in objects if q.object_function(d,"16from_transaction17h")]
    return data


def follow(data):
    caller = q.object_function(data,"16from_transaction17h")
    check(bytes.fromhex(caller["hex"]) == (CALLER/"bodies.bin").read_bytes(), "caller bytes")
    field, = [r for r in caller["relocations"] if r["offset"] == 450]
    symbol = field["object_symbol"]
    check(field["kind"] == 4 and field["addend"] == -4 and symbol.startswith(".text.")
          and "Recovered" in symbol and "TxEip4844Variant" in symbol, "local destructor")
    return symbol[6:]


def frames(elf, name, image, at):
    fde = image.extent(at)
    if at != DROP:
        return base["frames"](elf,name,image,fde)
    fields = {i:(k,s.name,a) for i,k,s,a in tx["relocations"](elf,".eh_frame")}
    pc, = [i for i,x in fields.items() if x == (2,".text."+name,0)]
    check(fields[pc+9] == (2,".gcc_except_table."+name,0), "LSDA field")
    raw = elf.get_section_by_name(".eh_frame").data()[pc-8:]
    raw = raw[:4+int.from_bytes(raw[:4],"little")]
    ptr = fde["fde"]
    other = image.read(ptr,4+int.from_bytes(image.read(ptr,4),"little"))
    check(raw[12:17] == other[12:17] == struct.pack("<IB",989,4), "unwind range")
    check(raw[21:].rstrip(b"\0") == other[21:].rstrip(b"\0") and
          raw[21:] == other[21:]+bytes(4), "terminal DW_CFA_nop")
    cie = base["packet"]["source_cie"](elf,name)
    target = image.read(fde["cie"],len(cie))
    check(cie == target[:19]+bytes(4)+target[23:] and
          fde["cie"]+19+struct.unpack_from("<i",target,19)[0] == 0x64efa28, "CIE")
    lsda = elf.get_section_by_name(".gcc_except_table."+name).data()
    check(image.read(fde["lsda"],len(lsda)) == lsda,"exception table")
    return dict(fde=fde,object_cie=cie.hex(),target_cie=target.hex(),object_fde=raw.hex(),
                target_fde=other.hex(),lsda=lsda.hex())


def measure(image, data):
    elf = tx["ELFFile"](BytesIO(data))
    caller = q.object_function(data,"16from_transaction17h")
    name = follow(data)
    result = q.compare(image,probe["AT"],caller)
    check(result["symbol_to_target"][".text."+name] == [hex(DROP)], "call binding")
    dyn = tx["ELFFile"](BytesIO(image.data)).get_section_by_name(".rela.dyn")
    rel = {a:b for a,k,b in struct.iter_unpack("<QQq",dyn.data()) if k == 8}
    slots = {0x640bb70:0x442e47,0x64df4a0:0x635de30,0x64df6b8:0x1680e80,
             0x64df4c0:0x1680cab,0x64efa28:0x5cad7b0}
    check(all(rel[a]==b for a,b in slots.items()), "dynamic pointers")
    names = {DROP:name}
    records = []
    for at in (DROP,TX,SIDECAR):
        name = names[at]
        obj = q.object_function(data,name)
        body = bytes.fromhex(obj["hex"])
        fde = image.extent(at)
        check(len(body) == fde["end"]-at,"full extent")
        result = q.compare(image,at,obj)
        check(not result["unmasked_unequal_offsets"] and result["each_symbol_one_destination"]
              and result["distinct_symbols_distinct_destinations"], "body and bindings")
        fields = obj["relocations"]
        check(result["masked_bytes"] == len(fields)*4, "field overlap")
        check(result["data_literals_unequal"] == int(at == DROP), "literal")
        edges = []
        tables = []
        for r in fields:
            off, key = r["offset"], r["object_symbol"]
            check(r["width"]==4 and r["addend"]==-4 and body[off:off+4]==bytes(4),"operand")
            addr = int(result["symbol_to_target"][key][0],16)
            if addr in (TX,SIDECAR):
                check(r["kind"]==4 and key.startswith(".text.") and
                      ("TxEip4844" if addr==TX else "BlobTransactionSidecar") in key, "child")
                names[addr] = key[6:]
                edges.append(addr)
            elif addr == 0x47d46c:
                check(key == ".rodata."+name and r["kind"]==2, "drop table")
                tables.append(base["packet"]["table"](image,elf,name,at,addr,4))
            elif addr in (0x47d8d2,0x640bb70):
                check(r["kind"]==2 and bytes.fromhex(r["data"]) == image.read(addr,len(r["data"])//2),
                      "panic data")
                if addr==0x640bb70:
                    (i,k,s,add),=tx["relocations"](elf,key)
                    n=int.from_bytes(image.read(addr+8,8),"little")
                    check((i,k)==(0,1) and s.data()[add:add+n]==image.read(rel[addr],n),"panic filename")
            else:
                tag = {0x64df4a0:"_rjem_sdallocx",0x64df6b8:"panic_fmt",
                       0x64df4c0:"panic_in_cleanup",0x63f0a50:"_Unwind_Resume"}[addr]
                check(tag in key and r["kind"]==(4 if addr==0x63f0a50 else 9), "external call")
        check(edges == ([TX,TX,SIDECAR,SIDECAR] if at==DROP else []), "child sequence")
        check(len(tables)==int(at==DROP), "dispatch")
        row = dict(start=at,end=fde["end"],symbol=name,source_hex=body.hex(),
                   target_hex=image.read(at,len(body)).hex(),relocations=fields,comparison=result,
                   unwind=frames(elf,name,image,at),tables=tables)
        records.append(row)
    return dict(target_sha256=v.TARGET_SHA,constructor=caller,records=records,
                slots={hex(a):hex(b) for a,b in slots.items()})


def main():
    image = v.Image(v.TARGET.read_bytes())
    fdes = v.eh_frame_records(image.data,image.sections)[1]
    counts = Counter(r["start"] for r in fdes)
    index = {r["start"]:r for r in fdes}
    check(all(counts[a] == 1 for a in (probe["AT"],DROP,TX,SIDECAR)), "unique FDEs")
    image.extent = index.__getitem__
    print("RE-011 #3918",v.TARGET_SHA)
    for run in range(2):
        with tempfile.TemporaryDirectory(dir="work") as d:
            root = Path(d).resolve()
            if run == 0:
                for old,units in [(False,16),(True,1)]:
                    data = build(root,old,units)
                    candidate = q.object_function(data,follow(data))
                    n = len(candidate["hex"])//2
                    print("Control", "1.11.1" if old else "1.12.2",units,"CGUs",n)
                    check(n == 985 and n != index[DROP]["end"]-DROP, "control")
            data = build(root,True,16)
            doc = measure(image,data)
            encoded = (json.dumps(doc,indent=2, sort_keys=True)+"\n").encode()
            if run == 0:
                first = encoded
            else:
                base["prior"]["replay"](first,encoded)
    for row in doc["records"]:
        c = row["comparison"]
        n = row["end"]-row["start"]
        print("Two builds",hex(row["start"]),hex(row["end"]),c["raw_equal_bytes"],"/",n,
              "raw",n-c["masked_bytes"],"outside",len(row["relocations"]),"fields")
    row = doc["records"][0]
    base["packet"]["controls"](image,row,bytes.fromhex(row["source_hex"]))
    out = HERE/"records.json"
    if sys.argv[1:]==["--write"]:
        out.write_bytes(first)
    base["prior"]["replay"](out.read_bytes(),first)
    print("records.json",tx["sha"](out.read_bytes()))


if __name__ == "__main__":
    main()
