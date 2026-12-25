"""Inspect exact #115 FDEs, public compiler forms and selected operands."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

import capstone

if not __debug__:
    raise SystemExit("Assertions required")
sys.path.insert(0,"tools")
import unwind_compare_115 as unwind

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
NAMES = {
    0x60dec10:"static_initialization_and_destruction",0x60e1e20:"sub_I_block_based_table_factory.cc",
    0x61aca00:"sub_I_table_properties.cc",0x6186e30:"ReadTablePropertiesHelper",
    0x60f4840:"NumRestarts",0x60f48a0:"IndexType",0x60f4a00:"BlockC2",
    0x60fc480:"DataBlockIter14SeekForGetImpl",0x60ff3b0:"BlockBasedTable16NewIndexIterator",
    0x60ff730:"PrefixExtractorChanged",0x6101730:"CreateIndexReader",
    0x610a100:"BlockBasedTable3Get",0x611fb10:"BlockBasedTable4Open",
    0x6129c10:"BlockBuilder6Finish",0x612ca80:"HashIndexBuilder3Add",
    0x612ce30:"DataBlockHashIndex10Initialize",0x612ce50:"DataBlockHashIndex6Lookup",
    0x612ce90:"27PackIndexType",0x612ceb0:"UnPackIndexType",
    0x6142740:"HashIndexReader11NewIterator",0x6142be0:"HashIndexReader6Create",
    0x6147ad0:"HashIndexBuilder6Finish",
}
KEYS = [
    (0x6507400,0x60e1878,"rocksdb.hashindex.prefixes",0x60e187f,0x60e1889,[0x6142d1e,0x6147b41]),
    (0x65073e0,0x60e18a0,"rocksdb.hashindex.metadata",0x60e18a7,0x60e18b1,[0x6142e9d,0x6147be6]),
    (0x65084a0,0x61acdbe,"rocksdb.prefix.extractor.name",0x61acdc5,0x61acdcf,[0x61886db]),
]
CALLS = {
    0x60e1e24:0x60dec10,0x60f487d:0x612ceb0,0x60f48da:0x612ceb0,
    0x60f4abe:0x60f4840,0x60f4ac9:0x60f48a0,0x60f4c77:0x612ce30,
    0x60fc4d9:0x612ce50,0x60fc6e9:0x60fa350,0x61017d4:0x6142be0,
    0x61019e2:0x61295c0,0x610a5eb:0x60ff3b0,0x610a90d:0x60fc480,
    0x610bc97:0x60ff730,0x6120761:0x61ca3d0,0x6129c9f:0x612ce90,
    0x6129d3b:0x612cc80,0x612caca:0x61c34a0,0x612ce6c:0x61c34a0,
    0x61429b3:0x60f5600,0x6142d44:0x61841a0,0x6142eb8:0x61841a0,
    0x6143240:0x61572d0,0x6143810:0x61572d0,0x614398d:0x612c5b0,
    0x6147b1d:0x6129c10,
}
SLOTS = {0x63f39e0:0x60e1e20,0x63f3af8:0x61aca00}
RANGES = [
    (0x60f4860,0x60f4886),(0x60f48b8,0x60f48e4),(0x60f4c77,0x60f4c9b),
    (0x60fc4c3,0x60fc50d),(0x60fc6c0,0x60fc6f3),(0x60fc800,0x60fc816),
    (0x60ff3b0,0x60ff3ca),(0x60ff74a,0x60ff779),(0x610177b,0x61017d9),
    (0x6101a48,0x6101aa0),(0x610a55f,0x610a5f0),(0x610bc8d,0x610bca4),
    (0x6129d23,0x6129d40),(0x612ca95,0x612cacf),(0x612ce30,0x612cece),
    (0x6142950,0x61429b8),(0x6142cf0,0x6142d6c),(0x6142eb8,0x6142f55),
    (0x6143240,0x6143300),(0x6143810,0x614398e),
]
SITES = [0x614275a,0x6101a5c]
def digest(data):
    return sha256(data).hexdigest()


def encoded(obj):
    return (json.dumps(obj,indent=1,sort_keys=True)+"\n").encode()


def trace():
    elf = unwind.load_target()
    assert unwind.SHA256 == TARGET
    decoder = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    fields,insns,origin,inputs = {},{},{},{}
    for source in ("rocksdb-snappy-source-link","rocksdb-snappy-text-tail"):
        folder=ITEMS/("RE-002-node115-"+source)
        record=folder/"linked-comparison.json"
        binary=folder/"linked-code.bin"
        data=json.loads(record.read_bytes())
        blob=binary.read_bytes()
        assert data["target_sha256"]==TARGET and digest(blob)==data["code_sha256"]
        inputs[source]=[digest(record.read_bytes()),digest(blob)]
        for row in data["records"]:
            start=row["start"]
            if start not in NAMES or start in origin:
                continue
            form,=[f for f in row["builds"] if NAMES[start] in f["symbol"]]
            fde=elf.fdes[start]
            assert row["end"]==fde["end"] and row["fde"]==fde["fde"]
            n=row["end"]-start
            code=blob[row["offset"]:row["offset"]+n]
            assert code==elf.body(start,n) and digest(code)==row["sha256"]
            origin[start]=dict(symbol=form["symbol"],source=source,offset=row["offset"],
                               size=n,fde=hex(fde["fde"]),sha256=digest(code))
            for offset,kind,sym,dest,addend in form["fields"]:
                fields[start+offset]=(kind,sym,dest,addend)
            end=start
            for pc,size,op,args in decoder.disasm_lite(code,start):
                assert pc==end
                insns[pc]=(start,op,args,code[pc-start:pc-start+size])
                end+=size
            assert end==row["end"]
    assert origin.keys()==NAMES.keys(), [hex(k) for k in NAMES.keys()-origin.keys()]
    relocations={}
    section=elf.secs[".rela.dyn"]
    content=elf.data[section["offset"]:section["offset"]+section["size"]]
    for slot,kind,address in struct.iter_unpack("<QQq",content):
        if kind==8 and slot in SLOTS:
            assert slot not in relocations
            relocations[slot]=address
    assert relocations==SLOTS
    selected=set(SITES)
    for first,stop in RANGES:
        assert first in insns
        selected.update(pc for pc in insns if first<=pc<stop)
    refs,labels={},{}
    def operand(pc,goal=None):
        _,op,args,raw=insns[pc]
        assert (op=="lea" and len(raw)==7 and "rip" in args) or (
            op in ("call","jmp") and raw[0] in (0xe8,0xe9) and len(raw)==5)
        kind,sym,dest,addend=fields[pc+len(raw)-4]
        actual=pc+len(raw)+struct.unpack("<i",raw[-4:])[0]
        assert kind in (2,4,42) and actual==dest+addend+4,(hex(pc),sym,kind,hex(actual),dest,addend)
        assert goal is None or goal==actual, (hex(pc),hex(goal),hex(actual))
        altered=bytearray(raw[-4:])
        altered[0]^=1
        assert pc+len(raw)+struct.unpack("<i",altered)[0]!=actual
        selected.add(pc)
        refs[hex(pc)]=[kind,sym,hex(dest),addend,hex(actual)]
        return actual

    def literal(pc,name):
        addr=operand(pc)
        sec=elf.secs[".rodata"]
        off=addr-sec["address"]
        want=name.encode()+b"\0"
        assert 0<=off<=sec["size"]-len(want)
        start=sec["offset"]+off
        assert elf.data[start:start+len(want)]==want
        labels[name]=hex(addr)

    for pc,target in CALLS.items():
        operand(pc,target)
    for dest,pc,name,lit,call,users in KEYS:
        operand(pc,dest)
        literal(lit,name)
        operand(call)
        for user in users:
            operand(user,dest)
    raw=["pc\towner\tinstruction"]
    for pc in sorted(selected):
        start,op,args,_=insns[pc]
        raw.append(f"{pc:#x}\t{start:#x}\t{(op+' '+args).strip()}")
    return (dict(target=TARGET,inputs=inputs,bodies={hex(k):v for k,v in origin.items()},
                 slots={hex(k):hex(v) for k,v in relocations.items()},
                 references=refs,literals=labels,instructions=len(selected)),
            ("\n".join(raw)+"\n").encode())


if __name__=="__main__":
    obj,rows=trace()
    (HERE/"records.json").write_bytes(encoded(obj))
    (HERE/"instructions.tsv").write_bytes(rows)
    print("FDEs",len(obj["bodies"]),"operands",len(obj["references"]),
          "literals",len(obj["literals"]),"instructions",obj["instructions"])
