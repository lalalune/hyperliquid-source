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
    0x61051d0:"ReadPropertiesBlock",0x6186e30:"ReadTablePropertiesHelper",
    0x6183f20:"FindOptionalMetaBlock",0x6185140:"PropertyBlockBuilderC2",
    0x618abc0:"sub_I_meta_blocks.cc",0x61a4e50:"sub_I_sst_file_writer.cc",
    0x61aca00:"sub_I_table_properties.cc",0x61bd720:"BytewiseComparatorImpl4Name",
    0x61be810:"BytewiseComparatorEv",0x61bdd50:"BytewiseComparatorImpl7Compare",
    0x60f50c0:"NewDataIterator",0x60f5600:"NewIndexIterator",
    0x60f5b70:"FindKeyAfterBinarySeek",0x60f9ef0:"BinarySeek",0x60f5f30:"ParseNextIndexKey",
}
# (destination, instruction taking address of destination, literal,
# instruction taking address of literal, initialization call, reader refs)
KEYS = [
    (0x65080e0,0x618abfb,"rocksdb.properties",0x618ac02,0x618ac0c,[0x6105217,0x6183faf]),
    (0x65080c0,0x618ac26,"rocksdb.stats",0x618ac2d,0x618ac37,[0x6184081]),
    (0x6507460,0x60e1800,"rocksdb.block.based.table.index.type",0x60e1807,0x60e1811,[0x61053b5]),
    (0x65086e0,0x61acb36,"rocksdb.index.key.is.user.key",0x61acb3d,0x61acb47,[0x6187692]),
    (0x65086c0,0x61acb5a,"rocksdb.index.value.is.delta.encoded",0x61acb61,0x61acb6b,[0x61876ac]),
    (0x65084e0,0x61acd76,"rocksdb.comparator",0x61acd7d,0x61acd87,[0x61886b9,0x6189425]),
    (0x6508340,0x61a4e8b,"rocksdb.external_sst_file.version",0x61a4e92,0x61a4e9c,[0x610541c]),
    (0x6508320,0x61a4eb6,"rocksdb.external_sst_file.global_seqno",0x61a4ebd,0x61a4ec7,[0x610544f,0x6187ee5]),
]
CALLS = {
    0x60e1e24:0x60dec10,0x6105254:0x6183f20,0x61056be:0x6186e30,
    0x61053f0:0x60fd3d0,0x6105440:0x60fd3d0,0x610545d:0x60fd3d0,
    0x618402e:0x63f0aa0,0x6184074:0x63f0aa0,0x618411e:0x63f0aa0,
    0x6184058:0x6167e30,0x6185174:0x6129a00,0x618517c:0x61be810,
    0x6187de0:0x61be810,0x6187f43:0x61bd540,0x618859d:0x63f0aa0,
    0x6189947:0x61537c0,0x618a404:0x61537c0,0x61bdd78:0x63f0aa0,
}
SLOTS = {
    0x63f39e0:0x60e1e20,0x63f3ab0:0x618abc0,0x63f3af0:0x61a4e50,0x63f3af8:0x61aca00,
    0x64d7038+0x70:0x61bd720,0x64d7038+0xf8+0x10:0x61bdd50,
}
# The row stream preserves every decoded instruction in each selected interval.
RANGES = [
    (0x6183f9d,0x6183fc5),(0x618401b,0x618405e),(0x618406f,0x6184082),
    (0x61840a4,0x61840e0),(0x618411e,0x6184143),(0x6185157,0x6185182),
    (0x61be86a,0x61be8a3),(0x61bdd5a,0x61bdd90),
    (0x6187692,0x61876ad),(0x6187de0,0x6187e46),(0x6187ee5,0x6187efb),
    (0x6187f3d,0x6187f6e),(0x6188590,0x61885bc),(0x618924b,0x618928a),
    (0x61899bc,0x61899ca),(0x618a365,0x618a374),(0x618a3bb,0x618a405),
    (0x61053b5,0x61054c6),(0x61057f0,0x6105804),(0x6105838,0x610583e),
    (0x61058c0,0x61058e4),(0x61059b0,0x61059c0),
    (0x60f5744,0x60f5766),(0x60f5aae,0x60f5ab7),(0x60f6114,0x60f612f),
    (0x60f5c9c,0x60f5cb3),(0x60f5d2a,0x60f5d44),
    (0x60fa0c0,0x60fa0e0),(0x60fa170,0x60fa192),
]
SITES = [0x6183f6f,0x6183fd5,0x6187294,0x6187720,0x6188a0d,0x61051ea,0x6105a50,
         0x60f50cd,0x60f519c,0x60f560f,0x60f562d,0x60f570c]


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
    literal(0x61bd724,"leveldb.BytewiseComparator")
    literal(0x6189250,"properties unsorted")
    literal(0x6188a0d,"Detect malformed value in properties meta-block:\tkey: ")
    operand(0x61be86a,0x64d7038)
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
