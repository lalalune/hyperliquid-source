"""Link fresh public RocksDB inputs with recorded placements and verify #115 paths."""
import sys
from collections import Counter
from pathlib import Path
from struct import pack_into, iter_unpack
import json

HERE = Path(__file__).resolve().parent
PRIOR = Path("research/work-items/RE-009-i3910-dicttable44")
sys.path.insert(0, str(PRIOR))
import trace44 as tr
from trace44 import digest, encode, require, word, ro

EXTRA = {
    0x5d34c90:"rocksdb_readoptions_create", 0x60b21f0:"ReadOptionsC1Ev",
    0x5d34e40:"rocksdb_get_pinned", 0x5d62af0:"DBImpl3GetE",
    0x5d48720:"DBImpl24GetLastPublishedSequence",
    0x5d2cad0:"Comparator21EqualWithoutTimestamp",
    0x5d48410:"Comparator23CompareWithoutTimestamp",
    0x5d484b0:"SnapshotImpl17GetSequenceNumber",
    0x5d60fa0:"DBImpl7GetImpl",
    0x5eba930:"TableReader25NewRangeTombstoneIterator",
    0x5f614f0:"StatusaSEOS0_.constprop.0.isra.0",
    0x5f62030:"StatusaSEOS0_.isra.0",
    0x5f648e0:"FilePicker11GetNextFile",
    0x6129240:"BinarySearchIndexReader11NewIterator",
    0x61295c0:"BinarySearchIndexReader6Create",
    0x5f733c0:"Version3Get",
    0x618abc0:"startup._GLOBAL__sub_I_meta_blocks.cc",
    0x6182c70:"basic_string",
    0x6183f20:"FindOptionalMetaBlock",
}


def select(elf):
    source = json.loads((HERE/"sections.json").read_bytes())
    original = tr.WANTED
    tr.WANTED = {**EXTRA, **{int(k,16):s for k,(_,s) in source.items()}}
    try:
        return tr.sections(elf)
    finally:
        tr.WANTED = original


def link(elf,origin):
    sections = json.loads((HERE/"sections.json").read_bytes())
    objects = json.loads((HERE/"objects.json").read_bytes())
    require(sections.keys() == objects.keys(), "fresh object names")
    gs = elf.secs[".got"]
    plans = {}
    for key in ("rocksdb-snappy-source-link","rocksdb-snappy-text-tail"):
        path = tr.ROOT / ("RE-002-node115-"+key) / "linked-comparison.json"
        for row in json.loads(path.read_bytes())["records"]:
            k = hex(row["start"])
            if k not in sections:
                continue
            unit,symbol = sections[k]
            b, = [x for x in row["builds"] if x["symbol"] == symbol]
            require(k not in plans and b["unit"].endswith("-"+unit+".o"), "origin "+k)
            plans[k] = row,b
    require(plans.keys() == sections.keys(), "historical placements")
    counts = Counter()
    results = {}
    for k,o in objects.items():
        p = int(k,16)
        src = bytes.fromhex(o["raw"])
        row,b = plans[k]
        require([o["unit"],o["symbol"]] == sections[k] and len(src) == o["size"] == origin[p]["size"] and
                digest(src) == o["sha256"] == row["unlinked_sha256"], "compiler section "+k)
        predicted = bytearray(src)
        expected,names,locations = [],Counter(),[]
        for off,t,n,q,z in b["fields"]:
            expected.append([off,t,n,z])
            require(src[off:off+4] == bytes(4), "placeholder")
            if t == 19:
                expected.append([off+8,4,"__tls_get_addr",-4])
                require(z == -4 and q < 0 and src[off-4:off+12].hex() ==
                        "66488d3d00000000666648e800000000", "TLSGD pair")
                predicted[off-4:off+8] = bytes.fromhex("64488b042500000000488d80")
                off += 8
                delta = q
                mode = "TLSGD_to_LE"
            else:
                require(t in (2,4,9,42),"unexpected relocation")
                mode = str(t)
                if t == 42 and not gs["address"] <= q < gs["address"]+gs["size"]:
                    require(src[off-2] == 0x8b and src[off-1] & 0xc7 == 5,"relaxed MOV")
                    predicted[off-2] = 0x8d
                    mode = "42_direct"
                delta = q+z-p-off
            pack_into("<i",predicted,off,delta)
            locations.append(off)
            names[mode] += 1
        require(o["fields"] == expected,"compiler references "+k)
        exact = elf.body(p,len(src))
        require(predicted == exact and digest(exact) == row["sha256"], "target link "+k)
        for pos in locations or [0]:
            predicted[pos] ^= 1
            require(predicted != exact, "mutation "+k)
            predicted[pos] ^= 1
        results[k] = dict(unit=b["unit"],section=b["section_index"],input_sha256=digest(src),
                          linked_sha256=digest(predicted),modes=names,mutants=len(locations or [0]))
        counts.update(names)
    return dict(results=results,modes=counts,sections=len(results),
                mutations=sum(r["mutants"] for r in results.values()),
                bytes=sum(o["size"] for o in objects.values()),
                relocations=sum(len(o["fields"]) for o in objects.values()))


EDGES = {
    0x5d34caa:0x60b21f0, 0x5d62be1:0x5d60fa0,
    0x5f3799f:0x5f36c70, 0x5f37ad1:0x5f36c70, 0x5f36e9b:0x5eaaf10, 0x5f3706b:0x5f35900,
    0x5f3722a:0x5f35900, 0x5f35c5c:0x5f354b0, 0x5f35ca4:0x5f33e60,
    0x5d61401:0x5eab0c0, 0x5d61ba1:0x5f733c0, 0x5f736ae:0x616f960, 0x5f738e8:0x5f40070,
    0x5f737ff:0x5f648e0, 0x5f738f7:0x5f62030, 0x5f73ba4:0x5f614f0, 0x5f4055e:0x5f32900,
    0x60fcf4b:0x5f31470, 0x618ac7f:0x6182c70, 0x6120872:0x6109c40, 0x6109cc0:0x6183f20,
    0x6109d96:0x6108fd0, 0x6109f07:0x5f37410, 0x5f32920:0x5f316d0, 0x610a28e:0x6103780,
    0x610a5eb:0x60ff3b0, 0x612948a:0x60f5600, 0x60f65d4:0x60f5f30, 0x610a88f:0x6108fd0,
    0x6109468:0x60ff3d0, 0x60ff412:0x60f50c0, 0x610b9e7:0x60fa350, 0x610a90d:0x60fc480,
    0x60fa424:0x60f9ef0, 0x60fa46f:0x60f5b70, 0x610aba5:0x6171000, 0x610abcc:0x60fbe80,
    0x61bd978:0x63f0aa0, 0x61bdc65:0x63f0aa0, 0x61bdd78:0x63f0aa0, 0x610bc1e:0x63f0a60,
}
SLOTS = {
    0x64e61a0:0x5d34c90, 0x64e6f60:0x5d34e40,
    0x64c9458:0x5d62af0, 0x64c97e8:0x5d48720,
    0x63f3ab0:0x618abc0,
    0x64d4600:0x60fcee0, 0x64d4640:0x610a100, 0x64ed6e8:0x5eba930,
    0x64d47f0:0x6129240,
    0x64d41c0:0x60f36f0, 0x64d41d8:0x60f41b0, 0x64d41e8:0x60f6730, 0x64d4210:0x60f3850,
    0x64d4288:0x60f7b50, 0x64d4298:0x60f65d0, 0x64edce0:0x60f36f0, 0x64edd58:0x60f6730,
    0x64c92d0:0x5d484b0,
    0x64d7110:0x61bd950, 0x64d7108:0x61bdc40, 0x64d7140:0x61bdd50,
    0x64ed030:0x5d2cad0, 0x64ecfb0:0x5d48410,
}
REFS = {
    0x6120531:0x64d45d8, 0x6129677:0x64d47d0, 0x610a50f:0x64d41a0, 0x60f5934:0x64d41a0,
    0x61be86a:0x64d7038, 0x618ac6e:0x6508080, 0x618ac75:0x44d22f, 0x6109c84:0x6508080,
    0x5f40504:0x64ed6e8, 0x617104f:0x64ed030, 0x617105f:0x64ecfb0,
    0x5f32981:0x64ecfb0, 0x5f31742:0x64ecfb0, 0x610b0d9:0x64edd58, 0x610b0fe:0x64edce0,
    0x610a63c:0x64edce0, 0x5f7395e:0x971284,
}
# Selected contiguous instructions, with inclusive starts and ends.
SPANS = [
    (0x5d34c95,0x5d34caa), (0x60b21f4,0x60b2261), (0x5d34fb0,0x5d34fc8),
    (0x5d62b11,0x5d62b38), (0x5d62b82,0x5d62be1), (0x5d60fb1,0x5d60fc5),
    (0x5d61347,0x5d61373), (0x5d613a0,0x5d61401), (0x5d619be,0x5d619db),
    (0x5d61d51,0x5d61d5c), (0x5d48724,0x5d48747),
    (0x5f36d66,0x5f36dc9), (0x5f36e4f,0x5f36e9b), (0x5f35c5c,0x5f35ca4),
    (0x5f614f0,0x5f614fa),
    (0x5eab143,0x5eab14f), (0x5f737f8,0x5f73824), (0x5f738e8,0x5f738f7),
    (0x5f7393a,0x5f7396c), (0x5f73a90,0x5f73aad), (0x5f73ab8,0x5f73ae2),
    (0x5f73b80,0x5f73ba4), (0x616fb25,0x616fb2f), (0x6120531,0x6120563),
    (0x5f40176,0x5f401db), (0x5f40500,0x5f40577), (0x60fceee,0x60fcf4b),
    (0x618ac6e,0x618ac7f), (0x6109c84,0x6109cc0), (0x6109d67,0x6109d96),
    (0x6109f07,0x6109f45), (0x5f31720,0x5f3178c), (0x5f31792,0x5f317fc),
    (0x5f31818,0x5f31838), (0x5f32920,0x5f329ac), (0x5f329f0,0x5f32a03),
    (0x61be86a,0x61be8a2), (0x61bd954,0x61bd97f), (0x61bdc4a,0x61bdc78),
    (0x61bdd5a,0x61bdd8b), (0x610a28e,0x610a29d), (0x610a50f,0x610a530),
    (0x60ff3b4,0x60ff3c5), (0x60f56fa,0x60f573e), (0x610a632,0x610a67a),
    (0x610a8f4,0x610a90d), (0x60ff3d4,0x60ff412), (0x610b9e7,0x610ba19),
    (0x60f5c98,0x60f5cb2), (0x60f5d09,0x60f5d49), (0x60f5da8,0x60f5dda),
    (0x610bbbb,0x610bc3d), (0x610aa11,0x610aa99), (0x610aba5,0x610abea),
    (0x610b718,0x610b75a), (0x610ac38,0x610ac52), (0x610af9a,0x610afa4),
    (0x610b0cf,0x610b113), (0x617102b,0x61710a0), (0x6171109,0x6171144),
    (0x6171256,0x61712b1), (0x61713b8,0x61713c5), (0x6171410,0x617143b),
    (0x6171660,0x617167f),
]
SINGLE = [
    0x5d34e60,0x5d34ecc,
    0x616f9a7,0x616fabb,0x616fa9d,0x5d484b4,0x5f31538,0x5f329c0,0x6120447,0x6105470,
    0x6105803,0x61059b3,0x6105a50,0x610a762,0x60f50cd,0x60f519c,0x60f41c8,
]


def inspect():
    require(tr.uw.SHA256 == tr.TARGET, "unexpected target")
    elf = tr.uw.load_target()
    inputs,origin,fields,ins = select(elf)
    fresh = link(elf,origin)
    direct,refs,relative = {},{},{}
    for pc,q in EDGES.items():
        p,op,raw = ins[pc]
        t,n,d,z = fields[pc+1]
        expected = tr.EXTERNAL[q] if q in tr.EXTERNAL else origin[q]["symbol"]
        name = n.removeprefix(".text.")
        if name != expected:
            name = name.replace("C1E","C2E")
        require(t in (2,4) and d == q and z == -4 and name == expected, "symbol "+hex(pc))
        opcode = 0xe9 if pc in (0x60ff412,0x60f65d4) else 0xe8
        require(len(raw) == 5 and raw[0] == opcode and pc+5+word(raw,1) == q, "branch "+hex(pc))
        changed = bytearray(raw)
        changed[1] ^= 1
        require(pc+5+word(changed,1) != q, "branch control")
        direct[hex(pc)] = [hex(p),hex(q),n]
    for pc,q in REFS.items():
        p,op,raw = ins[pc]
        t,n,d,z = fields[pc+3]
        require(t in (2,42) and d+z+4 == q and len(raw) == 7 and pc+7+word(raw,3) == q,
                "reference "+hex(pc))
        require(op.startswith("cmp " if q in SLOTS else "lea "), "reference opcode")
        refs[hex(pc)] = [hex(p),hex(q),n]
    rela = elf.secs[".rela.dyn"]
    for slot,kind,q in iter_unpack("<QQq",elf.data[rela["offset"]:rela["offset"]+rela["size"]]):
        if kind == 8:
            relative.setdefault(slot,[]).append(q)
    for slot,q in SLOTS.items():
        sec = elf.secs[".init_array" if slot == 0x63f3ab0 else
                       ".got" if slot >= elf.secs[".got"]["address"] else ".data.rel.ro"]
        require(sec["address"] <= slot <= sec["address"]+sec["size"]-8, "table extent")
        require(relative.get(slot) == [q] and relative.get(slot+8) != [q] and q in origin,
                "slot and neighbor "+hex(slot))
    require(ro(elf,0x44d22f,18) == b"rocksdb.range_del\0" and
            fields[0x6109c87][1] == fields[0x618ac71][1] and
            "kRangeDelBlockName" in fields[0x6109c87][1], "range deletion metadata")
    table = 0x971284
    destinations = [0x5f737f8,0x5f73ab8,0x5f73b80,0x5f73bc8,0x5f737f8,0x5f73c20,0x5f73c98]
    require(fields[0x5f73961][1] == ".rodata."+origin[0x5f733c0]["symbol"],"state dispatch")
    for k,q in enumerate(destinations):
        require(table+word(ro(elf,table+4*k,4),0) == q and ins[q][0] == 0x5f733c0,
                "Version dispatch "+str(k))
    require(all("St7greaterImE" in origin[p]["symbol"] for p in (0x5f33e60,0x5f354b0)),
            "descending range sequence")
    masks = {}
    for pc,value in [(0x610aa90,0x520087),(0x6171263,0x520087),(0x6171292,0x108081),(0x617129d,0x420002)]:
        require(ins[pc][1].endswith(hex(value)) and word(ins[pc][2],1) == value, "value tag")
        masks[hex(pc)] = [i for i in range(32) if value >> i & 1]
    excerpts = {hex(pc):ins[pc][1] for pc in SINGLE}
    for lo,hi in SPANS:
        pc = lo
        while pc <= hi:
            require(pc in ins and ins[pc][0] == ins[lo][0],"excerpt "+hex(pc))
            excerpts[hex(pc)] = ins[pc][1]
            pc += len(ins[pc][2])
        require(hex(hi) in excerpts,"end "+hex(hi))
    # Retain this Rust caller as observed bytes, separately from compiler-backed C++.
    caller = 0x2a0d810
    raw = elf.body(caller,elf.fdes[caller]["end"]-caller)
    decoder = tr.capstone.Cs(tr.capstone.CS_ARCH_X86,tr.capstone.CS_MODE_64)
    body = {}
    end = caller
    for pc,size,op,args in decoder.disasm_lite(raw,caller):
        require(pc == end,"caller boundary")
        end = pc+size
        if 0x2a0d83b <= pc <= 0x2a0d87c:
            body[hex(pc)] = op+" "+args
    require(end == caller+len(raw) and body["0x2a0d841"] == "mov r12, rax" and
            body["0x2a0d873"] == "mov rsi, r12" and body["0x2a0d856"].startswith("je "),
            "read option propagation")
    for pc,slot in [(0x2a0d83b,0x64e61a0),(0x2a0d87c,0x64e6f60)]:
        offset = pc-caller
        require(raw[offset:offset+2] == bytes.fromhex("ff15") and pc+6+word(raw,offset+2) == slot,
                "GOT call "+hex(pc))
    rust = dict(start=hex(caller),size=len(raw),fde=elf.fdes[caller]["fde"],sha256=digest(raw),code=body)
    return dict(target=tr.TARGET,inputs=inputs,rust=rust,bodies={hex(p):row for p,row in origin.items()},
                fresh=fresh,direct=direct,refs=refs,relative={hex(k):hex(v) for k,v in SLOTS.items()},
                dispatch=[hex(q) for q in destinations],masks=masks,excerpts=excerpts)
