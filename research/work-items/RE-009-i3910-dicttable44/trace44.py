"""Static #115 proof for the named dictionary in a complete table."""
import json
from pathlib import Path
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = Path("research/work-items")
ZSTD = ROOT / "RE-009-i3910-zstd43"
sys.path.insert(0, str(ZSTD))
from objects43 import digest, encode, require
import trace43
from trace43 import uw, word, ro

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Forms of the expected symbols from the previous public source builds.
WANTED = {
    0x618abc0: "startup._GLOBAL__sub_I_meta_blocks.cc",
    0x616f700: "startup._GLOBAL__sub_I_format.cc",
    0x61a4e50: "startup._GLOBAL__sub_I_sst_file_writer.cc",
    0x61aca00: "startup._GLOBAL__sub_I_table_properties.cc",
    0x6182c70: "basic_string", 0x61a4d80: "basic_string", 0x61a75b0: "basic_string",
    0x60e7e00: "WriteCompressionDictBlock", 0x60e7200: "WriteMaybeCompressedBlock",
    0x6186290: "MetaIndexBuilder3Add",
    0x611fb10: "BlockBasedTable4Open", 0x616d2b0: "ReadFooterFromFile",
    0x6168780: "Footer10DecodeFrom", 0x6167e30: "BlockHandle10DecodeFrom",
    0x61bd540: "GetVarint64Ptr", 0x61cf670: "StatusC2",
    0x6105b30: "ReadMetaIndexBlock", 0x6100b80: "ReadAndParseBlockFromFileINS_16Block_kMetaIndex",
    0x612aa80: "CreateEPSt10unique_ptrINS_16Block_kMetaIndex", 0x60f4d10: "NewMetaIterator",
    0x61be810: "BytewiseComparator", 0x60e1ff0: "BlockIterINS_5SliceEE5Valid",
    0x60e3450: "BlockIterINS_5SliceEE4Seek", 0x60e1fd0: "BlockIterINS_5SliceEE3key",
    0x60f3680: "MetaBlockIter5value", 0x60e3d10: "BlockIterINS_5SliceEE6status",
    0x60fa5b0: "MetaBlockIter8SeekImpl", 0x60f9ef0: "BinarySeek",
    0x60f5b70: "FindKeyAfterBinarySeek", 0x61051d0: "ReadPropertiesBlock",
    0x6186e30: "ReadTablePropertiesHelper", 0x6183f20: "FindOptionalMetaBlock",
    0x611ea20: "PrefetchIndexAndFilterBlocks",
    0x61562e0: "UncompressionDictReader6Create", 0x6155d40: "ReadUncompressionDictionary",
    0x6155ff0: "GetOrReadUncompressionDictionary", 0x6155fa0: "cache_dictionary_blocks",
    0x6113ec0: "RetrieveBlockINS_17UncompressionDict", 0x6100ea0: "ReadAndParseBlockFromFileINS_17UncompressionDict",
    0x6113360: "MaybeReadBlockAndLoadToCacheINS_17UncompressionDict",
    0x6112820: "GetDataBlockFromCacheINS_17UncompressionDict",
    0x6112be0: "PutDataBlockToCacheINS_17UncompressionDict",
    0x612abb0: "CreateEPSt10unique_ptrINS_17UncompressionDict", 0x60ff2f0: "GetCacheKey",
    0x61572d0: "BlockFetcher17ReadBlockContents", 0x6156c50: "BlockFetcher16GetBlockContents",
    0x61537c0: "VerifyBlockChecksum", 0x616bca0: "ComputeBuiltinChecksum",
    0x61da8b0: "ROCKSDB_XXH32", 0x61dae20: "ROCKSDB_XXH64",
    0x61db650: "ROCKSDB_XXH3_64bits", 0x61c25f0: "crc32c6Extend",
    0x61226e0: "BlockBasedTable14VerifyChecksum", 0x6104800: "VerifyChecksumInMetaBlocks",
    0x6101560: "GetBlockTypeForMetaBlockByName", 0x6121ba0: "VerifyChecksumInBlocks",
    0x616c010: "UncompressBlockData",
}
EXTERNAL = {0x63f0aa0: "memcmp", 0x63f0a80: "strlen", 0x63f0a60: "memcpy"}
EDGES = {
    0x618ac0c:0x6182c70, 0x618ac37:0x6182c70, 0x618ac5b:0x6182c70,
    0x61a4ec7:0x61a4d80, 0x61ace17:0x61a75b0,
    0x6182ca3:0x63f0a80, 0x61a4db3:0x63f0a80, 0x61a75e3:0x63f0a80,
    0x6182d18:0x63f0a60, 0x61a4e28:0x63f0a60, 0x61a7658:0x63f0a60,
    0x60e7ec3:0x60e7200, 0x60e7e80:0x6186290,
    0x611ffac:0x616d2b0, 0x616da6a:0x6168780, 0x6168fb2:0x6167e30, 0x6168fd0:0x6167e30,
    0x6167e67:0x61bd540, 0x6167e89:0x61bd540, 0x6167eff:0x61cf670,
    0x612058d:0x6105b30, 0x6105bf8:0x6100b80, 0x6100e48:0x61572d0, 0x6100e67:0x612aa80,
    0x6105cff:0x60f4d10, 0x60f4e36:0x61be810, 0x60fa684:0x60f9ef0, 0x60fa6cf:0x60f5b70,
    0x61205de:0x61051d0, 0x6105254:0x6183f20, 0x61056be:0x6186e30, 0x618725d:0x60f4d10,
    0x618859d:0x63f0aa0, 0x6189947:0x61537c0, 0x618a404:0x61537c0,
    0x61208de:0x611ea20, 0x611ed1d:0x6183f20, 0x618402e:0x63f0aa0, 0x6184058:0x6167e30,
    0x6184074:0x63f0aa0, 0x618411e:0x63f0aa0,
    0x611f594:0x61562e0, 0x61564fc:0x6155d40, 0x615617a:0x6155fa0, 0x615619e:0x6155d40,
    0x6155dbc:0x6113ec0, 0x611416c:0x6113360, 0x6114016:0x6100ea0,
    0x6101165:0x61572d0, 0x610117d:0x612abb0, 0x6114237:0x61cf670,
    0x6113442:0x60ff2f0, 0x6113534:0x6112820, 0x6113d40:0x61572d0, 0x6113782:0x6112be0,
    0x6112d1a:0x616c010, 0x6112d5e:0x612abb0, 0x6112f24:0x612abb0,
    0x61574a6:0x6156c50, 0x6159035:0x61537c0, 0x61596a8:0x61537c0, 0x6153860:0x616bca0,
    0x616bcd6:0x61da8b0, 0x616bcf7:0x61db650, 0x616bd1a:0x61c25f0, 0x616bd38:0x61dae20,
    0x6122766:0x6105b30, 0x612279d:0x6104800, 0x6122b0d:0x6121ba0,
    0x61048c2:0x6101560, 0x6104b09:0x61572d0, 0x6104d1b:0x6167e30, 0x6104e5c:0x6186e30,
}
# Each start below is decoded from its containing FDE, including the short
# code after the call site. The upper bound is exclusive.
RANGES = [
    (0x616f738,0x616f74b), (0x618abfb,0x618ac65), (0x61a4eb6,0x61a4ecc), (0x61ace06,0x61ace1c),
    (0x60e7e73,0x60e7e85), (0x60e7eaf,0x60e7ec8),
    (0x6168f08,0x6168f49), (0x6168f80,0x6168fd5), (0x6167e61,0x6167eb2), (0x6167eb8,0x6167f04),
    (0x61bd540,0x61bd58b), (0x61204ca,0x6120522), (0x6105ba0,0x6105c05),
    (0x60f4d80,0x60f4d9c), (0x60f4df3,0x60f4df6), (0x60e3465,0x60e3495),
    (0x611ed09,0x611ed59), (0x6183f41,0x6183fde), (0x6184008,0x61840a6),
    (0x6187ee5,0x6187f00), (0x6188590,0x61885c2), (0x61899b5,0x61899cf), (0x618a365,0x618a3a9),
    (0x618a3cc,0x618a409), (0x611f532,0x611f5a0), (0x6156337,0x615634a),
    (0x6156501,0x6156518), (0x6155fa0,0x6155fb0), (0x6156150,0x61561a3),
    (0x6113f29,0x6113f61), (0x61141a2,0x61141eb), (0x61141f0,0x611423c),
    (0x6113b96,0x6113bbb), (0x6113cdc,0x6113d2c), (0x611373f,0x6113787),
    (0x6112c02,0x6112c46), (0x6157480,0x61574ab), (0x6158f90,0x6158fc0),
    (0x615974c,0x6159773), (0x616c318,0x616c33b), (0x616c8a0,0x616c8e3),
    (0x6112c90,0x6112c99), (0x6112f10,0x6112f29), (0x615384c,0x615386f),
    (0x616bca0,0x616bd51), (0x616c73a,0x616c781), (0x616c868,0x616c876),
]
INIT = {0x63f3a90:0x616f700, 0x63f3ab0:0x618abc0, 0x63f3af0:0x61a4e50, 0x63f3af8:0x61aca00}
VTABLE = {
    0x10:0x60e1ff0, 0x28:0x60e3450, 0x50:0x60e1fd0, 0x60:0x60f3680,
    0x68:0x60e3d10, 0xd8:0x60fa5b0,
}
LABELS = {
    0x65080e0: ("kPropertiesBlockName", "rocksdb.properties", 0x618abfb, 0x618ac02, 0x618ac0c),
    0x65080c0: ("kPropertiesBlockOldName", "rocksdb.stats", 0x618ac26, 0x618ac2d, 0x618ac37),
    0x65080a0: ("kCompressionDictBlockName", "rocksdb.compression_dict", 0x618ac4a, 0x618ac51, 0x618ac5b),
    0x6508320: ("kGlobalSeqno", "rocksdb.external_sst_file.global_seqno", 0x61a4eb6, 0x61a4ebd, 0x61a4ec7),
    0x6508460: ("kCompressionB", "rocksdb.compression", 0x61ace06, 0x61ace0d, 0x61ace17),
}


def sections(elf):
    origin, inputs, fields, ins = {}, {}, {}, {}
    decoder = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    for key in ["rocksdb-snappy-source-link","rocksdb-snappy-text-tail","vendor-census"]:
        linked = key != "vendor-census"
        path = ROOT / ("RE-002-node115-" + key)
        idx = path / ("linked-comparison.json" if linked else "census.json")
        src = path / ("linked-code.bin" if linked else "bodies.bin")
        obj = json.loads(idx.read_bytes())
        blob = src.read_bytes()
        inputs[str(idx)] = digest(idx.read_bytes())
        inputs[str(src)] = digest(blob)
        require((obj["target_sha256"] if linked else obj["target"]["sha256"]) == TARGET, "target "+key)
        require((obj["code_sha256"] if linked else obj["bodies"]["sha256"]) == digest(blob), "code "+key)
        for row in obj["records"]:
            p = row["start"]
            if p not in WANTED or p in origin: continue
            want = WANTED[p]
            if linked:
                b, = [b for b in row["builds"] if want in b["symbol"]]
                name, off, sha = b["symbol"], row["offset"], row["sha256"]
                require(row["fde"] == elf.fdes[p]["fde"], "FDE "+hex(p))
                for o,t,n,q,a in b["fields"]:
                    fields[p+o] = (t,n,q,a)
            else:
                name, off, sha = row["symbol"], row["source_offset"], row["source_body_sha256"]
                require(row["raw_equal"] and not row["relocations"], "census "+hex(p))
            end = row["end"]
            raw = blob[off:off+end-p]
            require(elf.fdes[p]["end"] == end and want in name, "extent or name "+hex(p))
            require(raw == elf.body(p,end-p) and digest(raw) == sha, "code "+hex(p))
            origin[p] = dict(symbol=name, source=key, offset=off, size=len(raw), sha256=sha, fde=elf.fdes[p]["fde"])
            last = p
            for pc,size,op,args in decoder.disasm_lite(raw,p):
                require(pc == last, "disassembly "+hex(pc))
                ins[pc] = (p,(op+" "+args).strip(),raw[pc-p:pc-p+size])
                last += size
            require(last == end, "decoder ended early")
    require(origin.keys() == WANTED.keys(), "missing "+str([hex(k) for k in WANTED.keys()-origin.keys()]))
    return inputs, origin, fields, ins


def direct(elf, origin, fields, ins):
    calls = {}
    for pc,q in EDGES.items():
        p,op,raw = ins[pc]
        t,n,d,a = fields[pc+1]
        want = EXTERNAL[q] if q in EXTERNAL else origin[q]["symbol"]
        actual = n.removeprefix(".text.").replace("StatusC1","StatusC2")
        require(t in (2,4) and d == q and a == -4 and actual == want, "edge source "+hex(pc))
        opbyte = 0xe9 if pc == 0x616bcd6 else 0xe8
        require(len(raw)==5 and raw[0]==opbyte and pc+5+word(raw,1)==q, "edge "+hex(pc))
        changed = bytearray(raw)
        changed[1] ^= 1
        require(pc+5+word(changed,1)!=q, "edge mutation")
        calls[hex(pc)] = [hex(p),hex(q),n]
    from elftools.elf.elffile import ELFFile
    with Path(uw.TARGET).open("rb") as h:
        node = ELFFile(h)
        rel = node.get_section_by_name(".rela.plt")
        dyn = node.get_section(rel["sh_link"])
        for pc,name in EXTERNAL.items():
            i = elf._offset(".plt",pc)
            raw = elf.data[i:i+16]
            require(raw[:2] == b"\xff\x25" and raw[6]==104, "PLT")
            row = rel.get_relocation(word(raw,7))
            require(row["r_info_type"]==7 and row["r_offset"]==pc+6+word(raw,2), "jump slot")
            require(dyn.get_symbol(row["r_info_sym"]).name == name, "dynamic symbol")
    return calls


def data_bindings(elf, ins, fields):
    from struct import iter_unpack
    relative = {}
    st = elf.secs[".rela.dyn"]
    for slot,kind,q in iter_unpack("<QQq",elf.data[st["offset"]:st["offset"]+st["size"]]):
        if kind==8: relative.setdefault(slot,[]).append(q)
    table = 0x64d43b0
    slots = dict(INIT)
    slots.update({table+16+o:q for o,q in VTABLE.items()})
    slots[0x64edcd8] = VTABLE[0x10]
    for slot,q in slots.items():
        sec = elf.secs[".init_array" if slot in INIT else
                       ".data.rel.ro" if table<slot<table+0x120 else ".got"]
        require(sec["address"]<=slot<=sec["address"]+sec["size"]-8,"slot extent "+hex(slot))
        require(relative[slot]==[q] and relative.get(slot+8)!=[q],"neighbor "+hex(slot))
    refs = {}
    names = {q:k[0] for q,k in LABELS.items()}
    names.update({table:"_ZTVN7rocksdb13MetaBlockIterE", 0x6507fe0:"kNullBlockHandle",
                  0x65001a0:"GetEmptyDictEvE10empty_dict"})

    def lea(pc,q,kind=42):
        p,text,raw = ins[pc]
        t,n,d,a = fields[pc+3]
        require(text.startswith("lea ") and len(raw)==7 and pc+7+word(raw,3)==q,"LEA "+hex(pc))
        require(t==kind and d==q and a==-4,"field "+hex(pc))
        changed = bytearray(raw)
        changed[3] ^= 1
        require(pc+7+word(changed,3)!=q,"LEA mutation")
        refs[hex(pc)] = [hex(p),hex(q),n]

    for at,(_,sym,q,_) in fields.items():
        if q not in names: continue
        require(names[q] in sym, "data symbol "+sym)
        lea(at-3,q)
    labels = {}
    for obj,(symbol,name,dst,literal,call) in LABELS.items():
        require(refs[hex(dst)][1]==hex(obj),"startup object")
        p = ins[dst][0]
        require(p in INIT.values() and ins[literal][0]==p and ins[call][0]==p,"startup")
        address = fields[literal+3][2]
        lea(literal,address,2)
        require(ro(elf,address,len(name)+1)==name.encode()+b"\0","literal")
        require(ro(elf,address,len(name))!=name[:-1].encode()+b"u","nearby key")
        refs_for_obj = sorted(k for k,v in refs.items() if v[1]==hex(obj))
        labels[name] = [hex(address),hex(obj),hex(call),refs_for_obj]
    require(set(labels["rocksdb.compression_dict"][3]) ==
            {"0x618ac4a","0x611ed09","0x60e7e73","0x61015d3"},"dictionary writers and readers")
    require(ins[0x60f4d98][1]=="add rdx, 0x10" and ins[0x60f4df3][1]=="mov qword ptr [rbx], rdx",
            "MetaBlockIter vptr")
    require(ins[0x60e3480][2][:3]==b"\x48\x3b\x05" and
            0x60e3487+word(ins[0x60e3480][2],3)==0x64edcd8, "Valid method guard")
    require(ins[0x616f743][1]=="movups xmmword ptr [rax], xmm0" and
            ins[0x616f73f][1]=="pxor xmm0, xmm0","null handle")
    status = {}
    for pc,text in [(0x6114211,"no blocking io"),(0x6167ed8,"bad block handle")]:
        word_at = fields[pc+3][2]
        lea(pc,word_at,2)
        require(ro(elf,word_at,len(text)+1)==text.encode()+bytes(1),"diagnostics")
        status[text] = hex(word_at)
    return dict(aliases=refs, strings=labels, status=status,
                relative={hex(i):hex(q) for i,q in slots.items()})


def inspect():
    require(uw.SHA256==TARGET,"unexpected target")
    elf = uw.load_target()
    prior = json.loads((ZSTD/"records.json").read_bytes())
    replay = json.loads(encode(trace43.inspect(elf)))
    for name,result in replay.items():
        require(prior[name]==result, "prior source and ingress "+name)
    ingress = json.loads((trace43.PRIOR/"records.json").read_bytes())
    inputs,origin,fields,ins = sections(elf)
    calls = direct(elf,origin,fields,ins)
    bindings = data_bindings(elf,ins,fields)
    excerpts = {}
    for lo,hi in RANGES:
        require(lo in ins, "range "+hex(lo))
        here = lo
        while here<hi:
            require(ins[here][0]==ins[lo][0],"out of body")
            excerpts[hex(here)] = ins[here][1]
            here += len(ins[here][2])
    for version in range(6):
        base = 0x97ba60 if version<2 else 0x97bb64
        entries = prior["compiler"]["tables"][hex(base)]
        for tag in [4,5,7,64]:
            expect = 0x616c0f0 if tag>=7 else (0x616c318 if version<2 else 0x616c8a0)
            require(entries[tag]==hex(expect) and base+word(ro(elf,base+tag*4,4))==expect,"switch")
    known = {hex(p) for p in origin}
    overlap = sorted(known & (prior["bodies"].keys() | ingress["fdes"].keys()))
    edges = sorted(calls.keys() & (prior["calls"].keys() | ingress["calls"].keys()))
    return dict(inputs=inputs, target=TARGET, bodies={hex(p):entry for p,entry in origin.items()},
                direct=calls, bindings=bindings, excerpts=excerpts,
                overlap=dict(fdes=overlap, calls=edges),
                upstream={"zstd43":digest((ZSTD/"records.json").read_bytes()),
                          "blocks41":prior["ingress"]["records"]})
