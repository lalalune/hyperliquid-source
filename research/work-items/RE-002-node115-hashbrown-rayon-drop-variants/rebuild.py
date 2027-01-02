"""Recheck unmatched #115 Rayon job drops with an independent release probe."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sys

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import fde_extents
from byte_progress import compare

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PRIOR = "RE-001-node115-wave20-unattributed-a-census"
INPUTS = {
    "w6_rayon_hashbrown_indexmap_alloc": {
        "Cargo.toml": "016ef4707069d0200b5e7fb8dc6b27ef93875c799c48496d64201a18de25b05d",
        "Cargo.lock": "de257f1d46e1075bd820801ad35a4babfe265a8dcc6d3e58fe80e7b53a5e58d2",
        "src/main.rs": "e56a96ef5de11f36dafda796fae0dd108c791da3f6721d5ce6c6df3089285228"
    }
}
CENSUS = "RE-002-i3929-harness-same-extent-census"
CLAIMS = {
    "census.json": "a0f9ec4bf74ba8482d995cf1cd2d9c840e880ed7c52bfc872291e463311321cf",
    "bodies.bin": "01766d1b81aa41e9eef0f90ca444834740834f6f6b18c74a5d14c208c6b86ae3",
}
METHODS = {
    "f132897039b27e6831e02b563fd635dc5048b77097c89260b6b37c120ecbb172": (
        "w6_rayon_hashbrown_indexmap_alloc",
        "w6_rayon_hashbrown_indexmap_alloc-ff496932fec01ed3.w6_rayon_hashbrown_indexmap_alloc.a616387c84ca80d-cgu.00.rcgu.o",
        "_ZN4core3ptr782drop_in_place$LT$rayon_core..job..StackJob$LT$rayon_core..latch..SpinLatch$C$rayon_core..join..join_context..call_b$LT$alloc..collections..linked_list..LinkedList$LT$alloc..vec..Vec$LT$$LP$usize$C$$u5b$u8$u3b$$u20$32$u5d$$RP$$GT$$GT$$C$rayon..iter..plumbing..bridge_producer_consumer..helper$LT$rayon..iter..enumerate..EnumerateProducer$LT$rayon..slice..IterProducer$LT$$u5b$u8$u3b$$u20$32$u5d$$GT$$GT$$C$rayon..iter..map..MapConsumer$LT$rayon..iter..extend..ListVecConsumer$C$w6_rayon_hashbrown_indexmap_alloc..ex_rayon_slice$LT$$u5b$u8$u3b$$u20$32$u5d$$GT$..$u7b$$u7b$closure$u7d$$u7d$$GT$$GT$..$u7b$$u7b$closure$u7d$$u7d$$GT$..$u7b$$u7b$closure$u7d$$u7d$$C$alloc..collections..linked_list..LinkedList$LT$alloc..vec..Vec$LT$$LP$usize$C$$u5b$u8$u3b$$u20$32$u5d$$RP$$GT$$GT$$GT$$GT$17h03d639f2eb2da79cE",
        [0x36cfd90, 0x36d7530]),
    "9620a3d793cdea6639d9028a98afb4140ec60ab9d9c9e00b7cedfb5b0899f0b3": (
        "w6_rayon_hashbrown_indexmap_alloc",
        "w6_rayon_hashbrown_indexmap_alloc-ff496932fec01ed3.w6_rayon_hashbrown_indexmap_alloc.a616387c84ca80d-cgu.00.rcgu.o",
        "_ZN4core3ptr294drop_in_place$LT$rayon_core..job..JobResult$LT$$LP$alloc..collections..linked_list..LinkedList$LT$alloc..vec..Vec$LT$$LP$usize$C$$u5b$u8$u3b$$u20$32$u5d$$RP$$GT$$GT$$C$alloc..collections..linked_list..LinkedList$LT$alloc..vec..Vec$LT$$LP$usize$C$$u5b$u8$u3b$$u20$32$u5d$$RP$$GT$$GT$$RP$$GT$$GT$17hbf31ace146e46dffE",
        [0x36da790]),
}


def digest(data):
    return sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def compiler(build, expected):
    harness, member, name, starts = METHODS[expected]
    path, = sorted((build/harness).glob("**/deps/"+member))
    obj = ELFFile(BytesIO(path.read_bytes()))
    table = obj.get_section_by_name(".symtab")
    t, = table.get_symbol_by_name(name)
    idx = t["st_shndx"]
    sec = obj.get_section(idx)
    code = sec.data()
    require(obj["e_type"] == "ET_REL" and obj["e_machine"] == "EM_X86_64" and
            t["st_info"]["type"] == "STT_FUNC" and not t["st_value"] and sec["sh_flags"] & 4 and
            t["st_size"] == len(code) and digest(code) == expected, "complete function section")
    reloc, = [r for r in obj.iter_sections() if r["sh_type"] in ("SHT_REL", "SHT_RELA") and r["sh_info"] == idx]
    require(reloc["sh_type"] == "SHT_RELA", "explicit addends")
    fields, symbols = [], []
    for r in reloc.iter_relocations():
        j, k, a = r["r_offset"], r["r_info_type"], r["r_addend"]
        require(k in (2, 4, 9) and code[j:j+4] == bytes(4), "unmodified relocation field")
        symbol = table.get_symbol(r["r_info_sym"])
        symbols.append(symbol.name or obj.get_section(symbol["st_shndx"]).name)
        fields.append(dict(offset=j, width=4, kind=k, addend=a))
    return code, fields, dict(name=name, member=member, harness=harness, starts=starts, symbols=symbols)


def results(args):
    for harness, inputs in INPUTS.items():
        for path, expected in inputs.items():
            raw = (args.prior/PRIOR/"harness"/harness/path).read_bytes()
            require(digest(raw) == expected, "build inputs")
    compiled = {key: compiler(args.build, key) for key in METHODS}
    image = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET, "target image")
    _, fdes, _ = fde_extents(image)
    frames = {f["start"]: f for f in fdes if f["section"] == ".text"}
    text = ELFFile(BytesIO(image)).get_section_by_name(".text")
    source = {}
    for name, expected in CLAIMS.items():
        raw = (args.claims/CENSUS/name).read_bytes()
        require(digest(raw) == expected, "earlier packet")
        source[name] = raw
    census = json.loads(source["census.json"])
    require(census["target_sha256"] == TARGET, "earlier ELF")
    old = {r["start"]: (i, r) for i, r in enumerate(census["records"])}
    records, blob, methods = [], bytearray(), {}
    for key, (code, fields, method) in compiled.items():
        methods[key] = method
        n = len(code)
        for v in method["starts"]:
            index, prior = old[v]
            f = frames[v]
            offset = text["sh_offset"] + v - text["sh_addr"]
            native = image[offset:offset+n]
            require(prior["start"] == v and prior["end"] == f["end"] == v+n and
                    digest(native) == prior["target_body_sha256"] and fields == prior["relocations"],
                    "FDE and unchanged relocation geometry")
            pos = prior["source_offset"]
            previous = source["bodies.bin"][pos:pos+n]
            require(digest(previous) == prior["source_body_sha256"], "archived source")
            before = compare(previous, native, fields)
            for metric in ("raw_equal", "raw_equal_bytes", "equal_non_relocation_bytes", "relocation_qualified"):
                require(before[metric] == prior[metric], "previous measurement")
            current = compare(code, native, fields)
            require(not before["relocation_qualified"] and current["relocation_qualified"] and
                    current["raw_equal_bytes"] > before["raw_equal_bytes"] and not current["raw_equal"],
                    "new qualification only")
            mask = {j for r in fields for j in range(r["offset"], r["offset"]+r["width"])}
            require(current["raw_difference_offsets"] and set(current["raw_difference_offsets"]) <= mask and
                    all(previous[j] == code[j] == 0 for j in mask), "unchanged relocation placeholders")
            changed = [i for i in range(n) if previous[i] != code[i]]
            require(changed == before["non_relocation_difference_offsets"], "unexplained bytes")
            for j in range(n):
                bad = bytearray(code)
                bad[j] ^= 1
                require(compare(bad, native, fields)["relocation_qualified"] == (j in mask), "mask control")
            for i in range(len(fields)):
                require(not compare(code, native, fields[:i]+fields[i+1:])["relocation_qualified"],
                        "missing field control")
            require(any(family in prior["source_symbol"] and family in method["name"] for family in ("rayon_core..job..StackJob", "rayon_core..job..JobResult")), "drop family")
            records.append(dict(id=prior["id"], start=v, end=v+n, fde=f["fde"], bytes=n,
                                component=prior["component"], dependency=prior["dependency"],
                                target_body_sha256=digest(native), prior_index=index,
                                prior_source_sha256=digest(previous), prior_symbol=prior["source_symbol"],
                                old=before, comparison=current, source_offset=len(blob), source_body_sha256=key,
                                relocations=fields, changed=changed))
            blob.extend(code)
    require(len({r["id"] for r in records}) == len(records) == 3 and len(blob) == 1050, "bounded cohort")
    data = dict(target_sha256=TARGET, inputs=INPUTS, methods=methods,
                prior=CLAIMS, records=records, bodies_sha256=digest(blob))
    return {"bodies.bin": bytes(blob), "records.json": (json.dumps(data, indent=2, sort_keys=True)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--claims", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in results(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift "+name)
        print(digest(data), name)
    print(TARGET, "3 newly relocation-qualified FDEs, 1050 compiler bytes, zero raw matches")
