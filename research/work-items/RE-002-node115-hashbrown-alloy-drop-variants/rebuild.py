"""Recheck unmatched #115 Alloy and REVM methods with an independent release probe."""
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
HARNESS = "thinlto_w2b"
INPUTS = {
    "Cargo.lock": "43169298e1e24882dc36e5a5bb11e35e3026334ada8122cd64d75defeba3b3d7",
    "Cargo.toml": "b4b68e2e594ee88e14e7775ddcabcc2fd83d64fa45f8d6e5d47570de6b944463",
    "src/main.rs": "0d08822f213a6c1e7043fc16a1088b0b0f5e9921ea8ef3966e1a004aea4c0728",
}
CENSUS = "RE-002-i3929-harness-same-extent-census"
CLAIMS = {
    "census.json": "a0f9ec4bf74ba8482d995cf1cd2d9c840e880ed7c52bfc872291e463311321cf",
    "bodies.bin": "01766d1b81aa41e9eef0f90ca444834740834f6f6b18c74a5d14c208c6b86ae3",
}
PEER = "RE-009-node115-archive-value-ownership"
PEER_PINS = {
    "records.json": "ba305e6cb1004e7d2501f258afd386af5dc618146a7d2f0c542b9f3abceb0e00",
    "rebuilt.hex": "3aa1fe2d94a5a126eb77ffcbb1bfa7371616ed819d9ec1c6478de193f9fb5409",
}
METHODS = {
    "99a0b1e52ce79d1f0d1b0ac15dfbf75a0011d4b10448e724045a8bafd16c2012": (
        "thinlto_w2b-0ff057be855b225a.thinlto_w2b.77283dc3a18e1c8e-cgu.05.rcgu.o",
        "_ZN4core3ptr108drop_in_place$LT$alloy_consensus..signed..Signed$LT$alloy_consensus..transaction..eip1559..TxEip1559$GT$$GT$17he44dc20a48aa62eaE",
        [0x1718020, 0x176bae0, 0x22fb2f0]),
    "8a30b9648eb08a77508274224bf815d4511a0ab53b1ae1b209a72471bd8c1705": (
        "thinlto_w2b-0ff057be855b225a.thinlto_w2b.77283dc3a18e1c8e-cgu.05.rcgu.o",
        "_ZN4core3ptr108drop_in_place$LT$alloy_consensus..signed..Signed$LT$alloy_consensus..transaction..eip2930..TxEip2930$GT$$GT$17hfc7ec5ab522aee1bE",
        [0x1718120, 0x176bbe0, 0x22fb3f0]),
    "f866c178d454c7f98ba4cd79acd02eabe3c5b8fe484e2dee1b8007bd0bff5aec": (
        "thinlto_w2b-0ff057be855b225a.thinlto_w2b.77283dc3a18e1c8e-cgu.12.rcgu.o",
        "_ZN4core3ptr88drop_in_place$LT$alloc..sync..ArcInner$LT$revm_bytecode..bytecode..BytecodeInner$GT$$GT$17hd2e2c3f1911446b8E",
        [0x29f3610, 0x38fe850]),
    "36b8514f1fc76f190c1456e58a1863213a0d9609fec233bf7479bcc614db2ef5": (
        "thinlto_w2b-0ff057be855b225a.thinlto_w2b.77283dc3a18e1c8e-cgu.10.rcgu.o",
        "_ZN4core3ptr70drop_in_place$LT$alloc..vec..Vec$LT$alloy_primitives..log..Log$GT$$GT$17hca4b206c9b753c1bE",
        [0x16c8270, 0x171af90, 0x189e050, 0x18a59f0, 0x2310540, 0x26ae430, 0x26b3fa0, 0x277e690, 0x29f0d70, 0x29f11c0]),
    "e25c8f25debb42a0eeac1740704873a2e45968e38ccfda6d0ea19c59235be54a": (
        "thinlto_w2b-0ff057be855b225a.thinlto_w2b.77283dc3a18e1c8e-cgu.10.rcgu.o",
        "_ZN4core3ptr69drop_in_place$LT$revm_interpreter..interpreter_action..FrameInput$GT$17h9d20a3e2dc78661dE",
        [0x29f0b50]),
    "5752bd140aae362035499578262ceac047f8706433433911b0fdb25403a1987b": (
        "thinlto_w2b-0ff057be855b225a.revm_state-c9787a677adbc1f3.revm_state.4ca3a514b2359b04-cgu.15.rcgu.o.rcgu.o",
        "_ZN4core3ptr88drop_in_place$LT$alloc..sync..ArcInner$LT$revm_bytecode..bytecode..BytecodeInner$GT$$GT$17h5af8b73ee20a1ed9E",
        [0x2312bb0]),
}


def digest(data):
    return sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def compiler(build, expected):
    member, name, starts = METHODS[expected]
    path, = sorted((build/HARNESS).glob("**/deps/"+member))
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
    return code, fields, dict(name=name, member=member, starts=starts, symbols=symbols)


def results(args):
    for path, expected in INPUTS.items():
        raw = (args.prior/PRIOR/"harness"/HARNESS/path).read_bytes()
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
    peers = {}
    for path, expected in PEER_PINS.items():
        raw = (args.peers/PEER/path).read_bytes()
        require(digest(raw) == expected, "archive control")
        peers[path] = raw
    archive = json.loads(peers["records.json"])
    require(archive["target_sha256"] == TARGET, "archive control ELF")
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
            if v == 0x2310540:
                peer = archive["records"][14]
                off = peer["source_offset"]
                archive_body = bytes.fromhex(peers["rebuilt.hex"].decode())[off:off+n]
                require(archive_body == code and peer["source_body_sha256"] == key and
                        peer["start"] == v and peer["end"] == v+n and peer["target_body_sha256"] == digest(native) and
                        [dict(r, width=4) for r in peer["relocations"]] == fields and peer["comparison"] == current,
                        "archive receipt drop corroboration")
                excluded = dict(id=prior["id"], index=index, peer=PEER, peer_index=14, pins=PEER_PINS,
                                prior_source_sha256=digest(previous), source_body_sha256=key, changed=changed,
                                target_body_sha256=digest(native), old=before, comparison=current)
                continue
            records.append(dict(id=prior["id"], start=v, end=v+n, fde=f["fde"], bytes=n,
                                component=prior["component"], dependency=prior["dependency"],
                                target_body_sha256=digest(native), prior_index=index,
                                prior_source_sha256=digest(previous), prior_symbol=prior["source_symbol"],
                                old=before, comparison=current, source_offset=len(blob), source_body_sha256=key,
                                relocations=fields, changed=changed))
            blob.extend(code)
    require(len({r["id"] for r in records}) == len(records) == 19 and len(blob) == 4245, "bounded cohort")
    data = dict(target_sha256=TARGET, harness=HARNESS, inputs=INPUTS, methods=methods,
                prior=CLAIMS, excluded=excluded, records=records, bodies_sha256=digest(blob))
    return {"bodies.bin": bytes(blob), "records.json": (json.dumps(data, indent=2, sort_keys=True)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--claims", type=Path, default=PACKET.parent)
    parser.add_argument("--peers", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in results(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift "+name)
        print(digest(data), name)
    print(TARGET, "19 newly relocation-qualified FDEs, 4245 compiler bytes, one excluded peer, zero raw matches")
