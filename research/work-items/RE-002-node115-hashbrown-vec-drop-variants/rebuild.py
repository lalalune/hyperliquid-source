"""Recheck unmatched #115 Vec drop methods with an independent release probe."""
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
    "rt_cli_regex_par_crypto": {
        "Cargo.toml": "6c36b60c0069c920c4c60107f9988b0084ed1ea501a36f78e984bfe7164e8dcd",
        "Cargo.lock": "380c293754f4ea30fb71b03834a0d7fc4f848d3e99510ee15727f9770704679d",
        "src/main.rs": "ac2c6239a812712feab6d3b82beb6faf7aa1c169396f585eadf9d7918a712f6f"
    },
    "thinlto_sv1": {
        "Cargo.toml": "da9414d3e40ed6533d009486d6507a9300a5ee1e5b4fea8776a9b83788eb7e27",
        "Cargo.lock": "96e816e7114a7b693aa570896fdd72edcf5f09924e0a4b8b16064d1b8ceb6557",
        "src/main.rs": "9c1811750902c333b62b493b59becc341d6d0aea678235867b2c24d684735557"
    },
    "thinlto_sv2": {
        "Cargo.toml": "2dbe2d279e78085cf25e29d563b09d35fcad73de29025ff0405d95ca81e4cfbb",
        "Cargo.lock": "cc32fa6f79c41c83cb177e2794d2faea7c64c2170b718123bc924089fc34eadc",
        "src/main.rs": "7ce2b0d31785c14a53242e6f8f28c08fe56ee53e217bc0c241e0cc4855477dd3"
    }
}
CENSUS = "RE-002-i3929-harness-same-extent-census"
CLAIMS = {
    "census.json": "a0f9ec4bf74ba8482d995cf1cd2d9c840e880ed7c52bfc872291e463311321cf",
    "bodies.bin": "01766d1b81aa41e9eef0f90ca444834740834f6f6b18c74a5d14c208c6b86ae3",
}
METHODS = {
    "bd34281896cb85743fb56b2eff7baabe6c40a2773adedd6d327c46c55a9b4ca8": (
        "rt_cli_regex_par_crypto",
        "rt_cli_regex_par_crypto-b87adbf2d1159654.regex_automata-3ab78c7c45ced1ff.regex_automata.e8f5b89e54784be1-cgu.02.rcgu.o.rcgu.o",
        "_ZN70_$LT$alloc..vec..Vec$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17hcd6e7b28d1a4b697E",
        [0x2327940]),
    "47d8e63935ffc46cc4f338356898f49f259c6fcafb7524ec9dc7a9b58c284be1": (
        "rt_cli_regex_par_crypto",
        "rt_cli_regex_par_crypto-b87adbf2d1159654.regex_syntax-fa29aa43418e6c19.regex_syntax.33f38e3a91069d6f-cgu.02.rcgu.o.rcgu.o",
        "_ZN70_$LT$alloc..vec..Vec$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17hc2c6433b48c01b71E",
        [0x2325510, 0x2327450]),
    "f6d22e6349611d99e58f6e9e498ce98a86387ae58bb6d32758d7f936f79fd2c1": (
        "thinlto_sv1",
        "thinlto_sv1-eefa8ce319e0a58e.log4rs-da0b74a4471f71a1.log4rs.47a507694295924e-cgu.12.rcgu.o.rcgu.o",
        "_ZN70_$LT$alloc..vec..Vec$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17hfffd84975d69d919E",
        [0x23251c0, 0x2327c00]),
    "aed9fec5bc712694d98f125d8795d8480571eef25231f68a0a6c7527eb5d4d78": (
        "thinlto_sv2",
        "thinlto_sv2-1f48a23967b8faa4.thinlto_sv2.aba4b4b649778d93-cgu.10.rcgu.o",
        "_ZN70_$LT$alloc..vec..Vec$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h59061a072c93cf07E",
        [0x2325490, 0x2325c40]),
    "a59746231c55dc09c4704b0ad59b17c69a4e2183472a48873cb98521baad9252": (
        "thinlto_sv2",
        "thinlto_sv2-1f48a23967b8faa4.thinlto_sv2.aba4b4b649778d93-cgu.10.rcgu.o",
        "_ZN70_$LT$alloc..vec..Vec$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17hb6e77b2f50b3dcb0E",
        [0x2326300]),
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
            require(prior["source_symbol"].split("17h")[0] == method["name"].split("17h")[0], "drop family")
            siblings = {}
            for alt, (other, other_fields, _) in compiled.items():
                if alt == key or len(other) != n:
                    continue
                competing = compare(other, native, other_fields)
                failures = competing["non_relocation_difference_offsets"]
                require(failures and not competing["relocation_qualified"], "competing layout under own mask")
                siblings[alt] = failures
            width = 1 if n == 116 else 4
            require(code[38:41].hex() == ("488d5f" if width == 1 else "488d9f") and
                    code[85:88].hex() == ("4c8d63" if width == 1 else "4c8da3"),
                    "normal and cleanup iteration")
            strides = [int.from_bytes(code[i:i+width], "little", signed=True) for i in (41, 88)]
            require(strides[0] == strides[1] > 0 and
                    all(i in range(41, 41+width) or i in range(88, 88+width) for i in changed),
                    "stride-only difference")
            calls = []
            for field in fields[:2]:
                j = field["offset"]
                require(native[j-1] == 0xe8 and field["addend"] == -4, "direct call")
                calls.append(v+j+4+int.from_bytes(native[j:j+4], "little", signed=True))
            require(calls[0] == calls[1] and calls[0] in frames, "common target FDE")
            records.append(dict(stride=strides[0], target_drop=calls[0],
                                sibling_failures=siblings, id=prior["id"], start=v, end=v+n, fde=f["fde"], bytes=n,
                                component=prior["component"], dependency=prior["dependency"],
                                target_body_sha256=digest(native), prior_index=index,
                                prior_source_sha256=digest(previous), prior_symbol=prior["source_symbol"],
                                old=before, comparison=current, source_offset=len(blob), source_body_sha256=key,
                                relocations=fields, changed=changed))
            blob.extend(code)
    require(len({r["id"] for r in records}) == len(records) == 8 and len(blob) == 946, "bounded cohort")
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
    print(TARGET, "8 newly relocation-qualified FDEs, 946 compiler bytes, zero raw matches")
