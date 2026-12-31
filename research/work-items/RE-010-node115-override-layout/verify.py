"""RE-010 #3924. Place the two-hop resolver and its VecDeque dependency."""
import argparse
import csv
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-010-node115-dispatch-admission"
SPEC = importlib.util.spec_from_file_location("resolver_edges", HERE.parent / "RE-010-node115-evm-handlers/verify.py")
evm = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(evm)
d, require = evm.d, evm.d.require
SOURCE = evm.ROOT / "src/action-dispatch/tests/override_lookup/native.rs"
START, SEARCH, MEMCMP = 0x2a8ab70, 0x24cd450, 0x64dfb50
ROOTS = {START: ("8resolver7resolve17h", 741, 0xd7b480),
         SEARCH: ("16binary_search_by17h", 477, 0xd189b0)}


def build():
    work = evm.ROOT / "work"
    work.mkdir(exist_ok=True)
    found = {}
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        (Path(tmp) / "main.rs").write_bytes(SOURCE.read_bytes())
        subprocess.run(["rustc", "+1.95.0", *evm.FLAGS, "main.rs"], cwd=tmp, check=True)
        for file in Path(tmp).glob("main.main.*.rcgu.o"):
            obj = d.Object(file.read_bytes())
            for symbol, index, value, length in obj.functions:
                for start, (marker, size, _) in ROOTS.items():
                    if marker not in symbol:
                        continue
                    text = ".text." + symbol
                    body = obj.data[text]
                    require(start not in found and value == 0 and length == len(body) == size
                            and obj.sections[index]["name"] == text, "FUNC extent")
                    refs = [dict(offset=p, kind=k, width=4, symbol=s, addend=a)
                            for p, k, s, a in obj.relocations(text)]
                    pc, = [p for p, k, s, a in obj.relocations(".eh_frame")
                           if (k, s, a) == (2, text, 0)]
                    frame = obj.data[".eh_frame"][pc-8:pc-8+80]
                    require(struct.unpack_from("<I", frame)[0] == 76, "frame size")
                    found[start] = symbol, body, refs, frame
    require(found.keys() == ROOTS.keys(), "missing function")
    return found


def check(start, source, target, refs, search):
    require(len(source) == len(target) == ROOTS[start][1], "extent")
    ops = d.decode(source, 0)
    fields = {i.address + i.size - 4: i for i in ops.values()
              if "rip" in i.op_str or i.bytes[0] == 0xe8 and i.mnemonic == "call"}
    expected = [91, 279, 611] if start == START else [68, 227, 272, 384, 430]
    require(list(fields) == expected and len(refs) == len(expected), "operands")
    if start == START:
        require([(op.address, op.op_str) for op in ops.values()
                 if op.mnemonic == "call" and op.bytes[0] != 0xe8] ==
                [(0xb1, "rbp"), (0x1a3, "rbp")], "tree comparisons")
    linked = bytearray(source)
    for pos, ref in zip(expected, refs, strict=True):
        direct = fields[pos].bytes[0] == 0xe8
        dest, kind, label = (SEARCH, 4, search) if direct else (MEMCMP, 9, "memcmp")
        require(ref == dict(offset=pos, kind=kind, width=4, symbol=label, addend=-4)
                and source[pos:pos+4] == bytes(4), "relocation")
        struct.pack_into("<i", linked, pos, dest - start - pos - 4)
    require(linked == target, "placed body")
    result = d.compare(source, target, refs)
    require(result["relocation_qualified"], "comparison")
    return result


def frame_check(node, start, frame):
    _, size, addr = ROOTS[start]
    pos = node.offset(addr)
    length = 80 if start == START else 76
    native = node.blob[pos:pos+length]
    require(struct.unpack_from("<IIiI", native) == (length-4, addr+4-0xca6ed8, start-addr-8, size),
            "native frame")
    require(len(frame) == 80 and struct.unpack_from("<IIiI", frame) == (76, 28, 0, size)
            and frame[16:] == native[16:] + bytes(80-length), "frame program")
    return native.hex()


def callers(node):
    sites = {}
    with (BASE / "calls.tsv").open() as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            addr = int(row["start"], 0)
            item = row["calls_va_to_target"].split()[0]
            site = int(item.split(">")[0], 0)
            _, end = node.exact_fde(addr)
            off = node.offset(addr)
            body = node.blob[off:off+end-addr]
            require(d.digest(body) == row["sha256"], "caller digest")
            op = d.decode(body, addr)[site]
            require(op.bytes[0] == 0xe8 and d.dest(op) == START, "resolver edge")
            sites[row["arm"]] = hex(site)
    require(len(set(sites.values())) == 92, "caller count")
    return sites


def verify(rebuild=False, write=False):
    node = d.read_target(d.NODE.read_bytes())
    path, code = HERE / "records.json", HERE / "rebuilt.hex"
    if rebuild or write:
        compiler = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
        require(compiler.startswith("rustc 1.95.0 ") and "LLVM version: 22.1.2" in compiler, "compiler")
        obj = build()
        require(obj == build(), "repeat build")
        print(compiler.strip())
        print("Two independent rustc builds agree")
    else:
        raw = bytes.fromhex(code.read_text())
        obj = {r["start"]: (r["symbol"], raw[r["source_offset"]:][:r["length"]],
                            r["relocations"], bytes.fromhex(r["object_frame"]))
               for r in json.loads(path.read_text())["records"]}
    print("node115", d.SHA)
    records, data = [], bytearray()
    for start in ROOTS:
        symbol, source, refs, frame = obj[start]
        require(ROOTS[start][0] in symbol, "symbol")
        _, end = node.exact_fde(start)
        pos = node.offset(start)
        target = node.blob[pos:pos+end-start]
        result = check(start, source, target, refs, obj[SEARCH][0])
        records.append(dict(start=start, end=end, symbol=symbol, length=len(source), file_offset=pos,
                            source_offset=len(data), source_body_sha256=d.digest(source),
                            target_body_sha256=d.digest(target), relocations=refs, comparison=result,
                            object_frame=frame.hex(), target_frame=frame_check(node, start, frame)))
        print(f"{start:#x}..{end:#x}: {result['raw_equal_bytes']}/{len(source)} raw, "
              f"{result['equal_non_relocation_bytes']} equal outside {len(refs)} checked fields")
        data.extend(source)
    old = bytes.fromhex((BASE / "rebuilt.hex").read_text())[477:477+728]
    require(d.digest(old) == "7d5bab54a361ebc2fa9dae591d47c6c7815b9c65418fc80d1a8aa06de8a08992",
            "previous candidate")
    packet = dict(target_sha256=d.SHA, compiler="rustc 1.95.0 LLVM 22.1.2",
                  flags=evm.FLAGS, capstone=d.capstone.__version__, source_sha256=d.digest(SOURCE.read_bytes()),
                  prior_length=len(old), prior_sha256=d.digest(old), records=records,
                  callers=callers(node), memcmp=evm.slots(node)[hex(MEMCMP)])
    for dest, content in ((path, json.dumps(packet, indent=2, sort_keys=True) + "\n"),
                          (code, "\n".join(data[i:i+64].hex() for i in range(0, len(data), 64)) + "\n")):
        if write:
            dest.write_text(content)
        require(dest.read_text() == content, dest.name)
    print("92 resolver edges and memcmp GLOB_DAT checked")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    verify(args.rebuild, args.write)
