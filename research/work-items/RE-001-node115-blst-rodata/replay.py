"""Resolve both BLST data blocks from unmodified 0.3.17 inputs."""
import argparse
from collections import defaultdict
from io import BytesIO
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LINK = HERE.with_name("RE-002-node115-blst-server-link")
sys.path[:0] = [str(ROOT/"tools"), str(LINK)]
import rebuild as prior
import byte_progress as bp
from byte_progress import require, digest

INDEX = "research/data-windows.json"
SHARD = "research/data-windows/dep-native-libraries-blst.json"
REPORT = (HERE / "records.json").relative_to(ROOT).as_posix()
SOURCE = (HERE / "compiled.bin").relative_to(ROOT).as_posix()


def build(args, tmp):
    generated = prior.compare(args, tmp)
    for name, data in generated.items():
        require((LINK/name).read_bytes() == data, "source rebuild "+name)
    q = json.loads(generated["linked-comparison.json"])
    linked = prior.link(tmp, args.lld, **q["layout"])
    symbols = []
    for s in linked.get_section_by_name(".symtab").iter_symbols():
        a, n = s["st_value"], s["st_size"]
        if n and 0x954e00 <= a < 0x956d50:
            require(a+n <= 0x956d50, "symbol extent")
            symbols.append([hex(a), n, s.name])
    return q, linked, sorted(symbols)


def xrefs(node, linked, q, image):
    frames = {(r["start"],r["end"]) for r in prior.eh_frame_records(image)[1]}
    windows = {r["start"]:r for r in bp.load_registry(ROOT,"research/byte-windows.json")["windows"]
               if r["target"] == "node115" and r.get("dependency") == "native-libraries"}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    refs = defaultdict(list)
    for key, section in (("text", ".text"), ("assembly", ".asm")):
        start, stop = (q["results"][key][k] for k in ("start", "end"))
        lines = subprocess.check_output(["objdump", "-dw", f"--start-address={start:#x}",
                   f"--stop-address={stop:#x}", node], text=True)
        for line in lines.splitlines():
            if "(%rip)" not in line:
                continue
            m = re.search(r"# ([0-9a-f]+) ", line)
            if not m:
                continue
            addr = int(m[1],16)
            blocks = [k for k in ("constants", "assembly_constants")
                      if q["results"][k]["start"] <= addr < q["results"][k]["end"]]
            if not blocks:
                continue
            block, = blocks
            pc = int(line.split(":")[0], 16)
            row, = (r for f,r in windows.items() if f <= pc < r["end"])
            f, end = row["start"], row["end"]
            code = prior.read(linked.get_section_by_name(section), f, end-f)
            require((f,end) in frames and digest(code) == row["target_body_sha256"]
                    == row["source"]["body_sha256"], "registered raw-equal consumer")
            i, = cs.disasm(code[pc-f:], pc, count=1)
            # Capstone 5 reports a two-byte size for a 66-prefixed MOVDQA.
            # Check the encoded PC32 bytes directly against both decoders.
            field = i.bytes[i.disp_offset:i.disp_offset+4]
            require(i.bytes.hex() in line.replace(" ", "") and len(field) == 4
                    and int.from_bytes(field, "little", signed=True) == i.disp
                    and i.address+i.size+i.disp == addr
                    and any(o.type == capstone.x86.X86_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP
                            for o in i.operands), f"operand {line} {i} disp {i.disp_size} {i.disp}")
            if i.disp_size != 4:
                print(hex(pc), i.mnemonic, "decoder width", i.disp_size, "encoded field", field.hex(), flush=True)
            refs[block].append([hex(f), hex(pc), i.bytes.hex(), hex(addr)])
    return refs


def main(args):
    write = args.register
    node = ROOT/"artifacts/node/115/hl-node"
    image = node.read_bytes()
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        q, linked, symbols = build(args, Path(tmp))
    refs = xrefs(node, linked, q, image)
    print(prior.TARGET, "node #115", flush=True)
    print(prior.ARCHIVE, "blst 0.3.17", flush=True)
    ro = prior.ELFFile(BytesIO(image)).get_section_by_name(".rodata")
    rows, records, compiled = [], [], bytearray()
    for key, section, label, count in (("constants", ".rodata", "server.c", 186),
                                       ("assembly_constants", ".aro", "assembly.S", 4)):
        sec = linked.get_section_by_name(section)
        data, a = sec.data(), sec["sh_addr"]
        n, h = len(data), digest(data)
        require(h == q["results"][key]["sha256"] and len(refs[key]) == count
                and data == prior.read(ro, a, n), "data block")
        for delta in (-1,1):
            require(data != prior.read(ro, a+delta, n), "shift")
        for off in (0, n//2, n-1):
            bad = bytearray(data)
            bad[off] ^= 1
            require(bp.compare_data(bad, data, [], {}, a)["raw_difference_offsets"] == [off],
                    "bit control")
        print(label, hex(a), n, h, len(set(r[0] for r in refs[key])), "consumers", count, "xrefs", flush=True)
        records.append(dict(address=hex(a), size=n, source=label, sha256=h, refs=refs[key]))
        rows.append(dict(id=f"node115-blst-{a:x}", target="node115", component="foundation",
                         dependency="native-libraries", section=".rodata", address=a, size=n,
                         target_body_sha256=h, source_kind="BLST 0.3.17 GCC 13.3 and rust-lld",
                         label="BLST "+label+" linked constants",
                         boundary_basis="Complete linked output section with RIP-relative references",
                         evidence=REPORT, relocations=None,
                         source=dict(path=SOURCE, encoding="binary", offset=len(compiled),
                                     length=n, body_sha256=h)))
        compiled.extend(data)
    print(len(symbols), "sized C symbols", flush=True)
    print(len(rows), "blocks,", len(compiled), "bytes", flush=True)
    print(digest(compiled), "compiled.bin", flush=True)
    report = (json.dumps(dict(target_sha256=prior.TARGET, archive_sha256=prior.ARCHIVE,
                              symbols=symbols, sections=records), indent=2)+"\n").encode()
    index = json.loads((ROOT / INDEX).read_bytes(), object_pairs_hook=bp.unique_object)
    require(index["targets"]["node115"]["sha256"] == prior.TARGET, "target")
    shard = dict(schema_version=1, windows=[], data_windows=rows)
    if write:
        (ROOT / SOURCE).write_bytes(compiled)
        (ROOT / REPORT).write_bytes(report)
        (ROOT / SHARD).write_text(json.dumps(shard, indent=2)+"\n")
        index["evidence_sha256"].update({SOURCE:digest(compiled), REPORT:digest(report)})
        if SHARD not in index.setdefault("shards", []):
            index["shards"].append(SHARD)
        (ROOT / INDEX).write_text(json.dumps(index, indent=2)+"\n")
    require((ROOT / SOURCE).read_bytes() == compiled and (ROOT / REPORT).read_bytes() == report
            and bp.load_registry(ROOT, SHARD) == shard and SHARD in index["shards"], "replay")
    components = json.loads((ROOT / "research/components.json").read_bytes())["components"]
    coverage = bp.load_coverage(ROOT, INDEX, components)
    checked = [r for r in coverage["data_windows"] if r["evidence"] == REPORT]
    require(len(checked) == len(rows) and all(r["raw_equal"] and not r["relocation_bytes"]
            for r in checked), "coverage")
    print("Raw equal without masks. Both shifts and three bit flips rejected for every section.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("crate", type=Path)
    parser.add_argument("--cc", required=True)
    parser.add_argument("--lld", required=True)
    parser.add_argument("--register", action="store_true")
    main(parser.parse_args())
