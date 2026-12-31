"""RE-012 #3927. Rebuild the remaining read-only references of the 853-body audit."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from unwind_compare_115 import SHA256, load_target, require

SHARD = ROOT / "research/data-windows/fp-node-runtime-read-only.json"
AUDIT = HERE.parent / "RE-012-i3927-relocation-audit/records.json"
Q = "RE-012-node115-agy-runtime-batch1/model/src/lib.rs"
EV = "RE-012-node115-evm-kvs-page-loop/harness/src/bin/evm-pages.rs"
WAVE = "RE-012-i3927-node-runtime-dec24-wave"
PEER = HERE.parent / "RE-012-node115-peer-reject-display/records.json"


def digest(raw):
    return sha256(raw).hexdigest()


def compile_probe(folder):
    output = folder / "probe.o"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--crate-type=lib", "--emit=obj",
                    "-Copt-level=3", "-Coverflow-checks=yes", "probe.rs", "-o", output],
                   cwd=HERE, check=True)
    with output.open("rb") as stream:
        obj = ELFFile(stream)
        symbols = obj.get_section_by_name(".symtab")
        result = {}
        for name in ("H2_DEFAULTS", "SATURATED_SECONDS", "NANOS_PER_SECOND", "ROUND_RATES", "ABCI_LATENCY"):
            symbol, = symbols.get_symbol_by_name(name)
            section = obj.get_section(symbol["st_shndx"])
            require(section.name.startswith(".rodata") and not symbol["st_value"] and
                    symbol["st_size"] == section["sh_size"], name)
            result[name] = section.data()
        for name in ("forward", "logs", "show", "reach"):
            rel, = [s for s in obj.iter_sections() if s.name in
                    (".rela.text." + name, ".rela.text.unlikely." + name)]
            candidates = []
            for r in rel.iter_relocations():
                sym = symbols.get_symbol(r["r_info_sym"])
                if r["r_info_type"] != 2 or not isinstance(sym["st_shndx"], int):
                    continue
                sec = obj.get_section(sym["st_shndx"])
                if not sec.name.startswith(".rodata"):
                    continue
                require(r["r_addend"] == -4, "template addend")
                at = sym["st_value"]
                size = sym["st_size"] or sec["sh_size"]
                require(at + size <= sec["sh_size"], "template extent")
                candidates.append(sec.data()[at:at+size])
            result[name], = candidates
    return result


def rejection(image, strings):
    # The handlers and the Display formatter use different copies of the
    # same three strings. Resolve the former through the loader slots.
    require(len(strings) == 3, "admission count")
    sizes = struct.pack("<3Q", *map(len, strings))
    check_bytes(image, 0x606F30, sizes)
    offsets = []
    cursor = 0
    for i, literal in enumerate(strings):
        handler = int(image.slots[0x644B090 + 8*i], 16)
        require(handler == 0x60582B + cursor, "handler tag order")
        check_bytes(image, handler, literal)
        display = 0x93AC73 + cursor
        check_bytes(image, display, literal)
        offsets.append(display - 0x93C6A0)
        cursor += len(literal)
    return sizes, struct.pack("<3i", *offsets)


def check_bytes(image, address, raw):
    require(bool(raw), "empty object")
    left = image._offset(".rodata", address)
    right = image._offset(".rodata", address+len(raw)-1)
    require(image.data[left:right+1] == raw, f"object bytes {address:#x}")


def objects(image, probe):
    # (base, payload, label, source path, [(FDE, operand offset, interior offset)])
    result = []

    def add(base, raw, label, source, va, field, extra=()):
        result.append((base, raw, label, source, [(va, field, 0), *extra]))

    def original(source):
        return (HERE.parent / source).read_text()

    def literal(base, label, source, va, field, extra=()):
        require('"' + label + '"' in original(source), label)
        add(base, label.encode(), label, source, va, field, extra)

    literal(0x459FF0, "Full", "RE-001-i3906-line-serializer-targets/records.rs", 0x4D6D170, 300)
    literal(0x455EE0, "execution_sender", "RE-012-i3927-node-runtime-1226-peers/harness/publisher/src/publisher.rs",
            0x4DFE550, 68)
    literal(0x9188E2, "node-artifact-2", "RE-012-i3927-node-runtime-dec25-wave1/harness/home/src/artifact.rs",
            0x4E4CBB0, 92)
    literal(0x92A7F5, "slow_abci_engine_read_increment", "RE-012-node115-replay-counter-5647da0/read.rs",
            0x5647DA0, 359)
    literal(0x94A8DC, "Matching variant not found", "RE-012-i3927-hl-node-cli-validators-and-opts/hl_deps.rs",
            0x564DF90, 207, [(0x564DF90, 195, 10)])
    literal(0x459E84, ".lz4", WAVE + "22/harness/base/src/fu.rs", 0x595B520, 562)
    literal(0x93AB82, "child_peers status", "RE-012-node115-child-peers-status/probe/node/src/gossip_rpc.rs",
            0x5A61E40, 422)
    literal(0x938671, "reset_counters", WAVE + "44/harness/base/src/buckets.rs", 0x5A628D0, 1725)
    literal(0x467848, "%Y-%m-%dT%H:%M:%SZ", WAVE + "26/harness/src/replica.rs", 0x5A6DD30, 98)
    literal(0x605C12, "wrote evm kvs to stream", EV, 0x2AE27C0, 4170)

    for base, name, va, field in [
        (0x450C60, "H2_DEFAULTS", 0x2AE1360, 305),
        (0x4523D0, "SATURATED_SECONDS", 0x2AE27C0, 2466),
        (0x452850, "NANOS_PER_SECOND", 0x4FC2F30, 634),
        (0x458800, "ROUND_RATES", 0x2CBFD10, 409),
        (0x459A88, "ABCI_LATENCY", 0x51C9CB0, 282),
        (0x434B16, "forward", 0x2E06AC0, 261),
        (0x449FAF, "logs", 0x5A70F30, 97),
        (0x60EB1C, "show", 0x2BACAD0, 212),
        (0x605D85, "reach", 0x2AE6D70, 3426),
        (0x60F16A, "reach", 0x2CB2570, 3426),
    ]:
        add(base, probe[name], name, HERE.name + "/probe.rs", va, field)

    def signers(name, count):
        init = original(Q).split("const " + name + ":", 1)[1].split("=", 1)[1].split(";", 1)[0]
        raw = bytes(int(x, 16) for x in re.findall(r"0x[0-9a-f]{2}", init))
        require(len(raw) == 20*count, "signer width")
        return raw

    add(0x46491E, signers("QUORUM_2_SIGNERS", 2)[20:], "Second quorum address", Q, 0x14C4570, 137)
    for i, field in enumerate((138, 337, 529, 721)):
        key = "Q5_" + str(i+1)
        add(0x464932 + 20*i, signers(key, 1), key, Q, 0x14C4020, field)

    peer = json.loads(PEER.read_bytes())
    require(peer["target_sha256"] == SHA256, "peer target")
    row, = peer["records"]
    text = (ROOT / "src/node-runtime/src/connections.rs").read_text()
    block = text.split("impl PeerRejectReason {", 1)[1].split("\n}", 1)[0]
    labels = re.findall(r'Self::\w+ => "([^"]+)"', block)
    require(labels == row["literals"], "reconstructed admission strings")
    strings = [s.encode() for s in labels]
    sizes, offsets = rejection(image, strings)
    source = str(PEER.relative_to(HERE.parent))
    add(0x93C688, sizes, "Peer rejection lengths", source, 0x5AABAF0, 9)
    add(0x93C6A0, offsets, "Peer rejection offsets", source, 0x5AABAF0, 20)
    result.extend([
        (0x606F30, sizes, "Connection handler lengths", source, []),
        (0x60582B, b"".join(strings), "Connection handler strings", source, []),
        (0x93AC73, b"".join(strings), "Peer rejection Display strings", source, []),
    ])
    return sorted(result)


def reference(image, decoder, window, field, address, available):
    start = window["start"]
    end = window["end"]
    require(image.fdes[start]["end"] == end, "single FDE")
    body = image.body(start, end-start)
    require(digest(body) == window["target_sha256"], "target body")
    insns = list(decoder.disasm(body, start))
    require(sum(i.size for i in insns) == len(body), "complete decode")
    found = [i for i in insns if i.disp_offset and i.address+i.disp_offset == start+field]
    require(len(found) == 1, f"displacement field {start:#x}+{field}")
    ins = found[0]
    # Capstone 5.0.7 reports a two-byte displacement for the 66-prefixed
    # pand and divpd. All of these instructions end with the RIP disp32.
    require(ins.disp_offset+4 == ins.size and struct.unpack_from("<i", body, field)[0] == ins.disp,
            "encoded disp32")
    mem, = [o for o in ins.operands if o.type == capstone.x86.X86_OP_MEM]
    require(mem.mem.base == capstone.x86.X86_REG_RIP and ins.address+ins.size+ins.disp == address,
            "RIP destination")
    require(ins.mnemonic == "lea" or mem.size <= available, "load extends beyond object")
    return dict(start=start, field=field, address=address, instruction=ins.bytes.hex(), op=ins.mnemonic)


def measure(image, entries, audit):
    require(audit["target_sha256"] == SHA256, "audit target")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    bodies = {w["start"]: w for w in audit["windows"]}
    # These additional callers are still unmatched. Validate their table
    # references without treating either function as compared.
    handlers = []
    for start, end, lea in ((0x2ACCEE0, 0x2AD0DB0, 0x2ACDBEF), (0x2AD0DB0, 0x2AD4DB7, 0x2AD1B10)):
        require(image.fdes[start]["end"] == end, "handler FDE")
        insns = list(md.disasm(image.body(start, end-start), start))
        require(sum(i.size for i in insns) == end-start, "handler decode")
        for pc, dest in ((lea, 0x606F30), (lea+11, 0x644B090)):
            ins, = [i for i in insns if i.address == pc]
            require(ins.mnemonic == "lea" and ins.operands[1].mem.base == capstone.x86.X86_REG_RIP and
                    pc + ins.size + ins.disp == dest, "handler reference")
            handlers.append(dict(start=start, pc=pc, destination=dest))
    data, rows, windows, sources = bytearray(), [], [], {}
    end = 0
    for base, raw, label, source, sites in entries:
        require(base >= end, "overlap")
        end = base + len(raw)
        check_bytes(image, base, raw)
        refs = []
        for va, field, delta in sites:
            require(0 <= delta < len(raw), "interior offset")
            operands = [r for r in bodies[va]["rows"] if r[0] == field]
            require(len(operands) == 1 and operands[0][1:3] == [2, delta-4], "PC32 addend")
            refs.append(reference(image, md, bodies[va], field, base+delta, len(raw)-delta))
        name = "node115-runtime-read-only-" + format(base, "x")
        sources[source] = digest((HERE.parent / source).read_bytes())
        rows.append(dict(address=base, size=len(raw), label=label, source=source,
                         digest=digest(raw), offset=len(data), references=refs))
        windows.append(dict(
            id=name, target="node115", component="node-runtime", label=label,
            section=".rodata", address=base, size=len(raw), target_body_sha256=digest(raw),
            source=dict(path=str((HERE / "objects.bin").relative_to(ROOT)), encoding="binary",
                        offset=len(data), length=len(raw), body_sha256=digest(raw)),
            source_kind="Rust probe, reconstructed constants and typed peer rejection tables",
            boundary_basis=("Source extent and RIP-relative operand in a fully decoded #115 FDE" if sites else
                            "Three admission tags, string lengths, handler slots and Display offsets"),
            evidence=str((HERE / "records.json").relative_to(ROOT)), relocations=None))
        data.extend(raw)
    return (dict(target_sha256=SHA256, inputs=sources, handlers=handlers, objects=rows), bytes(data),
            dict(schema_version=1, windows=[], data_windows=windows))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_target()
    audit = json.loads(AUDIT.read_bytes())
    with tempfile.TemporaryDirectory() as d:
        entries = objects(image, compile_probe(Path(d)))
    doc, data, shard = measure(image, entries, audit)
    for path, item in [(HERE / "records.json", doc), (HERE / "objects.bin", data), (SHARD, shard)]:
        raw = item if isinstance(item, bytes) else (json.dumps(item, indent=2, sort_keys=True)+"\n").encode()
        if args.write:
            path.write_bytes(raw)
        require(path.read_bytes() == raw, path.name)
    print("RE-012 #3927 offline Linux x86-64 node #115", SHA256)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(), "Capstone", capstone.__version__)
    for row in doc["objects"]:
        print(hex(row["address"]), row["label"], row["size"], row["digest"])
    print(len(entries), "objects", sum(len(r[-1]) for r in entries), "addresses", len(data), "bytes", digest(data))


if __name__ == "__main__":
    main()
