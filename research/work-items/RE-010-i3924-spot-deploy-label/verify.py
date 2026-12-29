"""RE-010 #3924, the central spot-deploy label arm. Compile only the MIT probe."""
import io
import json
import struct
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
import unwind_compare_115 as unwind

HERE = Path(__file__).resolve().parent
SOURCE = Path("research/work-items/RE-007-node115-dex-registry-deployer-label/probe")
PC = 0x2C55890
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SITES = [
    (84, 9, "11label_taken17", 0x64E7D18),
    (100, 2, ".rodata.", 0x60E67D),
    (151, 4, "4hash17", 0x2B6E540),
    (215, 4, "4find17", 0x26FE810),
    (232, 2, ".rodata.", 0x60E663),
    (264, 9, "_rjem_sdallocx", 0x64DF4A0),
    (354, 4, "5store17", 0x26F7950),
    (383, 9, "_rjem_sdallocx", 0x64DF4A0),
    (391, 4, "_Unwind_Resume", 0x63F0A50),
]


def check(ok, message):
    if not ok:
        raise ValueError(message)


def compile_probe(root, variant):
    # Keep the four-level relative vendor paths and the upstream lockfile intact.
    probe = root / "label/probe"
    sources = ["Cargo.toml", "Cargo.lock", "src/main.rs", "support/Cargo.toml", "support/src/lib.rs"]
    hashes = {}
    for f in sources:
        data = (SOURCE / f).read_bytes()
        hashes[f] = sha256(data).hexdigest()
        (probe / f).parent.mkdir(parents=True, exist_ok=True)
        (probe / f).write_bytes(data)
    path = probe / "src/main.rs"
    text = path.read_text(encoding="utf-8")
    expr = "support::label_taken(&label, &self.chs, &self.eng)"
    check(text.count(expr) == 1 and text.count("v.insert(label);") == 3, "source drift")
    if variant != "inline-reference":
        text = text.replace(expr, "{ let engine = &self.eng; support::label_taken(&label, &self.chs, engine) }")
    if variant != "inline-insertion":
        text = text.replace("v.insert(label);", "store(v, label);")
        text += "\n" + (HERE / "store.rs").read_text(encoding="utf-8")
    path.write_text(text, encoding="utf-8")
    hashes["compiled main"] = sha256(path.read_bytes()).hexdigest()
    subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
                    "-j2", "--", "--cfg", "neg_late_eng", "-Csave-temps"], cwd=probe, check=True)
    found = []
    for p in (probe / "target/release/deps").glob("dexreg_deployer_label-*.dexreg*.rcgu.o"):
        obj = unwind.Object(p.read_bytes())
        for names, idx, off, size in obj.functions():
            if any("2St9set_label17" in n for n in names):
                found.append((obj, idx, off, size))
    selected, = found
    return hashes, selected


def qualify(node, result):
    hashes, (obj, idx, off, size) = result
    target = node.frame(PC)
    body, fields = obj.body(idx, off, size)
    native = node.body(PC, target["range"])
    check(off == 0 and len(body) == size == 395 and unwind.same_code(body, fields, native), "body")
    check(fields == tuple((p, 4) for p, *_ in SITES), "fields")
    frame = obj.frame(idx, off)
    check(unwind.cause(frame, target) == "equal", "unwind")
    check(target["sites"] == [(79, 140, 365, 0), (219, 176, 0, 0)], "cleanup")
    elf = ELFFile(io.BytesIO(obj.data))
    section = elf.get_section(idx)
    rel = elf.get_section_by_name(".rela" + section.name)
    syms = elf.get_section(rel["sh_link"])
    records = []
    for row, (pos, kind, label, addr) in zip(rel.iter_relocations(), SITES, strict=True):
        sym = syms.get_symbol(row["r_info_sym"])
        name = sym.name or elf.get_section(sym["st_shndx"]).name
        check((pos, kind, -4) == (row["r_offset"], row["r_info_type"], row["r_addend"])
              and label in name and not sym["st_value"], "symbol")
        check(body[pos:pos+4] == bytes(4), "object field")
        if kind == 2:
            literal = elf.get_section(sym["st_shndx"]).data()
            check(literal == (b"duplicate deployer label" if pos == 100 else b"deployer label already set"),
                  "message")
            at = node._offset(".rodata", addr)
            check(node.data[at:at+len(literal)] == literal, "message data")
        records.append(dict(offset=pos, width=4, type=kind, addend=-4, symbol=name, destination=addr))

    def accepts(data):
        return unwind.same_code(body, fields, data) and all(
            PC+p+4+struct.unpack_from("<i", data, p)[0] == dest for p, _, _, dest in SITES)

    check(accepts(native), "destination")
    for i in range(size):
        changed = bytearray(native)
        changed[i] ^= 1
        check(not accepts(changed), "mutation")
    return dict(start=PC, end=PC+size, hashes=hashes, native=native.hex(), object=body.hex(),
                source_offset=0, source_body_sha256=sha256(body).hexdigest(),
                relocations=records, raw=sum(a == b for a,b in zip(body, native)),
                unwind={k: v.hex() if isinstance(v, bytes) else v for k,v in target.items()})


def context(node):
    call = node.body(0x294908A, 5)
    check(node.frame(0x2948700)["range"] == 2759 and call[0] == 0xE8
          and 0x294908F+struct.unpack_from("<i", call, 1)[0] == PC, "caller")
    check(node.slots[0x64E7D18] == "0x446a8e0" and node.slots[0x64DF4A0] == "0x635de30", "slots")
    extents = {}
    for pc, size in [(0x446A8E0, 553), (0x2B6E540, 363), (0x26FE810, 300), (0x26F7950, 993)]:
        check(node.frame(pc)["range"] == size, "helper FDE")
        extents[hex(pc)] = size
    elf = ELFFile(io.BytesIO(node.data))
    rel = elf.get_section_by_name(".rela.plt")
    symbols = elf.get_section(rel["sh_link"])
    slot, = [r["r_offset"] for r in rel.iter_relocations() if r["r_info_type"] == 7
             and symbols.get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"]
    at = node._offset(".plt", 0x63F0A50)
    stub = node.data[at:at+6]
    check(stub[:2] == b"\xff\x25" and 0x63F0A56+struct.unpack_from("<i", stub, 2)[0] == slot, "PLT")
    return dict(caller=call.hex(), helpers=extents, resume=[slot, stub.hex()])


def run():
    node = unwind.load_target()
    check(sha256(node.data).hexdigest() == SHA, "digest")
    with TemporaryDirectory(dir="work") as a, TemporaryDirectory(dir="work") as b:
        record = qualify(node, compile_probe(Path(a), "separate"))
        check(record == qualify(node, compile_probe(Path(b), "separate")), "two builds")
        controls = {}
        for name in ("inline-reference", "inline-insertion"):
            _, (obj, idx, off, size) = compile_probe(Path(a), name)
            body, fields = obj.body(idx, off, size)
            check(not unwind.same_code(body, fields, node.body(PC, 395)), name)
            controls[name] = dict(size=size, body=body.hex(), fields=fields)
    return dict(target=SHA, context=context(node), records=[record], controls=controls)


if __name__ == "__main__":
    doc = run()
    report = json.dumps(doc, indent=2) + "\n"
    body = bytes.fromhex(doc["records"][0]["object"])
    if sys.argv[1:] == ["--write"]:
        (HERE / "census.json").write_text(report, encoding="utf-8")
        (HERE / "bodies.bin").write_bytes(body)
    check(report == (HERE / "census.json").read_text(encoding="utf-8"), "record drift")
    check(body == (HERE / "bodies.bin").read_bytes(), "object drift")
    print("RE-010 #3924 #115", SHA)
    print(hex(PC), "raw", doc["records"][0]["raw"], "/ 395, 359/359 fixed, 9 operands")
    print("two builds, CIE/CFA/LSDA equal, 395 mutations rejected per build")
    for k, v in doc["controls"].items():
        print(k, v["size"], "rejected")
