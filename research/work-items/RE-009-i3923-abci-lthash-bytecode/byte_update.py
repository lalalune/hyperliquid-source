"""Static #115 LtHash update for bytecode, including the equality shortcut."""
import argparse
import io
from pathlib import Path
import shutil
import struct
import sys
from tempfile import TemporaryDirectory
import subprocess as sp

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(Path("research/work-items/RE-009-i3923-abci-lthash-entry-link").resolve()))
from chain import u, h, SHA, require, sha

START, END = 0x3c28a90, 0x3c28d79
CALLERS = [(0x38c2a40, 0x38c2c57), (0x434d2c0, 0x434d598)]
LAYOUT = ("rustc +1.95.0 --edition=2021 --crate-type=rlib -O -Coverflow-checks=true layout.rs").split()
PROBE = u.lt.FLAGS + ["--extern", "layout=liblayout.rlib"]
ARC = 0x64e4fa8
OPERANDS = [0x3d48830, 0x64df9f8, 0x3c29210, 0x36c6100, ARC, 0x64df4a0, 0x3c29210, 0x36c6100,
            0x3d48af0, ARC, 0x6478270, 0x64df570, ARC, 0x63f0a50, 0x64df4c0]
ROLES = ["code_read", "bcmp", "code_entry", "expand", "drop_slow", "sdallocx", "code_entry",
         "expand", "code_store", "drop_slow", ".data.rel.ro", "slice_index_fail", "drop_slow",
         "_Unwind_Resume", "panic_in_cleanup"]


def build(source):
    with TemporaryDirectory(dir="work") as tmp:
        p = Path(tmp)
        shutil.copy(HERE/"layout.rs", p)
        (p/"allocator.rs").write_text(u.lt.PROBE.read_text().split("use std::io::")[0])
        (p/"probe.rs").write_text(source)
        for cmd in [LAYOUT, PROBE]:
            sp.run(cmd, cwd=p, check=True)
        fn, = h.functions([p/"probe.o"], "change")
        return fn


def unwind(t, elf):
    refs = {i: s for i, kind, add, s in u.lt.relocs(elf, ".eh_frame") if kind == 2 and add == 0}
    off, = [i-8 for i, sym in refs.items() if sym == ".text.change"]
    data = elf.get_section_by_name(".eh_frame").data()

    def entry(pos):
        return data[pos:pos+4+struct.unpack_from("<I", data, pos)[0]]

    def native(pos):
        return t.read(pos, 4 + int.from_bytes(t.read(pos, 4), "little"))

    fde = entry(off)
    cieoff = off + 4 - struct.unpack_from("<I", fde, 4)[0]
    cie = entry(cieoff)
    rec = t.fdes[START]
    tf, tc = native(rec["fde"]), native(rec["cie"])
    require(refs[cieoff+19] == "DW.ref.rust_eh_personality", "personality")
    slot = rec["cie"] + 19 + struct.unpack_from("<i", tc, 19)[0]
    require(t.relative[slot] == 0x5cad7b0, "node personality")
    require(cie[:19]+cie[23:] == tc[:19]+tc[23:], "CIE")
    require(fde[12:17] == tf[12:17] and fde[21:].rstrip(b"\0") == tf[21:].rstrip(b"\0"), "CFI")
    require(refs[off+17] == ".gcc_except_table.change", "LSDA relocation")
    lsda = elf.get_section_by_name(refs[off+17]).data()
    require(len(lsda) == 48 and t.read(rec["lsda"], 48) == lsda, "LSDA")
    return dict(target=rec, object_fde=fde.hex(), target_fde=tf.hex(), object_cie=cie.hex(),
                target_cie=tc.hex(), lsda=lsda.hex(), personality_slot=slot, personality=t.relative[slot])


def inspect(node, t, fn):
    native = t.body(START)
    require(t.fdes[START]["end"] == END and node.body(START) == native, "FDE")
    for caller, site in CALLERS:
        require(any(i.address == site and i.mnemonic == "call" and dest == START
                    for i, dest in u.edges(t, caller, t.body(caller)).values()), hex(site))
    row = h.match(node, START, fn)
    require(row and row["consistent"], "object mismatch")
    elf = ELFFile(io.BytesIO(fn.obj.data))
    row["unwind"] = unwind(t, elf)
    row["callers"] = CALLERS
    print(hex(START), hex(END), row["comparison"], "LSDA", row["unwind"]["lsda"])
    for rel, b, va, token in zip(fn.relocations, row["bindings"], OPERANDS, ROLES, strict=True):
        off = rel["offset"]
        require(rel["kind"] in (2, 4, 9) and rel["addend"] == -4 and
                int(b.get("slot", b["node"]), 16) == va and token in b["symbol"], token)
        require(va != ARC or b["node"] == "0x5bde820", "Arc slot")
        require(token != "bcmp" or b["node"] == "bcmp", "comparison import")
        bad = bytearray(native)
        bad[off] ^= 1
        require(u.compare(fn.body, bad, fn.relocations)["relocation_qualified"] and
                u.edges(t, START, bad)[off][1] != va, "masked displacement")
        print(hex(off), rel["kind"], token, hex(va), b["node"])
    location = node.read(0x6478270, 24)
    size, line, column = struct.unpack_from("<QII", location, 8)
    suffix = b"z_vendor/revm-bytecode/src/bytecode/mod.rs"
    require(node.read(t.relative[0x6478270], size).endswith(suffix) and (line, column) == (342, 25),
            "native location")
    name = row["bindings"][10]["symbol"]
    local = elf.get_section_by_name(name).data()
    ptr, = u.lt.relocs(elf, name)
    length, n, col = struct.unpack_from("<QII", local, 8)
    require(ptr[:3] == (0, 1, 0) and elf.get_section_by_name(ptr[3]).data()[:length] == b"layout.rs",
            "probe location")
    row["location"] = dict(target=[suffix.decode(), line, column], probe=["layout.rs", n, col])
    print("different panic locations", row["location"])
    controls = [0x3c28a90, 0x3c28ad9, 0x3c28b00, 0x3c28b14, 0x3c28b30,
                0x3c28bf3, 0x3c28c32, 0x3c28c73, 0x3c28d24, 0x3c28d5a]
    for site in controls:
        bad = bytearray(native)
        bad[site-START] ^= 1
        require(not u.compare(fn.body, bad, fn.relocations)["relocation_qualified"], "instruction")
    for bad in (native[:-1], native+b"\0"):
        try:
            u.compare(fn.body, bad, fn.relocations)
        except ValueError:
            continue
        raise ValueError("accepted wrong length")
    print("15 displacement controls, 10 instruction controls, both length controls passed")
    return row


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--register", action="store_true")
    parser.add_argument("--measure", action="store_true")
    args = parser.parse_args()
    node, target = h.Node(), u.Target()
    base = (u.BASE/"probe.rs").read_text()
    require(sha(base.encode()) == "224a74360a0e6aecd9d342eba397510d8ccab69749f18c102b47dcd9d64fcb1a", "probe")
    base = base.replace(u.OLD, "self.bytes = updated_bytes(self.bytes, v.len() as u64);")
    source = base + (u.HERE/"count.rs").read_text() + (HERE/"code.rs").read_text()
    print(SHA, " ".join(LAYOUT), " ".join(PROBE), sep="\n")
    fn = build(source)
    require(fn.obj.data == build(source).obj.data, "two-build drift")
    row = inspect(node, target, fn)
    control = build(source.replace("Some(old)", "Some(ref old)").replace("k, &old", "k, old"))
    require(len(control.body) != END-START, "borrowed variant")
    print("borrowed variant", len(control.body), sha(control.body))
    result = dict(target=SHA, source_sha256=sha(source.encode()), object_sha256=sha(fn.obj.data),
                  layout_sha256=sha((HERE/"layout.rs").read_bytes()), record=row)
    if not args.measure:
        register(result, fn.body, args.register)


def register(result, body, write):
    files = {"result.json": h.dump(result), "body.bin": body}
    pins = {str((HERE/k).relative_to(u.ROOT)): sha(v) for k, v in files.items()}
    evidence, code = pins
    window = dict(id="node115-fp-abci-lthash-bytecode-3c28a90", component="abci", target="node115",
                  start=START, end=END, label="ABCI LtHash bytecode replacement (0x3c28a90)",
                  target_body_sha256=result["record"]["target_body_sha256"], evidence=evidence,
                  source_kind="Independent Rust 1.95.0 LtHash bytecode update with external DB, encoder and XOF boundaries",
                  boundary_basis="Complete node #115 .text FDE and ELF STT_FUNC with matching CFI",
                  relocations=dict(path=evidence, pointer=["record", "relocations"]),
                  source=dict(path=code, encoding="binary", offset=0, length=len(body), body_sha256=sha(body)))
    registry = u.load()
    hits = [w for w in registry["windows"] if w["target"] == "node115"
            and w["end"] > START and w["start"] < END]
    if write:
        require(not hits or hits == [window], "overlap")
        for k, v in files.items():
            (HERE/k).write_bytes(v)
        u.upsert_windows([window], shard="research/byte-windows/fp-abci.json", evidence=pins)
    else:
        hit, = hits
        while hit != window and "prior_candidate" in hit:
            hit = hit["prior_candidate"]
        require(hit == window, "registry drift")
        for k, v in files.items():
            require((HERE/k).read_bytes() == v, k)
        require(all(registry["evidence_sha256"][k] == v for k, v in pins.items()), "pins")
    print("PASS", pins)


if __name__ == "__main__":
    main()
