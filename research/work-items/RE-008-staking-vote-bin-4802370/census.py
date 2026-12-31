"""RE-008 #3928. Vote MessagePack binary sequence on Linux node 115."""
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / "RE-008-staking-cstaking-bin-48099b0"
sys.path.insert(0, str(BASE))
import edges

old = edges.old
check, sha = old.check, old.sha
WINDOW_PREFIX = "node115-staking-vote-bin-"
START, END = 0x4802370, 0x4802552
SITES = [
    (34, 2, "data.rel.ro", 0x64996f8),
    (41, 2, "data.rel.ro", 0x64978f8),
    (62, 4, "invalid_length", 0x47d2d20),
    (112, 2, "anon.", 0x649b7f8),
    (134, 9, "Unexpected", 0x64dfed0),
    (156, 2, "Display", 0x57a6f70),
    (168, 2, "anon.", 0x44f07a),
    (183, 4, "custom", 0x4892290),
    (254, 9, "Unexpected", 0x64dfed0),
    (284, 2, "data.rel.ro", 0x64996f8),
    (291, 2, "data.rel.ro", 0x64978f8),
    (301, 4, "invalid_length", 0x47d2d20),
    (339, 2, "anon.", 0x649b5b8),
    (371, 2, "anon.", 0x44f07a),
    (386, 4, "custom", 0x4892290),
    (472, 2, "anon.", 0x649cef8),
    (478, 9, "panic_const_add_overflow", 0x64df520),
]


def build_delta(records, bodies_sha, census_sha):
    row, = records
    check(row["start"] == START and row["end"] == END and
          row["source_body_sha256"] == bodies_sha and row["placed_sha256"] == row["target_sha256"], "record")
    path = HERE.relative_to(ROOT).as_posix()
    code, ev = path + "/bodies.bin", path + "/census.json"
    window = dict(id=WINDOW_PREFIX+"4802370", component="staking", target="node115",
                  label="Vote MessagePack byte-sequence visitor (0x4802370)", start=START, end=END,
                  target_body_sha256=row["target_sha256"], evidence=ev,
                  source=dict(path=code, encoding="binary", offset=0, length=END-START, body_sha256=bodies_sha),
                  source_kind="first-party clean-room Rust rebuild",
                  boundary_basis="Full #115 FDE and ThinLTO STT_FUNC, Vote caller, three Expected vtables and CFI",
                  relocations=dict(path=ev, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={code: bodies_sha, ev: census_sha})


def place(raw, fields, sites):
    check(len(raw) == END-START, "extent")
    buf = bytearray(raw)
    for (x, k, add, sym), (off, kind, part, va) in zip(fields, sites, strict=True):
        check((x, k, add) == (off, kind, -4) and part in sym and raw[x:x+4] == bytes(4), "RELA")
        struct.pack_into("<i", buf, x, va+add-START-x)
    return bytes(buf)


def data_links(folder, symbol, read, dyn, frames):
    objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in folder.glob("lib.probe.*rcgu.o")]
    obj, = [o for o in objects if o.get_section_by_name(".text."+symbol)]
    syms = obj.get_section_by_name(".symtab")
    refs = {r["r_offset"]: syms.get_symbol(r["r_info_sym"])
            for r in obj.get_section_by_name(".rela.text."+symbol).iter_relocations()}

    def follow(ref, offset, kind=1, add=0):
        check(ref["st_value"] == 0, "section start")
        sec = obj.get_section(ref["st_shndx"])
        r, = obj.get_section_by_name(".rela"+sec.name).iter_relocations()
        check((r["r_offset"], r["r_info_type"], r["r_addend"]) == (offset, kind, add), "data RELA")
        return sec.data(), syms.get_symbol(r["r_info_sym"])

    desc, text = follow(refs[34], 0)
    check(desc == read(0x64996f8, 16) == struct.pack("<QQ", 0, 27) and dyn[0x64996f8] == 0x90f8b3 and
          obj.get_section(text["st_shndx"]).data() == read(0x90f8b3, 27) == b"struct Vote with 2 elements", "Vote")
    for x, y in [(34, 284), (41, 291), (62, 301), (134, 254), (168, 371), (183, 386)]:
        check(refs[x].entry == refs[y].entry, "shared ref")
    methods = []
    for off, vt, dest, literal, value in [
        (41, 0x64978f8, 0x5c4f180, None, None),
        (112, 0x649b7f8, 0x4d9c410, 0x7b9f5a, b"enum VoteChoice"),
        (339, 0x649b5b8, 0x4d9c940, 0x7b9f69, b"tuple struct VoteWeight"),
    ]:
        table, method = follow(refs[off], 24)
        check(table == read(vt, 32) and dyn[vt+24] == dest and dest in frames and
              "Expected" in method.name, "Expected")
        row = dict(table=hex(vt), data=table.hex(), method=hex(dest), symbol=method.name)
        if value:
            code, string = follow(method, 14, 2, -4)
            check(obj.get_section(string["st_shndx"]).data() == read(literal, len(value)) == value, "literal")
            check(len(code) == frames[dest]["end"]-dest == 25 and code[14:18] == bytes(4), "fmt")
            placed = code[:14] + struct.pack("<i", literal-dest-18) + code[18:]
            check(placed == read(dest, 25), "fmt placement")
            row.update(raw=code.hex(), placed=placed.hex(), at=hex(literal), literal=value.decode())
        methods.append(row)
    # Bind the same three helper sections measured by the CStaking error packet.
    previous = json.loads((BASE/"edges.json").read_bytes())
    check(previous["node"] == old.NODE, "helper target")
    for off, helper in zip((62, 183, 156), previous["helpers"], strict=True):
        name = refs[off].name
        sec, = [o.get_section(s["st_shndx"]) for o in objects
                for s in o.get_section_by_name(".symtab").iter_symbols() if s.name == name and s["st_size"]]
        addr = helper["frame"]["start"]
        check(sec.data().hex() == helper["raw"] and read(addr, len(sec.data())).hex() == helper["placed"]
              and addr == next(v for x, _, _, v in SITES if x == off), "helper")
    check(read(0x44f07a, 30) == b"\x0einvalid type: \xc0\x0b, expected \xc0\0", "format")
    check(dyn[0x64dfed0] == 0x5c4f380 and dyn[0x64df520] == 0x1681da0, "GOT")
    check(read(0x649cf00, 16) == struct.pack("<QII", 64, 1096, 17) and
          read(dyn[0x649cef8], 64).endswith(b"serde_core/src/de/value.rs"), "overflow")
    return methods


def controls(raw, fields, target):
    def reject(code, rels=fields, sites=SITES):
        try:
            candidate = place(code, rels, sites)
        except ValueError:
            return
        check(candidate != target, "corruption accepted")

    reject(raw[:-1])
    reject(raw + b"\0")
    for i in range(len(raw)):
        damaged = bytearray(raw)
        damaged[i] ^= 1
        reject(damaged)
    for i, (off, k, part, va) in enumerate(SITES):
        reject(raw, fields[:i]+fields[i+1:])
        reject(raw, sites=SITES[:i]+[(off, k, part, va+1)]+SITES[i+1:])
    swapped = [(x, k, name, {112: 0x649b5b8, 339: 0x649b7f8}.get(x, va)) for x, k, name, va in SITES]
    reject(raw, sites=swapped)


def main():
    binary = Path("artifacts/node/115/hl-node").read_bytes()
    check(sha(binary) == old.NODE, "digest")
    elf = ELFFile(io.BytesIO(binary))
    frames = {r["start"]: r for r in old.util.eh_frame_records(binary)[1]}
    frame = frames[START]
    check(frame["end"] == END and frame["lsda"] is None, "FDE")
    dyn = {a: v for a, k, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if k == 8}

    def read(a, n):
        p, = elf.address_offsets(a)
        return binary[p:p+n]

    target = read(START, END-START)
    check(frames[0x489c250]["end"] == 0x489d531 and
          read(0x489ce33, 5) == b"\xe8"+struct.pack("<i", START-0x489ce38), "caller")
    src = (HERE/"probe.rs").read_bytes()
    failure = edges.sources()[1]
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp).resolve()
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-j4",
                        "--manifest-path", edges.MANIFEST, "--target-dir", root/"deps",
                        "-p", "serde", "-p", "rmp-serde", "-p", "tikv-jemallocator"], check=True)
        deps = root/"deps/release/deps"
        jem, = deps.glob("libtikv_jemallocator-*.rlib")
        extra = ["--extern", "tikv_jemallocator="+str(jem)]
        primary = old.build(root/"a", deps, src, True, failure, extra)
        check(primary == old.build(root/"b", deps, src, False, failure, extra), "repeat")
        name, raw, fields, (cie, fde, lsda) = primary
        methods = data_links(root/"a", name, read, dyn, frames)
        check(methods == data_links(root/"b", name, read, dyn, frames), "data replay")
        control = src[:src.index(b"mut s: Input")] + b"""s: Input<'_>) -> Result<Vote, Error> {
    Vote::deserialize(serde::de::value::SeqAccessDeserializer::new(s))
}
""" + src[src.index(b"#[unsafe(no_mangle)]"):]
        _, neg, nr, _ = old.build(root/"control", deps, control, False, failure, extra)
        check(len(neg) == 480 and sum("invalid_length" in r[3] for r in nr) == 1, "derive control")
    placed = place(raw, fields, SITES)
    check(placed == target and placed != read(START+1, len(raw)), "placement")
    controls(raw, fields, target)
    tc, tf = [old.util.record(binary, next(elf.address_offsets(frame[k]))) for k in ("cie", "fde")]
    check(not lsda and cie == tc and fde[12:].rstrip(b"\0") == tf[12:].rstrip(b"\0"), "CFI")
    mask = {j for x, *_ in fields for j in range(x, x+4)}
    peers = [a for a, f in frames.items() if f["end"]-a == len(raw)]
    hits = [a for a in peers if all(i in mask or x == y for i, (x, y) in enumerate(zip(raw, read(a, len(raw)))))]
    check(hits == [START], "ambiguous extent")
    rows = [dict(offset=x, width=4, kind=k, addend=add, symbol=s, destination=hex(va))
            for (x, k, add, s), (_, _, _, va) in zip(fields, SITES, strict=True)]
    row = dict(**frame, symbol=name, source_offset=0, source_body_sha256=sha(raw), placed_sha256=sha(placed), target_sha256=sha(target),
               raw_equal=sum(x == y for x, y in zip(raw, target)), unmasked=len(raw)-len(mask),
               relocations=rows, placed=placed.hex(), cie_bytes=cie.hex(), source_fde=fde.hex(),
               target_fde=tf.hex(), methods=methods, peers=len(peers), caller=read(0x489ce18, 32).hex())
    doc = dict(target_sha256=old.NODE, records=[row], flags=old.FLAGS,
               compiler=subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
               lock=sha(edges.MANIFEST.with_name("Cargo.lock").read_bytes()), failure=sha(failure),
               probe=sha(src), control=dict(raw=neg.hex(), fields=nr))
    for filename, body in [("bodies.bin", raw), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        path = HERE/filename
        if sys.argv[1:] == ["--write"]:
            path.write_bytes(body)
        check(path.read_bytes() == body, filename)
        print(filename, sha(body))
    print(old.NODE, doc["compiler"])
    print(hex(START), row["raw_equal"], "raw,", row["unmasked"], "unmasked,", len(placed), "placed,", len(peers), "peers")
    print("PASS two builds, CFI, 17 fields, three vtables, two methods, three helper bodies, mutation and 480 B controls")


if __name__ == "__main__":
    main()
