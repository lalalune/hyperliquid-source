"""RE-008 #3928. Bind stake history's inclusive upper edge to the alloc helper."""
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

sys.path.insert(0, "research/work-items/RE-008-staking-jail-weights-3d6f520")
from census import NODE, check, eh_frame_records, record, sha, unwind

HERE = Path(__file__).resolve().parent
HISTORY = Path("src/node115-staking/src/snapshot/history.rs")
OLD = Path("research/work-items/RE-008-node115-staking-crate-map/stake-history-cutoff")
NAV, END, TABLE = 0x35c1a40, 0x35c1c18, 0x797cec
LOOKUP = 0x3be6f50
WINDOW_PREFIX = "node115-staking-history-tree-35c1a40"
FLAGS = ["rustc", "+1.95.0", "--edition", "2024", "--crate-type", "cdylib",
         "-Copt-level=3", "-Ccodegen-units=16", "-Clto=thin", "-Csave-temps",
         "-Clinker=true", "-Cllvm-args=-threads=2", "-Coverflow-checks=yes",
         "-Cllvm-args=-import-instr-limit=100", "-Cllvm-args=-inline-threshold=300",
         "probe.rs", "-o", "lib.so"]


def build_delta(records, bodies_sha, census_sha):
    row, = records
    check((row["start"], row["end"]) == (NAV, END) and row["source_body_sha256"] == bodies_sha
          and row["placed_sha256"] == row["target_sha256"], "window")
    base = "research/work-items/" + HERE.name
    body, doc = base + "/bodies.bin", base + "/census.json"
    win = dict(id=WINDOW_PREFIX, component="staking", dependency="rust-alloc", target="node115",
               label="alloc BTreeMap inclusive stake history range, 72-byte payload (0x35c1a40)",
               start=NAV, end=END, evidence=doc, target_body_sha256=row["target_sha256"],
               source=dict(path=body, encoding="binary", offset=0, length=END-NAV, body_sha256=bodies_sha),
               source_kind="Rust 1.95.0 sysroot alloc monomorphization with opaque value",
               boundary_basis="Full #115 FDE, ThinLTO STT_FUNC, caller, PC32 jump table and CFI",
               relocations=dict(path=doc, pointer=["records", 0, "relocations"]))
    return dict(windows=[win], evidence_sha256={body: bodies_sha, doc: census_sha})


def source():
    # The rest of history.rs depends on the concrete application state.
    head, _ = HISTORY.read_text(encoding="utf-8").split("impl<V> HistoryRows<V>", 1)
    wrapper = (OLD/"body.rs").read_text(encoding="utf-8").split("pub mod history;")[1].split("// A second")[0]
    return head + wrapper.replace("history::", "")


def build(src):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        (root/"probe.rs").write_text(src, encoding="utf-8")
        subprocess.run(FLAGS, cwd=root, check=True)
        funcs = {}
        for file in root.glob("lib.probe.*.rcgu.o"):
            obj = ELFFile(io.BytesIO(file.read_bytes()))
            syms = obj.get_section_by_name(".symtab")
            for sym in syms.iter_symbols():
                if sym["st_info"].type != "STT_FUNC" or not sym["st_size"]:
                    continue
                if sym.name != "lookup" and "find_leaf_edges_spanning_range" not in sym.name:
                    continue
                sec = obj.get_section(sym["st_shndx"])
                check(sym["st_value"] == 0 and sym["st_size"] == sec.data_size and
                      sym.name not in funcs, "function extent")
                funcs[sym.name] = obj, syms, sym, sec
    obj, syms, _, caller = funcs["lookup"]
    calls = fields(obj, syms, caller)
    edge, = [r for r in calls if "find_leaf_edges_spanning_range" in r["symbol"]]
    pos = edge["offset"]
    check((edge["kind"], edge["addend"]) == (4, -4) and
          caller.data()[pos-1:pos+4] == b"\xe8"+bytes(4), "PLT32 caller")
    obj, syms, sym, code = funcs[edge["symbol"]]
    return dict(source_sha256=sha(src.encode()), parent=caller.data().hex(), calls=calls,
                symbol=sym.name, raw=code.data().hex(), fields=fields(obj, syms, code)), (obj, syms, sym)


def fields(obj, syms, sec):
    out = []
    rel = obj.get_section_by_name(".rela"+sec.name)
    for r in rel.iter_relocations() if rel else []:
        s = syms.get_symbol(r["r_info_sym"])
        name = s.name or obj.get_section(s["st_shndx"]).name
        out.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                        addend=r["r_addend"], symbol=name))
    return out


def place(data, rows, va, dest):
    check(len(data) == (END-NAV if va == NAV else 16), "extent")
    placed = bytearray(data)
    for r in rows:
        p = r["offset"]
        check(0 <= p <= len(data)-4 and data[p:p+4] == bytes(4) and r["kind"] == 2, "PC32")
        struct.pack_into("<i", placed, p, dest + r["addend"] - va - p)
    return bytes(placed)


def compare(src, binary, elf, read, frames):
    probe, (obj, syms, sym) = build(src)
    raw = bytes.fromhex(probe.pop("raw"))
    rows = probe.pop("fields")
    edge, = rows
    check((edge["offset"], edge["addend"], edge["symbol"]) == (157, -4, ".rodata."+sym.name),
          "table reference")
    edge["destination"] = hex(TABLE)
    table = obj.get_section_by_name(edge["symbol"])
    refs = fields(obj, syms, table)
    check([(r["offset"], r["addend"], r["symbol"]) for r in refs] ==
          [(4*i, a, ".text."+sym.name) for i, a in enumerate((0xe0, 0x144, 0x19c, 0x1bc))],
          "dispatch references")
    check(table.data() == bytes(16) and frames[NAV]["end"] == END and len(raw) == END-NAV, "bounds")
    linked = place(raw, rows, NAV, TABLE)
    dispatch = place(table.data(), refs, TABLE, NAV)
    target = read(NAV, END-NAV)
    check(linked == target and dispatch == read(TABLE, 16), "code and data")
    addresses = [TABLE+d for d in struct.unpack("<4i", dispatch)]
    check(addresses == [0x35c1b20, 0x35c1b80, 0x35c1bd4, 0x35c1bf0], "jump targets")
    for code, rels, start, dest, expected in [(raw, rows, NAV, TABLE, target),
                                               (table.data(), refs, TABLE, NAV, dispatch)]:
        for i in range(len(code)):
            bad = bytearray(code)
            bad[i] ^= 1
            try:
                result = place(bad, rels, start, dest)
            except ValueError:
                check(any(r["offset"] <= i < r["offset"]+4 for r in rels), "field rejection")
            else:
                check(result != expected, "unmasked change")
        check(place(code, rels, start, dest+1) != expected and read(start+1, len(code)) != expected,
              "placement/boundary")
        try:
            place(code[:-1], rels, start, dest)
        except ValueError as e:
            check(str(e) == "extent", "short extent")
        else:
            raise ValueError("truncation accepted")
    check(dispatch[4:8]+dispatch[:4]+dispatch[8:] != read(TABLE, 16), "swapped cases")
    cie, fde, lsda = unwind(obj, sym, syms)
    tc, tf = [record(binary, next(elf.address_offsets(frames[NAV][k]))) for k in ("cie", "fde")]
    check(not lsda and frames[NAV]["lsda"] is None and cie == tc and fde[12:] == tf[12:], "CFI")
    check(frames[NAV]["fde"]+8+struct.unpack_from("<i", tf, 8)[0] == NAV and
          frames[NAV]["fde"]+4-struct.unpack_from("<I", tf, 4)[0] == frames[NAV]["cie"], "FDE links")
    row = dict(**frames[NAV], source_offset=0, symbol=sym.name, source_body_sha256=sha(raw), placed_sha256=sha(linked),
               target_sha256=sha(target), placed=linked.hex(), relocations=rows,
               raw_equal=sum(x == y for x, y in zip(raw, target, strict=True)),
               table=dict(address=hex(TABLE), raw=table.data().hex(), fields=refs,
                          placed=dispatch.hex(), destinations=list(map(hex, addresses))),
               object_cie=cie.hex(), object_fde=fde.hex(), target_fde=tf.hex())
    return raw, row, probe


def test_bounds(src):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        for exclusive in (False, True):
            text = src.replace("range(..=cutoff)", "range(..cutoff)") if exclusive else src
            (root/"test.rs").write_text(text + (HERE/"bounds.rs").read_text(encoding="utf-8"), encoding="utf-8")
            cmd = ["rustc", "+1.95.0", "--edition=2024", "--test", "-O", "-Coverflow-checks=yes"]
            if exclusive:
                cmd.extend(["--cfg", "exclusive"])
            subprocess.run(cmd + ["test.rs", "-o", "bounds"], cwd=root, check=True)
            result = subprocess.check_output(["./bounds"], cwd=root, text=True)
            check("1 passed; 0 failed" in result, "bounds")
    print("Inclusive and exclusive Rust boundary tests passed through 2048 keys.")


def main():
    binary = Path("artifacts/node/115/hl-node").read_bytes()
    check(sha(binary) == NODE, "Linux #115")
    elf = ELFFile(io.BytesIO(binary))
    frames = {r["start"]: r for r in eh_frame_records(binary)[1]}
    text = elf.get_section_by_name(".text")
    lo = text["sh_addr"]
    body = text.data()

    def read(va, size):
        start, = elf.address_offsets(va, size)
        return binary[start:start+size]

    check(frames[LOOKUP]["end"] == 0x3be71fc, "lookup extent")
    sites = {NAV: [], LOOKUP: []}
    for op in (b"\xe8", b"\xe9"):
        i = body.find(op)
        while i != -1 and i+5 <= len(body):
            dst = lo+i+5+struct.unpack_from("<i", body, i+1)[0]
            if dst in sites:
                sites[dst].append((op.hex(), hex(lo+i)))
            i = body.find(op, i+1)
    check(sites[NAV] == [("e8", "0x3be6fb5")] and sites[LOOKUP] == [
        ("e8", hex(s)) for s in (0x3c35145, 0x3c3837d, 0x3c3b2e2, 0x3c3c55d,
                                 0x3c3fc90, 0x422ac57, 0x422c396)], "rel32 sites")
    src = source()
    raw, row, parent = compare(src, binary, elf, read, frames)
    check((raw, row, parent) == compare(src, binary, elf, read, frames), "repeat")
    check(len(bytes.fromhex(parent["parent"])) == 666, "unmatched caller")
    peers = {}
    for start, frame in frames.items():
        if frame["end"]-start == len(raw) and lo <= start <= lo+len(body)-len(raw):
            other = read(start, len(raw))
            peers[start] = [i for i, (x, y) in enumerate(zip(raw, other)) if x != y and not 157 <= i < 161]
    closest = sorted((len(diff), addr) for addr, diff in peers.items())
    check(len(peers) == 82 and closest[:3] == [(0, NAV), (18, 0x4d38fd0), (18, 0x4d391b0)]
          and closest[3][0] > 18, "unique same-size hit")
    controls = {}
    for label, variant, length in [
        ("exclusive", src.replace("range(..=cutoff)", "range(..cutoff)"), 363),
        ("64-byte", src.replace("[u64; 9]", "[u64; 8]"), 504),
        ("80-byte", src.replace("[u64; 9]", "[u64; 10]"), 504),
    ]:
        result, _ = build(variant)
        check(len(bytes.fromhex(result["raw"])) == length != len(raw), label)
        if label == "exclusive":
            check(result["parent"] == parent["parent"] and result["symbol"] != parent["symbol"],
                  "identical caller, different callee")
        controls[label] = result
    test_bounds(src)
    doc = dict(target_sha256=NODE, records=[row], callers={hex(a): s for a, s in sites.items()},
               peers=len(peers), nearest={hex(a): peers[a] for _, a in closest[:3]},
               lookup=dict(frame=frames[LOOKUP], target=read(LOOKUP, 684).hex(), candidate=parent),
               controls=controls)
    for file, data in [("bodies.bin", raw), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[1:] == ["--write"]:
            (HERE/file).write_bytes(data)
        check((HERE/file).read_bytes() == data, file)
    print("Linux #115", NODE)
    print("0x35c1a40 raw", row["raw_equal"], "placed 472/472, data 16/16, CIE/CFI, two builds")
    print("1/82 compatible FDEs, 488 mutations, shifted starts, wrong placements and case swap rejected")
    print("0x3be6f50 unmatched 666 vs 684. Same caller bytes for exclusive, helper 363 vs 472.")
    print("64/80-byte alternatives each give 504-byte helpers.")


if __name__ == "__main__":
    main()
