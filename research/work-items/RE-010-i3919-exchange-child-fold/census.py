"""RE-010 #3919. Reproduce the outcome question child validation fold."""
import argparse
import json
from pathlib import Path
import shutil
import struct
import tempfile
from importlib.util import module_from_spec, spec_from_file_location

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = spec_from_file_location("vote", HERE.parent / "RE-010-i3919-exchange-vote-fold/census.py")
c = module_from_spec(spec)
spec.loader.exec_module(c)
require = c.require
c.START = START = 0x294e680
c.END = END = 0x294e888
c.FIELDS = (
    (69, 9, "_rjem_malloc", 0x64df480),
    (96, 9, "memcpy", 0x64df508),
    (171, 9, "_rjem_malloc", 0x64df480),
    (198, 9, "memcpy", 0x64df508),
    (211, 9, "_rjem_sdallocx", 0x64df4a0),
    (274, 9, "_rjem_sdallocx", 0x64df4a0),
    (293, 9, "_rjem_sdallocx", 0x64df4a0),
    (328, 9, "_rjem_sdallocx", 0x64df4a0),
    (347, 4, "exch..Error$u20$as$u20$core..ops..drop..Drop", 0x29ec3c0),
    (452, 9, "raw_vec12handle_error", 0x64df498),
    (466, 9, "raw_vec12handle_error", 0x64df498),
    (486, 4, "_Unwind_Resume", 0x63f0a50),
    (508, 9, "_rjem_sdallocx", 0x64df4a0),
    (516, 4, "_Unwind_Resume", 0x63f0a50),
)
WINDOW_PREFIX = "node115-i3919-child-fold-"


def unwind(im, cie, fde, lsda):
    row, = [r for r in c.eh_frame_records(im.blob)[1] if r["start"] == START]
    target = c.frame(im.blob, im.offset(row["fde"]), END-START)
    p = im.offset(row["lsda"])
    table = c.decode(lsda)
    require(table == c.decode(im.blob[p:p+64]) and table[1][1::2] == [[343, 8, 472, 0], [456, 14, 490, 0]], "LSDA")
    slot = 0x64efa28
    require(im.relative()[slot] == 0x5cad7b0, "personality")
    a, b = c.place_unwind(cie, fde, row, slot)
    p = im.offset(row["cie"])
    require(im.blob[p:p+len(a)] == a, "CIE")
    require(len(b) == 84 and len(target) == 80 and b[4:] == target[4:] + bytes(4), "FDE padding")
    for field in ("fde", "lsda", "cie"):
        change = {**row, field: row[field]+4}
        require(c.place_unwind(cie, fde, change, slot)[1][4:-4] != target[4:], "accepted shift")
    print("CIE", len(a), "FDE", len(b), "vs", len(target), "LSDA", table)
    return dict(addresses=row, source=fde.hex(), placed=b.hex(), target=target.hex(),
                cie=cie.hex(), placed_cie=a.hex(), table=table)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    im = c.load_image(expected=c.TARGET)
    print("node115", c.TARGET)
    probe = HERE / "probe"
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        d = Path(tmp)
        result = c.build(d / "a", probe)
        require(result == c.build(d / "b", probe), "two builds")
        (name, body, ops, fde, lsda, cie), (caller, parent, refs) = result
        bad = d / "plain"
        shutil.copytree(probe, bad)
        shared = bad / "base/src/lib.rs"
        shared.write_text(shared.read_text(encoding="utf-8").replace("../../../../", str(HERE.parent) + "/"), encoding="utf-8")
        src = bad / "exch/src/lib.rs"
        src.write_text(src.read_text(encoding="utf-8").replace("name, 100", "name, 99").replace("description, 3000", "description, 2999"), encoding="utf-8")
        (_, negative, bad_ops, _, _, _), _ = c.build(d / "negative", bad)
    require(im.exact_fde(START) == (START, END), "FDE")
    target = im.blob[im.offset(START):im.offset(END)]
    masks = c.validate(body, ops, target)
    metrics = c.compare(body, target, masks)
    rejected = c.controls(body, ops, target)
    print(hex(START), len(body), "two builds agree, raw equal", metrics["raw_equal_bytes"],
          "outside relocations", metrics["equal_non_relocation_bytes"], "placed", len(body), rejected)
    require(ops == bad_ops and len(negative) == len(body), "length control operands")
    diff = [i for i in range(len(body)) if negative[i] != body[i]]
    require(diff == [205, 258, 315] and [(body[i], negative[i]) for i in diff]
            == [(100, 99), (185, 184), (100, 99)], "limit change")
    require(len(parent) == 730 and im.exact_fde(0x23516a0) == (0x23516a0, 0x2351957), "parent")
    print("unmatched SpecFromIter", len(parent), "against", 0x2351957 - 0x23516a0)
    print("limit control", diff, [(body[i], negative[i]) for i in diff])
    outside = [i for i in range(len(body)) if all(not o <= i < o+4 for o, *_ in ops)]
    copies = []
    for r in c.eh_frame_records(im.blob)[1]:
        if r["end"] - r["start"] != len(body):
            continue
        q = im.offset(r["start"])
        if all(im.blob[q+i] == body[i] for i in outside):
            copies.append(r["start"])
    require(copies == [START, 0x543e780], "unexpected copies")
    twin = copies[1]
    alias = im.blob[im.offset(twin):im.offset(twin)+len(body)]
    bindings = [twin + o + 4 + struct.unpack_from("<i", alias, o)[0] for o, *_ in ops]
    changed = [(off, dest, addr) for (off, _, _, dest), addr in zip(c.FIELDS, bindings) if dest != addr]
    require(changed == [(347, 0x29ec3c0, 0x5630000)], "other destructor")
    print("other fold destructor", hex(bindings[8]))
    print("same outside fields", list(map(hex, copies)))
    frames = unwind(im, cie, fde, lsda)
    slots = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30,
             0x64e7dc8: 0x3675dd0}
    rel = im.relative()
    require(all(rel[k] == v for k, v in slots.items()), "GOT bindings")
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as stream:
        elf = c.ELFFile(stream)
        section = elf.get_section_by_name(".rela.dyn")
        item, = [r for r in section.iter_relocations() if r["r_offset"] == 0x64df508]
        symbol = elf.get_section(section["sh_link"]).get_symbol(item["r_info_sym"])
        require((item["r_info_type"], item["r_addend"], symbol.name) == (6, 0, "memcpy"), "memcpy slot")
    base, text = im.text_bytes()
    edges = {
        0x2c5fa80: [0x2c5b334, 0x2c5b41a],
        0x27858c0: [0x2c5ffdb],
        0x23516a0: [0x27858f6],
        START: [0x23516cf, 0x235180c],
    }
    hits = {a: [] for a in edges}
    for op in (b"\xe8", b"\xe9"):
        at = text.find(op)
        while 0 <= at <= len(text)-5:
            dest = base + at + 5 + struct.unpack_from("<i", text, at+1)[0]
            if dest in hits:
                require(op == b"\xe8", "unexpected jump")
                hits[dest].append(base+at)
            at = text.find(op, at+1)
    require(hits == edges, "call sites")
    chain = []
    for (dest, sites), source in zip(edges.items(), [0x2c59960, 0x2c5fa80, 0x27858c0, 0x23516a0]):
        for site in sites:
            require(im.fde(site) == im.exact_fde(source), "caller")
            q = im.offset(site)
            chain.append(dict(caller=im.fde(site), site=site, callee=im.exact_fde(dest),
                              context=im.blob[q-20:q+17].hex()))
    q = im.offset(0x2c5ff80)
    require(im.blob[q:q+2] == b"\xff\x15" and
            0x2c5ff86 + struct.unpack_from("<i", im.blob, q+2)[0] == 0x64e7dc8, "fallback")
    require(im.blob[q+11:q+16] == bytes.fromhex("3da2010000"), "success tag")
    record = dict(start=START, end=END, source_offset=0, symbol=name, source_body_sha256=c.digest(body),
                  target_body_sha256=c.digest(target), target_hex=target.hex(), comparison=metrics,
                  relocations=masks, operands=ops, destinations=c.FIELDS, rejected=rejected,
                  xrefs=chain, fallback=im.blob[q:q+96].hex(), slots=slots, unwind=frames, copies=copies, twin_bindings=bindings,
                  unmatched=dict(symbol=caller, source_hex=parent.hex(), calls=refs),
                  negative=dict(source_hex=negative.hex(), differences=diff))
    data = json.dumps(dict(target_sha256=c.TARGET, records=[record]), indent=2) + "\n"
    for path, raw in [(HERE / "census.json", data.encode()), (HERE / "bodies.bin", body)]:
        if args.save:
            path.write_bytes(raw)
        require(path.read_bytes() == raw, "archive changed " + path.name)


def build_delta(records, bodies_sha, census_sha):
    packet = HERE.relative_to(ROOT).as_posix()
    path, evidence = packet + "/bodies.bin", packet + "/census.json"
    row, = records
    window = dict(id=WINDOW_PREFIX + "294e680", component="exchange", dependency="rust-core",
                  target="node115", start=START, end=END, label="Map::try_fold validating cloned question children",
                  source=dict(path=path, encoding="binary", offset=0, length=END-START, body_sha256=bodies_sha),
                  source_kind="Rust 1.95.0 core iterator with independent child length checks",
                  boundary_basis="Complete #115 FDE, two direct calls from 0x23516a0 and complete STT_FUNC",
                  target_body_sha256=row["target_body_sha256"], evidence=evidence,
                  relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={path: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    main()
