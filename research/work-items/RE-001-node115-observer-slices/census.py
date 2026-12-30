"""RE-001 #3929, static observer slice cleanup in node #115."""
import argparse
import csv
from io import BytesIO
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SUPPORT = HERE.parent / "RE-001-node115-book-entry-visitors/census.py"
lib = runpy.run_path(str(SUPPORT))
sha, check, destination, incoming, twins, unwind, compare, frames_of, reject = (
    lib[k] for k in "sha check destination incoming twins unwind compare eh_frame_records rejected".split())
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-observer-slice-"
BUILD = "rustc +1.95.0 --edition=2024 -O -Coverflow-checks=yes --emit=obj probe.rs"
SITES = {0x24b0ba0: (0x24fc300, 0x24fc420), 0x24b0fe0: (0x24f9280, 0x24f93a0)}
DROP, RESUME, PANIC = 0x24b4310, 0x63f0a50, 0x64df4c0
SLOTS = [DROP, DROP, RESUME, PANIC]


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as out:
        subprocess.run(BUILD.split()+["--out-dir", out], cwd=HERE, check=True)
        return (Path(out)/"probe.o").read_bytes()


def analyze(data, obj):
    _, frames = frames_of(data)
    index = {f["start"]: f for f in frames}
    node = ELFFile(BytesIO(data))
    text = node.get_section_by_name(".text")
    base, code = text["sh_addr"], text.data()

    def read(a, n):
        i, = node.address_offsets(a)
        return data[i:i+n]

    dyn = {a: v for a, k, v in struct.iter_unpack("<QQq", node.get_section_by_name(".rela.dyn").data())
           if k == 8}
    plt = {a: node.get_section_by_name(".dynsym").get_symbol(k >> 32).name
           for a, k, v in struct.iter_unpack("<QQq", node.get_section_by_name(".rela.plt").data())}
    check(dyn[PANIC] == 0x1680cab and read(RESUME, 2) == b"\xff\x25" and
          plt[lib["common"]["rel32"](read(RESUME, 6), RESUME, 2)] == "_Unwind_Resume", "panic or resume")
    elf = ELFFile(BytesIO(obj))
    tab = elf.get_section_by_name(".symtab")
    sym, = [s for s in tab.iter_symbols() if "Row" in s.name and "drop_in_place" in s.name
            and s["st_info"]["type"] == "STT_FUNC"]
    sec = elf.get_section(sym["st_shndx"])
    body = sec.data()
    check(len(body) == sym["st_size"] == 119 and sym["st_value"] == 0, "compiler extent")
    masks, labels = [], []
    table = elf.get_section_by_name(".rela"+sec.name)
    for r, part, kind in zip(table.iter_relocations(),
                             ("Observer", "Observer", "_Unwind_Resume", "panic_in_cleanup"),
                             (4, 4, 4, 9), strict=True):
        off = r["r_offset"]
        ref = tab.get_symbol(r["r_info_sym"])
        label = ref.name or elf.get_section(ref["st_shndx"]).name
        check(r["r_info_type"] == kind and r["r_addend"] == -4 and part in label and
              body[off:off+4] == bytes(4), "unexpected compiler field")
        masks.append(dict(offset=off, width=4, kind=kind, addend=-4))
        labels.append(label)

    copies = twins(code, base, body, masks, frames)
    check({r["start"] for r in copies if r["slots"] == SLOTS} == set(SITES), "unexpected twins")
    with lib["LEDGER"].open() as f:
        eligible = {int(r["start_va"], 16): int(r["end_va"], 16)
                    for r in csv.DictReader(f, delimiter="\t") if not r["same_neighbour_attribution_inference"]}
    records = []
    for a, (parent, site) in SITES.items():
        frame = index[a]
        check(eligible[a] == frame["end"] == a+len(body), "S3 extent")
        calls = incoming(code, base, a, frames)
        check([(r["caller"], r["site"]) for r in calls] == [(parent, site)], "caller")
        destination(read(site-16, 5), site-16, 1, DROP)
        check(read(site-27, 8) == bytes.fromhex("498dac2468020000"), "parent row stride")
        raw = read(a, len(body))
        metrics = compare(body, raw, masks)
        check(metrics["relocation_qualified"], "mismatch")
        reject(compare, body[:-1], raw, masks)
        for i in range(len(body)):
            if any(m["offset"] <= i < m["offset"]+4 for m in masks):
                continue
            bad = bytearray(raw)
            bad[i] ^= 1
            check(not compare(body, bad, masks)["relocation_qualified"], "mutation accepted")
        for mask, slot in zip(masks, SLOTS, strict=True):
            off = mask["offset"]
            destination(raw, a, off, slot)
            bad = bytearray(raw)
            bad[off] ^= 1
            reject(destination, bad, a, off, slot)
        metadata = unwind(elf, sym, frame, data)
        damage = bytearray(data)
        for off in (frame["lsda"], frame["fde"]+21):
            damage[off] ^= 1
            reject(unwind, elf, sym, frame, damage)
            damage[off] ^= 1
        records.append(dict(**frame, **metadata, **metrics, callers=calls, parent_tail=read(site-27,32).hex(),
                            relocations=masks, symbols=labels, destinations=SLOTS, symbol=sym.name,
                            target_body_sha256=sha(raw), source_body_sha256=sha(body), source_offset=0))
    return dict(records=records, matching_shapes=copies, panic=dyn[PANIC],
                observer_end=index[DROP]["end"], observer_bytes=read(DROP,index[DROP]["end"]-DROP).hex()), body


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT)
    code, evidence = [str(base / f) for f in ("bodies.bin", "census.json")]
    windows = []
    for i, r in enumerate(records):
        check(r["relocation_qualified"], "unqualified")
        windows.append(dict(id=WINDOW_PREFIX + format(r["start"], "x"),
                            label="core::ptr::drop_in_place<[Row]> (616-byte rows, Observer at +8)",
                            component="foundation", dependency="rust-core", target="node115",
                            start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
                            source=dict(path=code, offset=r["source_offset"], length=r["bytes"],
                                        encoding="binary", body_sha256=r["source_body_sha256"]),
                            source_kind="Rust standard library drop glue over layout representatives",
                            boundary_basis="Complete #115 FDE and rustc STT_FUNC with corresponding CFI",
                            evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


def register_visitors():
    from register_census_delta import register
    root = ROOT / "research/byte-windows.json"
    shard = ROOT / "research/byte-windows/dep-rust-core-02.json"
    check(str(shard.relative_to(ROOT)) in json.loads(root.read_bytes())["shards"], "missing shard")
    register(HERE)
    reg, doc = [json.loads(p.read_bytes()) for p in (root, shard)]
    rows = reg["windows"][-len(SITES):]
    check([w["id"] for w in rows] == [WINDOW_PREFIX + format(a, "x") for a in SITES], "registration")
    doc["windows"].extend(rows)
    del reg["windows"][-len(SITES):]
    for path, payload in ((root, reg), (shard, doc)):
        path.write_text(json.dumps(payload, separators=(",", ":")) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == DIGEST, "wrong target")
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    check("59807616e1fa2540724bfbac14d7976d7e4a3860" in version, "wrong compiler")
    obj = build()
    check(obj == build(), "different objects")
    doc, blob = analyze(data, obj)
    files = [HERE/"probe.rs", SUPPORT, lib["HELPERS"]]
    doc.update(target_sha256=DIGEST, compiler=version, rustc=BUILD, builds=2, object_sha256=sha(obj),
               inputs={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})
    for name, payload in (("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())):
        if args.generate:
            (HERE/name).write_bytes(payload)
        check((HERE/name).read_bytes() == payload, "stale "+name)
    print("RE-001 #3929 #115", DIGEST, flush=True)
    print("identical objects", sha(obj), "matching shapes", len(doc["matching_shapes"]), flush=True)
    for r in doc["records"]:
        print(hex(r["start"]), r["raw_equal_bytes"], "/", r["bytes"], "raw equal, 103/103 outside RELA", flush=True)
    print("passed 206 one-bit changes, 8 redirects, truncation, CFI and LSDA controls", flush=True)
    if args.register:
        register_visitors()
