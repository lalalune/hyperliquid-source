"""RE-011 #3918. Full #115 archive row destructor. MIT."""
import argparse
from collections import Counter
from io import BytesIO
import json
from pathlib import Path
import runpy
import shutil
import struct
import subprocess as sp
import tempfile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
ITEMS = ROOT / "research/work-items"
base = runpy.run_path(str(ITEMS/"RE-011-evm-node-drops-23046c0/census.py"))
packet, prior, tx, q, v, check = (base[k] for k in ("packet", "prior", "tx", "q", "v", "check"))
WINDOW_PREFIX = "node115-evm-archive-row-drop-"
AT = 0x230e6e0
POLL = 0x2de8f90
NEW = {AT, POLL}
POLL_CHILD = {"core::ptr::drop_in_place<rows::BlockAndReceipts>": AT}
INNER = "maps::Map<maps::Input,maps::Output>"
DROP = "core::ptr::drop_in_place"
CHILDREN = {
    DROP+"<hlevm::BlockBody>": 0x23046c0,
    DROP+"<alloc::vec::Vec<receipts::Receipt>>": 0x2315060,
    "<Entries<T> as core::ops::drop::Drop>::drop": 0x2327e80,
    "<alloc::collections::btree::map::IntoIter<K,V,A> as core::ops::drop::Drop>::drop": 0x24812e0,
    DROP+"<[([u8; 20],"+INNER+")]>": 0x24af750,
    DROP+"<Entries<sys::SystemTx>>": 0x2312560,
    DROP+"<maps::Map<[u8; 20],"+INNER+">>": 0x2306750,
}
RUNTIME = {"_Unwind_Resume": 0x63f0a50, "_rjem_sdallocx": 0x64df4a0,
           "core::panicking::panic_in_cleanup": 0x64df4c0}


def build(work):
    h = work/"model"
    shutil.copytree(ITEMS/"RE-011-node115-evm-block-node-176cc20/harness", h)
    shutil.copyfile(ITEMS/"RE-011-evm-tx-collect-1768fe0/transactions.rs", h/"rethp/src/lib.rs")
    shutil.copyfile(HERE/"roots.rs", h/"src/main.rs")
    out = work/"target"
    sp.run(["cargo", "+1.95.0", "rustc", "--offline", "--release", "--locked",
            "--manifest-path", h/"Cargo.toml", "-j5", "--target-dir", out, "--",
            "-Csave-temps", "-Ccodegen-units=8", "-Cllvm-args=-inline-cold-callsite-threshold=80"], check=True)
    candidates, polls = [], []
    for path in (out/"release/deps").glob("evm_block_node_176cc20-*.evm_block_node_176cc20.*rcgu.o"):
        data = path.read_bytes()
        elf = tx["ELFFile"](BytesIO(data))
        for s in elf.get_section_by_name(".symtab").iter_symbols():
            if s["st_size"] and "drop_in_place$LT$evm_block_node_176cc20..rows..BlockAndReceipts$GT$17h" in s.name:
                check(s["st_info"]["type"] == "STT_FUNC", "symbol type")
                candidates.append((s["st_size"], s.name, data))
            if s["st_size"] and "drop_in_place$LT$core..task..poll..Poll$LT$" in s.name:
                check(s["st_info"]["type"] == "STT_FUNC" and "BlockAndReceipts" in s.name, "poll")
                polls.append((s["st_size"], s.name, data))
    check(sorted(c[0] for c in candidates) == [555, 620], "row specializations")
    poll, = polls
    return {AT: next(c for c in candidates if c[0] == 555), POLL: poll}


def compare_body(image, refs, at, candidates, offset):
    n, name, data = candidates[at]
    children = CHILDREN if at == AT else POLL_CHILD
    elf = tx["ELFFile"](BytesIO(data))
    fde = image.extent(at)
    obj = q.object_function(data, name)
    raw = bytes.fromhex(obj["hex"])
    check(n == len(raw) == fde["end"]-at, "extent")
    rels = obj["relocations"]
    names = [r["object_symbol"].removeprefix(".text.").split(".llvm.")[0] for r in rels]
    labels = sp.check_output(["c++filt", "-s", "rust", "-i", *names]).decode().splitlines()
    slots = tx["dynamic"](image)
    dyn = tx["ELFFile"](BytesIO(image.data))
    entries = dyn.get_section_by_name(".rela.dyn").data()
    check((0x64efa28, 8, 0x5cad7b0) in struct.iter_unpack("<QQq", entries), "personality")
    bindings = children | RUNTIME
    used = Counter()
    for r,label in zip(rels, labels, strict=True):
        label = label.replace("evm_block_node_176cc20::", "")
        off = r["offset"]
        pc = at + off
        dest = pc + 4 + struct.unpack("<i", image.read(pc,4))[0]
        check(r["width"] == 4 and r["addend"] == -4 and raw[off:off+4] == bytes(4), "field")
        check(bindings[label] == dest, "destination")
        used[dest] += 1
        if dest in (0x64df4a0, 0x64df4c0):
            check(r["kind"] == 9 and hex(dest) in slots, "GOT binding")
        else:
            check(r["kind"] == 4 and image.read(pc-1,1) == b"\xe8", "call")
            if label in children:
                if at == POLL:
                    check(r["object_symbol"] == candidates[AT][1], "wrong row copy")
                check(any(x["parent"] == hex(at) and x["site"] == hex(pc-1) for x in refs[dest]), "edge")
    check(set(used) == set(bindings.values()) and len(rels) == (20 if at == AT else 6), "operand coverage")
    result = tx["compare"](image, at, obj)
    row = dict(start=at, end=fde["end"], name=("BlockAndReceipts" if at == AT else "Poll<Result<Vec<BlockAndReceipts>, Failure>>"), symbol=name, length=n,
               source_offset=offset, source_body_sha256=tx["sha"](raw), target_hex=image.read(at,n).hex(),
               xrefs=refs[at], comparison=result, relocations=rels,
               unwind=base["frames"](elf,name,image,fde))
    return row, raw, slots


def census(image, refs, candidates):
    records, bodies = [], bytearray()
    for at in (AT, POLL):
        row, raw, slots = compare_body(image, refs, at, candidates, len(bodies))
        records.append(row)
        bodies.extend(raw)
    children = {}
    for label,a in (CHILDREN | POLL_CHILD).items():
        f = image.extent(a)
        children[label] = dict(start=a, end=f["end"], sha256=tx["sha"](image.read(a,f["end"]-a)),
                               sites=[x["site"] for x in refs[a] if x["parent"] == hex(POLL if a == AT else AT)])
    return dict(target_sha256=v.TARGET_SHA, slots=slots, children=children, records=records, wrapper_xrefs=refs[0x2e4a980]), bytes(bodies)


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence = path + "/census.json"
    source = path + "/bodies.bin"
    windows = []
    for i,r in enumerate(records):
        at = r["start"]
        if at not in NEW:
            continue
        windows.append(dict(
            id=WINDOW_PREFIX + format(at, "x"), label=f'HyperEVM node {r["name"]} drop ({at:#x})',
            component="foundation", dependency="rust-core", target="node115",
            start=at, end=r["end"], target_body_sha256=r["comparison"]["target"]["sha256"],
            source=dict(path=source, encoding="binary", offset=r["source_offset"], length=r["length"],
                        body_sha256=r["source_body_sha256"]),
            source_kind="independent model with sysroot and published-crate rebuild",
            boundary_basis="Full #115 FDE, rustc 1.95.0 post-ThinLTO FUNC, caller and child bindings, CFI and LSDA",
            evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={evidence: census_sha, source: bodies_sha})


def register():
    import register_census_delta
    index = ROOT/"research/byte-windows.json"
    shard = ROOT/"research/byte-windows/dep-rust-core-02.json"
    pretty = shard.read_bytes().startswith(b"{\n")
    register_census_delta.register(HERE)
    doc = json.loads(index.read_bytes())
    rows = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    check({r["start"] for r in rows} == NEW and len(rows) == len(NEW), "registered windows")
    data = json.loads(shard.read_bytes())
    for w in rows:
        doc["windows"].remove(w)
        data["windows"].append(w)
    style = dict(indent=2) if pretty else dict(separators=(",", ":"))
    shard.write_text(json.dumps(data, **style)+"\n", encoding="utf-8")
    index.write_text(json.dumps(doc, separators=(",", ":"))+"\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    image = v.Image(v.TARGET.read_bytes())
    print("RE-011 #3918 node #115", v.TARGET_SHA)
    fdes = v.eh_frame_records(image.data, image.sections)[1]
    index = {f["start"]:f for f in fdes}
    counts = Counter(f["start"] for f in fdes)

    def extent(a):
        check(counts[a] == 1, "unique FDE")
        return index[a]

    image.extent = extent
    prior["PLAN"][:] = [(a,) for a in [AT, POLL, 0x2e4a980, *CHILDREN.values()]]
    refs = prior["edges"](image)
    check(len(refs[AT]) == 18, "row callers")
    check([x["site"] for x in refs[POLL]] == ["0x2e4aa93","0x2e4aac2"], "poll xrefs")
    check([x["site"] for x in refs[0x2e4a980]] == ["0x2a0affa"], "range poll edge")
    for trial in range(2):
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as d:
            doc, raw = census(image, refs, build(Path(d)))
            encoded = (json.dumps(doc, indent=2)+"\n").encode()
            if trial == 0:
                saved, body = encoded, raw
            else:
                check(body == raw, "second build body")
                prior["replay"](saved, encoded)
    print("Excluded second row specialization of 620 bytes")
    for row in doc["records"]:
        c = row["comparison"]
        i, n = row["source_offset"], row["length"]
        print("Two builds", hex(row["start"]), hex(row["end"]), "via", len(row["xrefs"]), "edges",
              "raw equal", c["raw_equal_bytes"], "/", n, "masked", c["masked_bytes"],
              "unmasked differences", c["unmasked_unequal_offsets"])
        packet["controls"](image, row, body[i:i+n])
    for filename, content in [("census.json",saved), ("bodies.bin",body)]:
        path = HERE/filename
        if args.write:
            path.write_bytes(content)
        stored = path.read_bytes()
        if filename == "census.json":
            prior["replay"](stored, content)
        else:
            check(stored == content, "body drift")
        print(filename, tx["sha"](stored))
    if args.register:
        register()
