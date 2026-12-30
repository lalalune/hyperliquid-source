"""Static replay of the two Server cleanup paths and their nested lock drops."""
import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
PACKETS = ROOT / "research/work-items"
sys.path.insert(0, str(PACKETS / "RE-011-node115-evm-rpc-identity-batch-7"))
import verify as plain
from verify import DEPS, SHA, batch6, digest, references, require
import unwind_compare_115 as unwind
import vaults_registry_i3925 as registry

DOC, BIN = HERE / "records.json", HERE / "release.bin"
POLLS = PACKETS / "RE-011-i3922-paired-request-polls/records.json"
INPUTS = [HERE/"app.rs", HERE/"model.rs", HERE/"up.rs", POLLS, DEPS/"Cargo.toml",
          DEPS/"Cargo.lock", DEPS/"support.rs", Path(plain.__file__), Path(batch6.__file__)]
GOT = {0x64e6f18: 0x5a8e4c0, 0x64e20f0: 0x1697b60, 0x64e86c0: 0x5a8b480,
       0x64e21f8: 0x5ce88c0, 0x64e1088: 0x15516f0, 0x64df4a0: 0x635de30,
       0x64df4c0: 0x1680cab, 0x64e6eb8: 0x5a8d150}
COMMON = {"HandleKj1_": 0x64e6f18, "HandleKj2_": 0x64e20f0, "HandleKj3_": 0x64e86c0,
          "HandleKj4_": 0x64e21f8, "HandleKj5_": 0x64e1088, "_rjem_sdallocx": 0x64df4a0,
          "panic_in_cleanup": 0x64df4c0, "_Unwind_Resume": 0x63f0a50, "5TableE": 0x5a59450}
LOCAL = {
    120: {"6TablesE": 0x2ddf700, "6ClientE": 0x2dff930, "4TailE": 0x2dd79c0},
    225: {"6TablesE": 0x5a42a90, "6ClientE": 0x5a54160, "4TailE": 0x5a39fb0},
}
CASES = {0x2deeea0: (120, "Inner"), 0x2dff930: (120, "Client"),
         0x5a8d150: (225, "Server"), 0x5a54160: (225, "Client")}


def build(threshold):
    deps = ROOT / "work/regdeps/release/deps"
    alloc, = deps.glob("libtikv_jemallocator-*.rlib")
    flags = ["rustc", "+1.95.0", "--edition=2021", "-O", "-Coverflow-checks=yes",
             "-Ccodegen-units=16", "-Adead_code", "-L", ".", "-L", f"dependency={deps}",
             "-Csymbol-mangling-version=v0", f"-Cllvm-args=-inline-threshold={threshold}"]
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        path = Path(tmp)
        for src in INPUTS[:3]:
            shutil.copyfile(src, path/src.name)
        for cmd in [["--crate-type=rlib", "up.rs"],
                    ["--crate-type=rlib", "--extern", "up=libup.rlib", "model.rs"],
                    ["--extern", f"tikv_jemallocator={alloc}", "--extern", "model=libmodel.rlib",
                     "-Clto=thin", "-Csave-temps", "-Clinker=true", "app.rs"]]:
            subprocess.run([*flags, *cmd], cwd=path, check=True)
        found = {}
        for obj in path.glob("app.model.*.rcgu.o"):
            data = obj.read_bytes()
            unit = unwind.Object(data)
            for names, sec, pos, size in unit.functions():
                name = names[0]
                for key, fragment in [("Inner", "5InnerE"), ("Client", "6ClientE"),
                                      ("Server", "6ServerE9drop_slow")]:
                    if fragment not in name:
                        continue
                    code, mask = unit.body(sec, pos, size)
                    refs = references(data, name)
                    require(pos == 0 and sorted(mask) == sorted((x, 4) for x, *_ in refs), "object mask")
                    item = name, code, refs, unit.frame(sec, pos)
                    require(found.setdefault(key, item) == item, "inconsistent CGU copies")
        require(set(found) == {"Inner", "Server", "Client"}, "missing function")
        return found


def read(t, addr, size):
    pos = t._offset(".text", addr)
    require(t._offset(".text", addr+size-1) == pos+size-1, "text extent")
    return t.data[pos:pos+size]


def roots(t):
    for slot, dest in GOT.items():
        require(int(t.slots[slot], 16) == dest, "GOT target")
    p = json.loads(POLLS.read_text(encoding="utf-8"))
    require(p["target_sha256"] == SHA, "route provenance")
    callers = {}
    for row in p["records"]:
        addr = row["start"]
        sites = [addr+f["offset"]-2 for f in row["relocations"] if f["reference"] == 0x64e6eb8]
        require(len(sites) == 4, "server release paths")
        for site in sites:
            require(read(t, site, 6) == b"\xff\x15"+struct.pack("<i", 0x64e6eb8-site-6), "poll call")
        callers[row["method"]] = sites
    require(len(callers) == 4, "poll inventory")
    require(t.fdes[0x2d0ea50]["end"] >= 0x2d0eb49 and
            read(t, 0x2d0eb44, 5) == b"\xe8"+struct.pack("<i", 0x2deeea0-0x2d0eb49), "new call")
    callers["module_new"] = [0x2d0eb44]
    return callers


def bindings(t, threshold, refs):
    fields = []
    for offset, kind, addend, symbol in refs:
        va, = [v for fragment, v in (COMMON | LOCAL[threshold]).items() if fragment in symbol]
        require(addend == -4 and kind == (9 if va in GOT else 4), "relocation type")
        require(va in GOT or va in t.fdes or va == 0x63f0a50, "direct callee")
        fields.append(dict(offset=offset, kind=kind, addend=addend, symbol=symbol,
                           reference=va, destination=GOT.get(va, va)))
    return fields


def place(start, body, fields):
    placed = bytearray(body)
    for field in fields:
        off = field["offset"]
        struct.pack_into("<i", placed, off, field["reference"] + field["addend"] - start - off)
    return bytes(placed)


def compare(t):
    builds = {weight: build(weight) for weight in LOCAL}
    rows, blob, offsets = [], bytearray(), {}
    for start, (threshold, key) in CASES.items():
        name, code, refs, frame = builds[threshold][key]
        target = t.frame(start)
        end = t.fdes[start]["end"]
        body = read(t, start, end-start)
        fields = bindings(t, threshold, refs)
        stats = plain.measure(code, body, fields)
        require(place(start, code, fields) == body, f"{key} placement")
        mode = unwind.cause(frame, target)
        require(mode == "equal" and frame["sites"] == target["sites"]
                and frame["filters"] == target["filters"] and frame["range"] == len(code), "unwind")
        same = [a for a, rec in t.fdes.items() if rec["end"]-a == len(code)]
        matches = [a for a in same if batch6.compare(code, read(t, a, len(code)),
                                                    fields)["relocation_qualified"]]
        require(sorted(matches) == sorted(a for a, (_, k) in CASES.items() if k == key), "twin")
        plain.rejected(code[:-1], body, fields)
        plain.rejected(bytes([code[0]^1])+code[1:], body, fields)
        plain.rejected(code, body, fields[1:])
        alt = 345-threshold
        other = builds[alt][key][1]
        if key == "Client":
            wrong = bindings(t, alt, refs)
            require(other == code and place(start, code, wrong) != body, "other tail accepted")
        else:
            require(len(other) != len(code), "inlining control")
            require(sum(f["reference"] == LOCAL[threshold]["6ClientE"] for f in fields) == 2,
                    "normal and unwind edges")
        if code not in offsets:
            offsets[code] = len(blob)
            blob.extend(code)
        rows.append(dict(start=start, end=end, method=key, threshold=threshold, symbol=name,
                         fde=t.fdes[start], source_offset=offsets[code], source_body_sha256=digest(code),
                         target_body_sha256=digest(body), placed_sha256=digest(place(start, code, fields)),
                         relocations=fields, unwind=mode, sites=target["sites"],
                         cfa=target["cfa"].hex(), object_cfa=frame["cfa"].hex(), lsda=target["lsda"].hex(),
                         filters=target["filters"], equal_length=len(same), matches=matches, comparison=stats,
                         other_threshold_length=len(other), other_threshold_sha256=digest(other)))
    require(len(offsets) == 3, "body count")
    return rows, bytes(blob)


def register(rows):
    source, proof = [str(p.relative_to(ROOT)) for p in (BIN, DOC)]
    windows = []
    current = registry.load()["windows"]
    for i, row in enumerate(rows):
        a, end = row["start"], row["end"]
        ident = f"node115-i3922-server-release-{a:x}"
        for w in current:
            if w["target"] == "node115" and w["start"] < end and a < w["end"]:
                require(w["id"] == ident and w["source"]["body_sha256"] == row["source_body_sha256"],
                        f"overlap {w['id']}")
        windows.append(dict(id=ident, component="evm-rpc", target="node115", start=a, end=end,
            dependency="rust-alloc" if row["method"] == "Server" else "rust-core",
            label=f"RPC server {row['method']} cleanup ({a:#x})", target_body_sha256=row["target_body_sha256"],
            source=dict(path=source, encoding="binary", offset=row["source_offset"],
                        body_sha256=row["source_body_sha256"]),
            source_kind="Rust Arc and core drop glue with modeled handle and observer boundaries",
            boundary_basis="Full FDE, module constructor and poll xrefs, call bindings and LSDA in rebuild.py",
            evidence=proof, relocations=dict(path=proof, pointer=["records", i, "relocations"])))
    registry.upsert_windows(windows, shard="research/byte-windows/fp-evm-rpc.json",
                            evidence={p: digest(Path(p).read_bytes()) for p in (source, proof)})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    target = unwind.load_target()
    require(digest(target.data) == SHA, "node")
    callers = roots(target)
    compiler = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    print(HERE.name, "Linux node #115", SHA, compiler)
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--lib", "--offline", "--locked",
                    "--manifest-path", DEPS/"Cargo.toml", "--target-dir", ROOT/"work/regdeps", "-j4"], check=True)
    rows, blob = compare(target)
    require((rows, blob) == compare(target), "second build")
    for r in rows:
        print(hex(r["start"]), hex(r["end"]), r["method"], r["end"]-r["start"],
              r["comparison"]["raw_equal_bytes"], r["comparison"]["equal_non_relocation_bytes"],
              len(r["relocations"]), r["unwind"], len(r["sites"]), len(r["matches"]), "of",
              r["equal_length"], "other length", r["other_threshold_length"])
    totals = batch6.summarize([r["comparison"] for r in rows])
    print(totals)
    print("two builds agree on three bodies", len(blob), digest(blob))
    print("rejected short body, opcode, omitted field, wrong twin destination and alternate outer sizes")
    doc = dict(packet=HERE.name, target_sha256=SHA, component="evm-rpc", issue=3922, compiler=compiler,
               inputs={str(p.relative_to(ROOT)): digest(p.read_bytes()) for p in INPUTS},
               totals=totals, records=rows, callers=callers)
    raw = (json.dumps(doc, indent=1, sort_keys=True)+"\n").encode()
    if args.write:
        DOC.write_bytes(raw)
        BIN.write_bytes(blob)
    require(DOC.read_bytes() == raw and BIN.read_bytes() == blob, "packet drift")
    if args.register:
        register(rows)


if __name__ == "__main__":
    main()
