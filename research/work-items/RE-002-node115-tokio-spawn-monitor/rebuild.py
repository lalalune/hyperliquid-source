"""RE-002 #11389. Handle the distinct 80-byte Tokio monitor spawn case."""
import argparse
from io import BytesIO
import json
from pathlib import Path
import runpy
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / "RE-002-i3929-harness-same-extent-wave3"
p = SimpleNamespace(**runpy.run_path(str(HERE.parent / "RE-002-node115-tokio-spawn-cse/rebuild.py")))
check, digest = p.check, p.digest
VA = 0x15C94A0


def build(out, tmp):
    check(digest((out / "harness/Cargo.lock").read_bytes()) ==
          "46f3a0b453e2e1c3cfffc28d50585cb8a8a05bae8252c4e56529fe02e68291c3", "P01 lock")
    deps = out / "target/release/deps"
    tokio, = sorted(deps.glob("libtokio-*.rlib"))
    jem, = sorted(deps.glob("libtikv_jemallocator-*.rlib"))
    subprocess.run(["rustc", "+1.95.0", "--crate-name", "spawn_probe", "--edition", "2021",
                    "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=12", "--emit=link",
                    "-Clto=thin", "-Csave-temps", "--out-dir", tmp, "-L", f"dependency={deps}",
                    "--extern", f"tokio={tokio}", "--extern", f"tikv_jemallocator={jem}",
                    HERE / "probe.rs"], check=True)
    chunks = []
    sizes = {}
    for obj in sorted(tmp.glob("spawn_probe.spawn_probe.*.rcgu.o")):
        chunks.extend(p.sections(obj).items())
        syms = ELFFile(BytesIO(obj.read_bytes())).get_section_by_name(".symtab")
        for s in syms.iter_symbols():
            if "spawn_inner" in s.name and s["st_size"]:
                sizes[s.name.split(".llvm.")[0]] = s["st_size"]
    check(len(chunks) == 5 and all(len(data) == 511 for _, (data, _) in chunks), "spawn extents")
    return sorted(chunks), sizes


def verify(chunks, sizes):
    image = (p.ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(digest(image) == p.TARGET, "target hash")
    elf = ELFFile(BytesIO(image))
    _, frames, _ = p.fde_extents(image)
    starts = {f["start"]: f["end"] for f in frames if f["section"] == ".text"}
    check(starts[VA] == VA + 511 and starts[0x15BD700] == 0x15BD700 + 481, "spawn and drop extents")
    text = elf.get_section_by_name(".text")
    off = VA - text["sh_addr"] + text["sh_offset"]
    code = image[off:off+511]
    got, locations = p.bindings(elf)
    raw = (PRIOR / "bodies.bin").read_bytes()
    report = (PRIOR / "census.json").read_bytes()
    check(digest(report) == "9fd00a10d71ca2d9bfe4a0589d8fe7b19645be98e2ba803675f660a895699ae8"
          and digest(raw) == "49bde577b926c9d01e93618c215151f39ba18bcd38e27ac061eb4397ed72f2ed", "wave 3")
    prior, = [w for w in json.loads(report)["records"] if w["start"] == VA]
    i = prior["source_offset"]
    old = raw[i:i+511]
    check(digest(old) == prior["source_body_sha256"] and digest(code) == prior["target_body_sha256"], "prior")
    before = p.compare(old, code, prior["relocations"])
    check(before["raw_equal_bytes"] == 225 and len(before["non_relocation_difference_offsets"]) == 208,
          "prior differences")
    positive = []
    negative = []
    for symbol, (data, compiler) in chunks:
        fields = [f for f, _ in compiler]
        tls, = [f["offset"] for f in fields if f["kind"] == 22]
        drop, = {s for _, s in compiler if "spawn_inner" in s}
        variant = dict(symbol=symbol, drop_symbol=drop, drop_bytes=sizes[drop])
        if data == old:
            check(tls == 124 and [f for f in fields if f["kind"] != 22] == prior["relocations"], "negative fields")
            try:
                p.compare(data, code, fields)
            except ValueError as err:
                check("Relaxation bytes differ" in str(err), "unrelated control failure")
            else:
                raise ValueError("old TLS placement accepted")
            negative.append(dict(**variant, relocations=fields, source_body_sha256=digest(data)))
            continue
        check(tls == 136, "TLS field")
        after = p.compare(data, code, fields)
        check(after["relocation_qualified"] and after["raw_equal_bytes"] == 426 and
              after["non_relocation_bytes"] == 424, "new spawn")
        refs = p.targets(VA, code, compiler, starts, got)
        check([ref["destination"] for ref in refs if "spawn_inner" in ref["symbol"]] == ["0x15bd700"]*4,
              "drop references")
        check([ref["destination"] for ref in refs if "bind_new_task" in ref["symbol"] or
               "current_thread6Handle5spawn" in ref["symbol"]] == ["0x16023f0", "0x15e6b60"], "dispatch")
        positive.append((variant, data, fields, refs, after))
    check(len(positive) == 4 and len(negative) == 1, "variant count")
    _, body, fields, _, after = positive[0]
    check(all(blob == body and rels == fields for _, blob, rels, _, _ in positive), "body agreement")
    check(sorted(v["drop_bytes"] for v, *_ in positive) == [321, 325, 374, 477], "drop controls")
    p.verify_mutations(body, code, fields)
    print(hex(VA), "225 -> 426 of 511 direct, 424/424 literals, 21 fields and one TLS rewrite")
    print("Four qualifying sections, drop sizes 321, 325, 374, 477 vs 481")
    print("Prior compiler bytes reproduced. Rejected misplaced +124 TLS field, 424 flips, 21 omissions and 3 TLS flips")
    row = dict(id=prior["id"], start=VA, end=starts[VA], source_offset=0, source_body_sha256=digest(body),
               target_body_sha256=digest(code), prior=before, prior_source_sha256=digest(old), comparison=after,
               relocations=fields, variants=[dict(**v, references=refs) for v, _, _, refs, _ in positive])
    result = dict(target_sha256=p.TARGET, records=[row], locations=locations, controls=negative)
    return body, json.dumps(result, sort_keys=True, indent=2).encode() + b"\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    with TemporaryDirectory() as tmp:
        chunks, sizes = build(args.build.resolve(), Path(tmp))
    body, report = verify(chunks, sizes)
    for name, data in (("bodies.bin", body), ("records.json", report)):
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        check(path.read_bytes() == data, name + " changed")
        print(digest(data), name)


if __name__ == "__main__":
    main()
