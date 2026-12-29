"""RE-010. Rebuild the #115 batch fold and check its two unwind paths offline."""
import json
import runpy
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
BASE = HERE.parent.with_name("RE-010-node115-action-recovery-collector")
sys.path[:0] = [str(BASE), str(ROOT / "tools")]
from check import RUST, code_bindings, part, tags, verify_resume
from probe import (Probe, decode_lsda, BATCH, CHECK, CLEAN, RELEASE, RESUME, TARGET, generate, model,
                   read_tables, require, sha)
from byte_progress import compare

OFFSETS = [0xb4, 0x1be, 0x1c5, 0x1d0, 0x1e1, 0x1e9, 0x205, 0x211, 0x219, 0x21f]
LINKS = [CHECK, 0x79c49d, 0x6467920, 0x64df6b8, CLEAN, 0x64df4c0, RELEASE,
         CLEAN, RESUME, 0x64df4c0]
KINDS = [4, 2, 2, 9, 4, 9, 4, 4, 4, 9]


def build(tmp, cases, flags):
    (tmp / "collector.rs").write_bytes((HERE / "collector.rs").read_bytes())
    (tmp / "tags.rs").write_text(tags(), encoding="utf-8")
    (tmp / "cases.tsv").write_text(cases, encoding="utf-8")
    (tmp / "test.rs").write_text('''fn main() {
        std::panic::set_hook(Box::new(|_| {}));
        assert_eq!(collector::run(include_str!("cases.tsv")), 537);
    }''', encoding="utf-8")
    for args in (["--crate-type=lib", "--emit=obj,link", "collector.rs"],
                 ["--extern", "collector=libcollector.rlib", "test.rs"]):
        subprocess.run([*RUST, *flags, *args], cwd=tmp, check=True)
    subprocess.run(["./test"], cwd=tmp, check=True)
    return (tmp / "collector.o").read_bytes()


def bind(body, fields, links):
    rebound = bytearray(body)
    for field, dest in zip(fields, links, strict=True):
        off = field["offset"]
        require(body[off:off + 4] == bytes(4), "nonzero RELA operand")
        struct.pack_into("<i", rebound, off, dest + field["addend"] - (BATCH + off))
    return bytes(rebound)


def matches(body, fields, links, lsda, target, native):
    return bind(body, fields, links) == target and lsda == native


def controls(body, target, fields, lsda, native):
    mask = {f["offset"] + i for f in fields for i in range(4)}
    require(len(mask) == 40, "mask")
    for i in range(len(body)):
        if i not in mask:
            changed = bytearray(body)
            changed[i] ^= 1
            require(not matches(changed, fields, LINKS, lsda, target, native), f"code mutation {i}")
    for i in range(len(LINKS)):
        changed = LINKS.copy()
        changed[i] += 1
        require(not matches(body, fields, changed, lsda, target, native), f"binding mutation {i}")
    for i in range(len(lsda)):
        changed = bytearray(lsda)
        changed[i] ^= 1
        require(not matches(body, fields, LINKS, changed, target, native), f"LSDA mutation {i}")


def extract(im, table, obj, standard):
    secs = model.sections(obj)
    named = {s["name"]: s for s in secs}

    def raw(name):
        return part(obj, named, name)

    def relocations(name):
        for off, info, addend in struct.iter_unpack("<QQq", raw(".rela" + name)):
            start, _, _, idx, value, _ = struct.unpack_from("<IBBHQQ", raw(".symtab"), (info >> 32) * 24)
            symbol = raw(".strtab")[start:].split(b"\0", 1)[0].decode()
            yield dict(offset=off, kind=info & 0xffffffff, addend=addend, symbol=symbol,
                       section=secs[idx]["name"], value=value)

    index = secs.index(named[".text.batch"])
    funcs = [(value, size) for _, info, _, idx, value, size in struct.iter_unpack("<IBBHQQ", raw(".symtab"))
             if info & 15 == 2 and idx == index]
    lo, end = im.exact_fde(BATCH)
    body = raw(".text.batch")
    require(funcs == [(0, len(body))] and len(body) == end - lo == 547, "STT_FUNC and FDE")
    target = im.blob[im.offset(lo):im.offset(lo) + len(body)]
    lsda = raw(".gcc_except_table.batch")
    pos = im.offset(table["lsda"])
    native = im.blob[pos:pos + 40]
    require(lsda == native, "exception table")
    fields = list(relocations(".text.batch"))
    require([(f["offset"], f["kind"]) for f in fields] == list(zip(OFFSETS, KINDS)), "call forms")
    require(all(f["value"] == 0 and f["addend"] == -4 for f in fields), "RELA values")
    code_bindings(im, BATCH, OFFSETS, LINKS)
    require(fields[0]["section"].startswith(".text._ZN9collector7process17h") and
            fields[6]["section"].startswith(".text._ZN9collector7release17h"), "callback edges")
    require(fields[3]["symbol"].endswith("9panicking9panic_fmt") and
            fields[5]["symbol"].endswith("9panicking16panic_in_cleanup") and
            fields[5]["symbol"] == fields[9]["symbol"] and fields[8]["symbol"] == "_Unwind_Resume",
            "panic and resume edges")
    drop = fields[4]["section"]
    require(drop == fields[7]["section"] and "collector..Sink" in drop, "prefix edges")
    prior = bytes.fromhex((BASE / "rebuilt.hex").read_text(encoding="utf-8"))
    require(raw(drop) == prior[:128], "previously verified prefix destructor")
    cleanup = json.loads((BASE / "records.json").read_text(encoding="utf-8"))["records"][0]
    require(raw(drop.replace(".text.", ".gcc_except_table.")) ==
            bytes.fromhex(cleanup["source_lsda_hex"]), "same prefix LSDA")
    rel = list(relocations(drop))
    require([(f["offset"], f["kind"], f["addend"]) for f in rel] ==
            [(f["offset"], f["kind"], f["addend"]) for f in cleanup["relocations"]],
            "same prefix fields")
    release1, resume, release2, abort = rel
    require(release1["section"] == release2["section"] == fields[6]["section"] and
            resume["symbol"] == fields[8]["symbol"] and abort["symbol"] == fields[5]["symbol"],
            "shared destructor bindings")
    msg = raw(fields[1]["section"])
    require(msg == im.blob[im.offset(LINKS[1]):im.offset(LINKS[1]) + 34], "capacity message")
    location = fields[2]["section"]
    _, length, line, col = struct.unpack("<QQII", raw(location))
    file, = relocations(location)
    path = raw(file["section"])[file["addend"]:file["addend"] + length]
    require((file["offset"], file["kind"], path, col) == (0, 1, b"collector.rs", 9) and
            'assert!(n < cap,' in (HERE / "collector.rs").read_text(encoding="utf-8").splitlines()[line - 1],
            "source assertion site")
    stats = compare(body, target, fields)
    rebound = bind(body, fields, LINKS)
    if standard:
        require(stats["non_relocation_difference_offsets"] == list(range(140, 151)), "SLP control")
    else:
        require(matches(body, fields, LINKS, lsda, target, native) and
                stats["relocation_qualified"], "rebound collector")
        controls(body, target, fields, lsda, native)
    rec = dict(start=lo, end=end, source_offset=0, symbol="batch", object_sha256=sha(obj),
               source_body_sha256=sha(body), target_body_sha256=sha(target), target_hex=target.hex(),
               target_table=table, target_lsda_hex=native.hex(), source_lsda_hex=lsda.hex(),
               assertion=dict(message=msg.decode(), source=[path.decode(), line, col],
                              target=["rayon/src/iter/collect/consumer.rs", 126, 9]),
               relocations=fields, destinations=LINKS, rebound_sha256=sha(rebound), comparison=stats)
    return rec, body


def nested_replay(record, body):
    # The older probe also executes its own two builds, checks its own
    # evidence and installs the extended release-order oracle in probe.
    replay = runpy.run_path(str(BASE / "collector-codegen" / "replay.py"))
    placed = bind(body, record["relocations"], record["destinations"])
    lsda = decode_lsda(bytes.fromhex(record["source_lsda_hex"]), 0, 0)
    candidate = replay["Object"](
        {CLEAN: replay["bodies"][CLEAN], BATCH: placed},
        {CLEAN: replay["unwind"][CLEAN], BATCH: lsda})
    native = Probe(replay["im"], replay["tables"])
    rows = []
    for args in replay["batch_cases"]():
        result = candidate.case(*args)
        require(result == native.case(*args), f"case {len(rows)} including exact pads")
        rows.append(result)
    require(rows == replay["rows"] and len(rows) == 801, "nested replay")
    print("Typed collector and #115, 801 cases with identical landing addresses",
          sha(json.dumps(rows).encode()))


def main():
    image = model.load_image(expected=TARGET)
    tables = read_tables(image)
    print(TARGET, subprocess.check_output(RUST[:2] + ["--version"], text=True).strip())
    cases = generate(image, tables)
    require(cases == (BASE / "cases.tsv").read_text(encoding="utf-8"), "original case replay")
    common = dict(target_sha256=TARGET, resume_slot=verify_resume(image),
                  source_sha256=sha((HERE / "collector.rs").read_bytes()),
                  tags_sha256=sha(tags().encode()), cases_sha256=sha(cases.encode()))
    outputs = {}
    for profile, flags in [("standard", []), ("fold", ["-Cno-vectorize-slp"])]:
        builds = []
        for _ in range(2):
            with tempfile.TemporaryDirectory(dir=ROOT / "work") as folder:
                obj = build(Path(folder), cases, flags)
            builds.append(extract(image, tables[BATCH], obj, not flags))
        require(builds[0] == builds[1], "repeat build")
        record, body = builds[0]
        stats = record["comparison"]
        print(profile, "two equal builds, 537 Rust cases each, 40/40 LSDA bytes,",
              stats["raw_equal_bytes"], "of 547 raw,", stats["equal_non_relocation_bytes"],
              "of 507 outside relocations")
        if not flags:
            record["source_hex"] = body.hex()
        else:
            other = json.loads((HERE.parent / "records.json").read_text(encoding="utf-8"))
            require(bytes.fromhex((HERE.parent / "rebuilt.hex").read_text(encoding="utf-8")) == body and
                    other["source_lsda_hex"] == record["source_lsda_hex"] and
                    other["source_body_sha256"] == sha(body), "packed expiry build")
            require([(r["offset"], r["kind"], r["destination"]) for r in other["relocations"]] ==
                    list(zip(OFFSETS, KINDS, LINKS)), "packed expiry bindings")
            nested_replay(record, body)
        name = "records.json" if flags else "standard.json"
        outputs[name] = json.dumps(dict(**common, rustc=RUST + flags, records=[record]), indent=2) + "\n"
    print("Fold rejected 507 code, 10 binding and 40 exception table mutations")
    for name, value in outputs.items():
        path = HERE / name
        if sys.argv[1:] == ["--write"]:
            path.write_text(value, encoding="utf-8")
        require(value == path.read_text(encoding="utf-8"), "stale " + name)
        print(name, sha(value.encode()))


if __name__ == "__main__":
    main()
