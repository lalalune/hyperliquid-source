"""Compare std functions and two glibc start-up stubs with unregistered complete node #115 FDEs.

TARGETS names each function and the routine its short bodies must reach in #115. The ELF reader is the one of
RE-002-i3929-serde-content-visitor-census. The comparison is tools/byte_progress.compare.

census.py                          verify stored records against the authenticated capture
census.py --write BUILD [BUILD2]   extract from build.sh output; BUILD2 must reproduce BUILD
"""
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("deps_wave_join", HERE.parent / "RE-002-node115-deps-wave-join/census.py")
join = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(join)
require, digest = join.require, join.digest
REL = HERE.relative_to(join.ROOT).as_posix()
UNITS = "cgu16/release/deps/*.o"
STD = "published/std/*.o"
LIBC = "published/libc/*.oS"
KINDS = dict([(UNITS, "rustc 1.95.0 ThinLTO build using published std"), (STD, "published rustc 1.95.0 libstd rlib object"),
              (LIBC, "Ubuntu glibc 2.39 libc_nonshared.a object")])
DROP = "_RINvNtCsgEmfK2I1SDS_4core3ptr13drop_in_placeINtNtB4_6"
FMT = "NtNtCsgEmfK2I1SDS_4core3fmt"
# start, object files, symbol prefix, label, dependency, None or (relocation index, reached address or imported symbol)
TARGETS = dict((row[0], row[1:]) for row in [
    (0x162AED0, UNITS, "_ZN4core3ops8function6FnOnce9call_once17h",
     "std thread_local accessor of a lazily built value", "rust-std", None),
    (0x5C72E30, STD, DROP + "option6OptionNtNtCsjrHSEGnQ3l9_3std7process10ChildStdinE",
     "drop of Option<ChildStdin>", "rust-std", (0, "close")),
    (0x5C731E0, STD, DROP + "result6ResultjNtNtNtCsjrHSEGnQ3l9_3std2io5error5ErrorEEB",
     "drop of Result<usize, io::Error>", "rust-std", (0, 0x5C74B90)),
    (0x5C81A80, UNITS, "_RNCNvNtNtNtCsjrHSEGnQ3l9_3std3sys3env4unix6setenv0B9_",
     "std::sys::env::unix::setenv closure", "rust-std", None),
    (0x5C9FAA0, UNITS, "_RNvNtNtNtCsjrHSEGnQ3l9_3std3sys3env4unix6setenv",
     "std::sys::env::unix::setenv", "rust-std", None),
    (0x5CA6250, UNITS, "_RNvXs1f_NtCsjrHSEGnQ3l9_3std7processNtB6_10ExitStatus" + FMT,
     "<std::process::ExitStatus as Debug>::fmt", "rust-std", None),
    (0x5CA6880, UNITS, "_RNvXs1g_NtCsgEmfK2I1SDS_4core3fmtRNtNtNtNtNtCsjrHSEGnQ3l9_3std3sys7process4unix4unix10ExitStatus",
     "<&std::sys::process::unix::ExitStatus as Debug>::fmt", "rust-std", None),
    (0x63F09D0, LIBC, "atexit", "glibc libc_nonshared.a", "native-libraries", (1, "__cxa_atexit")),
    (0x63F09F0, LIBC, "pthread_atfork", "glibc libc_nonshared.a", "native-libraries", (1, "__register_atfork")),
])


def imports(data):
    """Dynamic relocation slots: address -> imported symbol name."""
    offset, = struct.unpack_from("<Q", data, 0x28)
    count, = struct.unpack_from("<H", data, 0x3C)
    heads = [struct.unpack_from("<IIQQQQIIQQ", data, offset + 64 * i) for i in range(count)]
    slots = dict()
    for _, kind, _, _, start, size, link, *_ in heads:
        if kind != 4 or not link:
            continue
        table, strings = heads[link][4], heads[heads[link][6]][4]
        for at, info, _ in struct.iter_unpack("<QQq", data[start:start + size]):
            if info >> 32:
                name = strings + struct.unpack_from("<I", data, table + 24 * (info >> 32))[0]
                slots[at] = data[name:data.index(bytes(1), name)].decode()
    return slots


def reached(data, shift, slots, row, index):
    """Where a relocation field leads: the symbol behind a GOT slot or a PLT stub, or a plain address."""
    def signed(at):
        return int.from_bytes(data[at + shift:at + shift + 4], "little", signed=True)
    f = row["relocations"][index]
    at = row["start"] + f["offset"]
    va = at - f["addend"] + signed(at)
    if va in slots:
        return slots[va]
    skip = 4 if data[va + shift:va + shift + 4] == bytes.fromhex("f30f1efa") else 0  # endbr64
    if data[va + skip + shift:va + skip + shift + 2] == bytes.fromhex("ff25"):  # PLT stub: jmp *slot(%rip)
        return slots.get(va + skip + 6 + signed(va + skip + 2), va)
    return va


def extract(build):
    data, _, _, frames, shift = join.image()
    parsed = dict((g, [f for p in sorted(Path(build).glob(g)) if p.read_bytes()[1:4] == b"ELF"
                       for f in join.helper["object_functions_xindex"](p.read_bytes())]) for g in KINDS)
    blob, records = bytearray(), []
    for start, (group, prefix, *_) in sorted(TARGETS.items()):
        end = frames[start]
        target = data[start + shift:end + shift]
        found = []
        for names, body, rels in parsed[group]:
            name = min((n for n in names if n.startswith(prefix)), default=None)
            if name and len(body) == end - start:
                try:
                    res = join.compare(bytes(body), target, join.fields(rels))
                except ValueError:
                    continue
                if res["relocation_qualified"]:
                    found.append((name, bytes(body), tuple(rels), res["raw_equal_bytes"]))
        require(found, "no match for " + hex(start))
        name, body, rels, equal = min(found)
        records.append(dict(
            id=f"node115-std-env-process-{start:x}", start=start, end=end, symbol=name, source_offset=len(blob),
            source_body_sha256=digest(body), target_body_sha256=digest(target), raw_equal_bytes=equal,
            relocations=join.fields(rels)))
        blob += body
    return bytes(blob), dict(target_sha256=join.NODE, bodies_sha256=digest(bytes(blob)), totals=totals(records), records=records)


def totals(records):
    return dict(fdes=len(records), bytes=sum(r["end"] - r["start"] for r in records),
                raw_equal_bytes=sum(r["raw_equal_bytes"] for r in records))


def verify(doc, blob):
    data, _, _, frames, shift = join.image()
    slots = imports(data)
    require(doc["target_sha256"] == join.NODE and digest(blob) == doc["bodies_sha256"], "stored digests")
    require([r["start"] for r in doc["records"]] == sorted(TARGETS), "target list")
    for r in doc["records"]:
        a, b = r["start"], r["end"]
        _, prefix, _, _, check = TARGETS[a]
        body, target = blob[r["source_offset"]:r["source_offset"] + b - a], data[a + shift:b + shift]
        require(frames.get(a) == b and r["symbol"].startswith(prefix), "complete FDE and symbol")
        require(digest(body) == r["source_body_sha256"] and digest(target) == r["target_body_sha256"], "body digest")
        require(all(body[f["offset"]:f["offset"] + 4] == bytes(4) for f in r["relocations"]), "relocation fields")
        res = join.compare(body, target, r["relocations"])
        require(res["relocation_qualified"] and res["raw_equal_bytes"] == r["raw_equal_bytes"], "comparison")
        require(check is None or reached(data, shift, slots, r, check[0]) == check[1], "callee identity")
    require(doc["totals"] == totals(doc["records"]), "totals")
    return doc["totals"]


def windows(doc):
    rows = []
    for i, r in enumerate(doc["records"]):
        group, _, label, dependency, _ = TARGETS[r["start"]]
        rows.append(dict(
            id=r["id"], label=label + " " + r["symbol"], component="foundation", dependency=dependency,
            target="node115", start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
            source=dict(path=f"{REL}/bodies.bin", encoding="binary", offset=r["source_offset"], length=r["end"] - r["start"],
                        body_sha256=r["source_body_sha256"]),
            source_kind=KINDS[group], boundary_basis="Complete .eh_frame .text FDE and complete compiler function",
            evidence=f"{REL}/census.json",
            relocations=dict(path=f"{REL}/census.json", pointer=["records", i, "relocations"])))
    return rows


def main(argv):
    if argv[:1] == ["--write"]:
        results = [extract(b) for b in argv[1:]]
        require(all(r == results[0] for r in results), "builds differ")
        (HERE / "bodies.bin").write_bytes(results[0][0])
        (HERE / "census.json").write_text(json.dumps(results[0][1], separators=(",", ":"), sort_keys=True) + "\n")
        print(len(results), "identical builds")
    doc = json.loads((HERE / "census.json").read_bytes())
    print("verified", json.dumps(verify(doc, (HERE / "bodies.bin").read_bytes()), sort_keys=True))


if __name__ == "__main__":
    main(sys.argv[1:])
