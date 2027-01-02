"""RE-002 #3929. Check HttpConnector, its TCP child and the Timer reference chain in one link."""
import argparse
from io import BytesIO
import json
from pathlib import Path
import runpy
import struct
import tomllib
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / "RE-002-node115-hashbrown-hyper-resolver-tcp"
p = SimpleNamespace(**runpy.run_path(str(PRIOR / "rebuild.py")))
r, digest, require = p.r, p.digest, p.require
TIMER = (0x15ACD10, 0x174EDB0, 0x2ABC7E0)
HANDLE = (0x15AC360, 0x174E7B0, 0x2AB7550)
LOCK = "380a4844f0aced727933c09a43175d055a41089545d44cc576945abb6bfa649a"


def check_build(build):
    h = build / "harness"
    original = (p.P01 / "Cargo.lock").read_bytes()
    lock = (h / "Cargo.lock").read_bytes()
    require(digest(original) == p.PINS[p.P01 / "Cargo.lock"] and digest(lock) == LOCK, "pinned lock")
    text = (p.P01 / "Cargo.toml").read_bytes() + b"\n[profile.release.package.hl_hf_probe]\ncodegen-units = 12\n"
    require((h / "Cargo.toml").read_bytes() == text, "probe profile")
    for path in ("src/lib.rs", "src/main.rs"):
        require(digest((h / path).read_bytes()) == p.PINS[p.P01 / path], path)
    require(digest((h / "hyper-fork/src/client/connect/http.rs").read_bytes()) ==
            "1b5a71db4cb6c82854b098248eb1bbc70753edff4e51b7d3f6d02e476a4375b7", "connector source")

    def split(raw):
        doc = tomllib.loads(raw.decode())
        package, = [s for s in doc["package"] if s["name"] == "signal-hook-registry"]
        doc["package"].remove(package)
        return doc, package

    old, a = split(original)
    new, b = split(lock)
    require(old == new and a["version"] == "1.4.8" and b["version"] == "1.4.2"
            and a["dependencies"] == ["errno", "libc"] and b["dependencies"] == ["libc"], "lock delta")
    return [a, b]


def edge(unit, va, offset, code, got):
    f, = [e for e in unit[1] if e["offset"] == offset]
    ref = va + offset + 4 + struct.unpack_from("<i", code(va), offset)[0]
    dest = got[ref] if f["kind"] == 9 else ref
    require(f["kind"] in (4, 9) and f["addend"] == -4 and unit[0][offset:offset+4] == bytes(4), "field")
    return dict(offset=offset, kind=f["kind"], addend=-4, address=hex(ref), destination=hex(dest),
                symbol=r.stable(f["symbol"])), dest, f["symbol"]


def helper(units, symbol, caller, address, code):
    choices = [u for u in units[symbol] if u[2] == caller[2]] or units[symbol]
    require(len({(u[0], tuple((f["offset"], f["kind"]) for f in u[1])) for u in choices}) == 1, "callee")
    unit = choices[0]
    result = compare_unit(unit, code(address))
    return unit, dict(compiler_sha256=digest(unit[0]), target_sha256=digest(code(address)), comparison=result)


def compare_unit(unit, native):
    data, fields, *_ = unit
    result = p.compare(data, native, fields)
    require(result["relocation_qualified"], "callee differs outside compiler fields")
    return result


def prove(units, name, image, sizes, code):
    elf = ELFFile(BytesIO(image))
    got = {a: b for a, kind, b in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if kind == 8}
    chain = p.analyze(units, image, sizes, code, name)
    require(chain["edges"] == dict(callee=81, allocator=18, unwind=6, table=3), "immediate callees")
    prior = (PRIOR / "records.json").read_bytes()
    require(digest(prior) == "489651f4f40d5f07a081d4ce526fe46a18c31d17cca1edc6674d53181a5092a8", "reference")
    old = json.loads(prior)
    require(old["target_sha256"] == r.TARGET and old["edges"]["timer_extent"] == 6, "baseline")
    changes = []
    for initial, current in zip(old["functions"], chain["functions"], strict=True):
        keep = ("start", "source_sha256", "target_sha256", "comparison")
        require(all(initial[k] == current[k] for k in keep), "parent change")
        for before, after in zip(initial["edges"], current["edges"], strict=True):
            if before != after:
                require(before["role"] == "timer_extent" and before["compiler_bytes"] == 210
                        and after["compiler_bytes"] == 136 and after["role"] == "callee"
                        and before["destination"] == after["destination"], (before, after))
                changes.append(dict(caller=initial["start"], before=before, after=after))
    require(len(changes) == 6, "only the six Timer calls change")
    parent, = [s for s in units if r.PARENT in s and len(s) < 260]
    root, = units[parent]
    child, = [f["symbol"] for f in root[1] if f["offset"] == 111]
    tcp, = [u for u in units[child] if u[2] == root[2]]
    emitted = {}
    timers = []
    for a, timer, handle in zip(r.TCP, TIMER, HANDLE, strict=True):
        first, second = [edge(tcp, a, n, code, got) for n in (216, 436)]
        require(first[1:] == second[1:] and first[1] == timer and p.TIMER in first[2], "Timer references")
        unit, info = helper(units, first[2], tcp, timer, code)
        data, fields, *_ = unit
        require(len(data) == 136 and info["comparison"]["raw_equal_bytes"] == 112, "Timer extent")
        require(emitted.setdefault("timer", data) == data, "Timer copy")
        links = []
        for f, predicted in zip(fields, (0x5CEAFD0, 0x5CE8DA0, 0x5CE86D0, handle, 0x63F0A50, 0x1680CAB), strict=True):
            row, dest, sym = edge(unit, timer, f["offset"], code, got)
            require(dest == predicted, "Timer edge")
            if dest == 0x63F0A50:
                require(sym == "_Unwind_Resume", "unwind binding")
            else:
                target, record = helper(units, sym, unit, dest, code)
                row.update(record)
                if dest in (0x5CEAFD0, handle):
                    key = "timer_entry" if dest == 0x5CEAFD0 else "handle"
                    require(emitted.setdefault(key, target[0]) == target[0], "same compiler code")
            links.append(row)
        require("TimerEntry" in links[0]["symbol"] and "scheduler..Handle" in links[3]["symbol"], "roles")
        for f, n in zip((38, 55), (75, 204)):
            require(edge(unit, timer, f, code, got)[1:] == edge(tcp, a, n, code, got)[1:], "same Arc")
        mask = {k for f in fields for k in range(f["offset"], f["offset"] + 4)}
        for i in set(range(len(data))) - mask:
            require(not p.compare(p.flip(data, i), code(timer), fields)["relocation_qualified"], "flip")
        for i in range(len(fields)):
            require(not p.compare(data, code(timer), fields[:i] + fields[i+1:])["relocation_qualified"], "omission")
        timers.append(dict(address=hex(timer), edges=links, **info))
    require([len(b) for b in emitted.values()] == [136, 468, 43], "compiler extents")
    print(name, "6 Timer edges qualified, 3 x 112/136, rejected 336 flips and 18 omissions")
    return b"".join(emitted.values()), dict(updated=changes, timers=timers, immediate=chain["edges"])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    build = args.build.resolve()
    versions = check_build(build)
    image = (r.ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == r.TARGET, "node identity")
    text = ELFFile(BytesIO(image)).get_section_by_name(".text")
    bias = text["sh_addr"] - text["sh_offset"]
    _, frames, _ = r.fde_extents(image)
    sizes = {f["start"]: f["end"] - f["start"] for f in frames if f["section"] == ".text"}

    def code(a):
        return image[a-bias:a-bias+sizes[a]]

    # Include the smaller scheduler Handle in the packet-local extractor.
    p.objects.__globals__["LIMITS"] = (*p.LIMITS, 43)
    deps = build / "target/release/deps"
    linked = deps.parent / "hl_hf_probe"
    link_sha = digest(linked.read_bytes())
    executable, = [v for v in sorted(deps.glob("hl_hf_probe-????????????????")) if digest(v.read_bytes()) == link_sha]
    baseline = p.objects(deps, executable.name + ".")
    raw, report = prove(baseline, "P01", image, sizes, code)
    with TemporaryDirectory() as tmp:
        dest = Path(tmp) / "objects"
        p.compile_connector(deps, dest)
        verify = prove(p.objects(dest, "result_probe"), "connector", image, sizes, code)
    require(verify == (raw, report), "two probe results")
    report.update(target_sha256=r.TARGET, lock_sha256=LOCK, signal_hook_registry=versions, bindings=r.bindings(image))
    encoded = json.dumps(report, indent=2, sort_keys=True).encode() + b"\n"
    for title, data in (("bodies.bin", raw), ("records.json", encoded)):
        path = HERE / title
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, title + " drift")
        print(digest(data), title)


if __name__ == "__main__":
    main()
