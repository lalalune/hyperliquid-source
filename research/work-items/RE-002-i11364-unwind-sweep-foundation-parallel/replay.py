"""RE-001 #3906 / RE-002 #11364. Bind parallel collector calls to #115 exception regions."""
import argparse
import json
from pathlib import Path
from hashlib import sha256
import re
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset()


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

MAP = HERE.with_name("RE-001-parallel-map-3c6d480")
NESTED = HERE.with_name("RE-001-parallel-nested-3c6e0e0")
shared = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-readers") / "replay.py"))
uc, require = shared["uc"], shared["require"]
resume = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-map-visitors") / "replay.py"))["resume"]
CASES = ("flag", "tree", "spot", "funding", "pair", "rank", "words", "deficit", "split")
STARTS = (0x3C6D480, 0x3C6D620, 0x3C6D7B0, 0x3C6D940, 0x3C6DAC0, 0x3C6DC40, 0x3C6DDD0, 0x3C6DF60, 0x3C6E0E0)
SIZES = (412, 389, 394, 379, 379, 389, 394, 383, 379)
TARGETS = dict(zip(STARTS, SIZES, strict=True))
NEW = {a: n for a, n in TARGETS.items() if a != 0x3C6DF60}
PANIC = 0x64DF4C0


def extract(folder, key, start):
    matches = []
    for path in sorted(folder.glob("driver.state.*.rcgu.o")):
        obj = uc.Object(path.read_bytes())
        for names, section, off, n in obj.functions():
            for name in names:
                if name.startswith("_RINvXCs") and "5stateINtB3_5L1Map" in name and "E13from_par_iterI" in name:
                    matches.append((obj, section, off, n, name))
    require(len(matches) == 1, f"{key} symbol count")
    obj, section, off, n, name = matches[0]
    code, spans = obj.body(section, off, n)
    fields = [(at-off, kind, add, obj.symbol(sym))
              for at, (kind, sym, add) in sorted(obj.relocations(section).items()) if off <= at < off+n]
    require(tuple((i, 4) for i, *_ in fields) == spans, "compiler field widths")
    frame = obj.frame(section, off)
    return dict(start=start, packet=HERE.name, case=key, symbol=name, body=code.hex(),
                relocations=[[i, k] for i, k, _, _ in fields], addends=[x[2] for x in fields],
                names=[x[3] for x in fields], record=shared["ledger"].frame_digest(frame),
                frame={k: frame[k].hex() if isinstance(frame[k], bytes) else frame[k] for k in uc.FIELDS})


def rebuild(root):
    rows = [extract(root / ("nested" if key == "split" else "map") / key, key, addr)
            for key, addr in zip(CASES, STARTS, strict=True)]
    return dict(target_sha256=uc.SHA256, rows=rows,
                plain=extract(root/"map/plain", "plain", STARTS[4]),
                bools=extract(root/"map/bools", "bools", STARTS[0]),
                flat=extract(root/"nested/flat", "flat", STARTS[-1]))


def canonical(name):
    # Compare a function name with a section reference to the same function.
    name = re.sub(r"Cs[A-Za-z0-9]+_5rayon", "_5rayon", name.removeprefix(".text."))
    return re.sub(r"\.llvm\.\d+$", "", name)


def calls(code):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    instructions = list(md.disasm_lite(code, 0))
    require(sum(n for _, n, _, _ in instructions) == len(code), "decode extent")
    return [(at, n) for at, n, op, _ in instructions if op == "call"]


def classify(code, frame):
    """Join each call to its complete LSDA interval, preserving gaps and zero pads."""
    sites = frame["sites"]
    out = []
    for pc, size in calls(code):
        hits = [(start, length, pad, action) for start, length, pad, action in sites
                if pc < start + length and start < pc + size]
        if not hits:
            out.append([pc, None, None])
            continue
        (start, length, pad, action), = hits
        require(start <= pc and pc+size <= start+length, "call crosses LSDA boundary")
        if action:
            require(frame["filters"][action] == (-1,), "unexpected action")
        out.append([pc, pad, action])
    return out


def place(row, ref, image, got, resume_pc):
    a = row["start"]
    size = TARGETS[a]
    require((a, a + size) == (ref["start"], ref["end"]), "reference extent")
    parent, pc = (0x3BF6950, 0x3BF7AB5) if a == STARTS[-1] else (ref["caller"], ref["site"])
    require(parent <= pc <= parent + image.frame(parent)["range"] - 5 and
            image.body(pc, 5) == b"\xe8" + struct.pack("<i", a - pc - 5), "caller")
    require(row["packet"] == HERE.name and canonical(row["symbol"]) == canonical(ref["symbol"]), "collector symbol")
    code = bytearray.fromhex(row["body"])
    offset = ref["source_offset"]
    prior = NESTED if a == STARTS[-1] else MAP
    require(code == (prior/"bodies.bin").read_bytes()[offset:offset+size], "compiler body")
    ins = calls(bytes(code))
    for (at, width), (i, kind), add, symbol, old, field, dest in zip(
            ins, row["relocations"], row["addends"], row["names"], ref["symbols"],
            ref["relocations"], ref["destinations"], strict=True):
        require(canonical(symbol) == canonical(old), "callee symbol")
        require(field == dict(offset=i, kind=kind, width=4, addend=add) and add == -4, "call relocation")
        prefix = b"\xff\x15" if kind == 9 else b"\xe8"
        require(kind in (4, 9) and width == len(prefix)+4 and at+width == i+4 and
                code[at:i] == prefix and code[i:i+4] == bytes(4), "call field")
        if kind == 9:
            require(image.slots.get(dest) == hex(got[dest]), "GOT destination")
        if symbol == "_Unwind_Resume":
            require(dest == resume_pc, "resume")
        struct.pack_into("<i", code, i, dest + add - (a + i))
    require(code == image.body(a, size) == bytes.fromhex(ref["raw_target"]), "placed collector")
    return classify(bytes(code), image.frame(a))


def compare(doc, image):
    previous, nested = [json.loads((d/"census.json").read_bytes()) for d in (MAP, NESTED)]
    require(doc["target_sha256"] == previous["target_sha256"] == nested["target_sha256"] == uc.SHA256, "target")
    got = {int(k): v for k, v in previous["got"].items()}
    got[0x64E9028] = 0x36E50D0
    resume_pc = resume(image)
    rows = doc["rows"]
    shared["check"](rows, image, TARGETS)
    traces = {}
    for key, row, ref in zip(CASES, rows, previous["records"]+[nested["records"][0]], strict=True):
        require(row["case"] == key, "layout")
        trace = place(row, ref, image, got, resume_pc)
        # In these collectors a negative type filter on a cleanup call
        # transfers to panic_in_cleanup, sometimes past _Unwind_Resume.
        for j, (pc, pad, action) in enumerate(trace):
            if action:
                landing = j + (2 if j == 10 else 1)
                require(action == 1 and j in (6, 8, 10) and pad == trace[landing][0] and
                        ref["destinations"][landing] == PANIC,
                        "cleanup landing pad")
        traces[key] = trace
    controls(doc, previous, nested, image)
    return traces, shared["check"]([row for row in rows if row["start"] in NEW], image, NEW)


def controls(doc, prior, nested, image):
    for key, index, expected in (("plain", 4, ["lsda"]), ("bools", 0, []), ("flat", -1, ["range", "lsda"])):
        ctrl, accepted = doc[key], doc["rows"][index]
        require(ctrl["case"] == key and ctrl["packet"] == HERE.name and ctrl["start"] == accepted["start"],
                "control identity")
        frame = shared["decode"](ctrl["frame"])
        require(shared["ledger"].frame_digest(frame) == ctrl["record"], "control frame digest")
        require(uc.differences(frame, image.frame(ctrl["start"])) == expected, "control frame")
        require(frame["range"] == len(bytes.fromhex(ctrl["body"])), "control extent")
    plain, pair = doc["plain"], doc["rows"][4]
    ref = prior["plain"]
    require(plain["body"] == ref["body"] and canonical(plain["symbol"]) == canonical(ref["symbol"]),
            "plain control")
    require([[i, k, a] for (i, k), a in zip(plain["relocations"], plain["addends"], strict=True)] == ref["fields"],
            "plain fields")
    code = bytes.fromhex(plain["body"])
    omitted = {j for i, k in plain["relocations"] for j in range(i, i+4)}
    target = image.body(STARTS[4], 379)
    diff = [i for i, x in enumerate(code) if i not in omitted and x != target[i]]
    require(diff == ref["differences"] == [323, 324, 325, 326] and
            plain["names"][7] == "_Unwind_Resume" and "panic_in_cleanup" in pair["names"][7], "plain cleanup")
    bools = doc["bools"]
    require("TbbE" in bools["symbol"] and "Ahj2_" in doc["rows"][0]["symbol"] and
            all(bools[k] == doc["rows"][0][k] for k in ("body", "relocations", "addends", "frame")), "bool layout")
    require(doc["flat"]["body"] == nested["records"][0]["flat"] and doc["flat"]["frame"]["range"] == 373,
            "flat packing")


def main():
    check_manifest()
    p = argparse.ArgumentParser()
    p.add_argument("--objects", type=Path)
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    require(not args.write or args.objects, "write requires compiler objects")
    records = HERE/"records.json"
    doc = rebuild(args.objects) if args.objects else json.loads(records.read_bytes())
    traces, ledger = compare(doc, uc.load_target())
    for path, data in ((records, json.dumps(doc, indent=2)+"\n"),
                       (HERE/"calls.json", json.dumps(traces, indent=2)+"\n"), (HERE/"results.tsv", ledger)):
        if args.write:
            path.write_bytes(data.encode())
        require(path.read_bytes() == data.encode(), path.name)
    print("Linux x86-64 node #115", uc.SHA256)
    print("Recompiled objects" if args.objects else "Saved records", "match the packet.")
    print(len(TARGETS), "exact collectors,", sum(TARGETS.values()), "bytes after placement,",
          sum(map(len, traces.values())), "call sites")
    for key, trace in traces.items():
        print(key, len(trace), "calls, cleanup transfers to panic at",
              [hex(pad) for _, pad, action in trace if action])
    print(len(NEW), "new exact unwind records covering", sum(NEW.values()), "bytes")
    print("Plain vector, two booleans and inline packing controls confirmed.")


if __name__ == "__main__":
    main()
