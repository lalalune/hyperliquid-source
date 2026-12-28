"""RE-001 #3906. Static Linux #115 watch loop, age thresholds and restart cleanup."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy


MANIFEST_EXTERNAL = frozenset(set())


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
    from hashlib import sha256
    here = Path(__file__).resolve().parent
    entries = manifest_entries((here / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(here).as_posix() for p in here.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((here / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

HERE = Path(__file__).resolve().parent
ORIGINAL = HERE.with_name("RE-001-i3906-foundation-client-monitor")
prior = runpy.run_path(str(ORIGINAL / "replay.py"))
uc, require, MONITOR = (prior[k] for k in ("uc", "require", "MONITOR"))
MODES = ("borrow", "destructure", "scaled")
SPANS = [
    (0x1566866, 0x1566954), (0x1566B53, 0x1566B58), (0x1566D10, 0x1566E24),
    (0x1566F00, 0x1566F2E), (0x1566FA3, 0x1566FC0), (0x1567032, 0x15670F0),
    (0x1567676, 0x156768C), (0x15676C4, 0x15676D1), (0x156774B, 0x15677A8),
]


def cleanup(sites, pc):
    rows = [(pad, action) for begin, n, pad, action in sites if begin <= pc < begin + n]
    require(len(rows) == 1 and rows[0][0] and rows[0][1] == 0, "cleanup coverage")
    return rows[0][0]


def observe(image):
    # Also check the parent packet's clock, caller, age, start and delay observations.
    require(prior["observe"](image) == (ORIGINAL / "target.tsv").read_text(), "dispatch")
    frame = image.frame(MONITOR)
    body = image.body(MONITOR, frame["range"])
    ins = {i.address: i for i in prior["decode"](body, MONITOR)}
    for pc, expected in {
        0x15668E4: "lea r12, [rax + 0x28]", 0x1566905: "je 0x1566f17",
        0x156691F: "movsd xmm0, qword ptr [r12 - 8]",
        0x1566D18: "jne 0x1566dc4", 0x1566D2F: "cmove rcx, rdx",
        0x1566D33: "cmovne rcx, rax", 0x1566D40: "cmovae rcx, rax",
        0x1566D52: "mulsd xmm2, xmm1", 0x1566D68: "js 0x1566d70",
        0x1566D73: "movabs rdx, 0x7fffffffffffffff", 0x1566D80: "movabs rdx, 0xfff0000000000000",
        0x1566D8D: "shr rdx, 0x35", 0x1566D91: "cmp edx, 0x3ff",
        0x1566D97: "jb 0x1566d9d", 0x1566D9D: "dec rax",
        0x1566DA6: "movabs rdx, 0xfffffffffffff", 0x1566DB3: "jb 0x1566db9",
        0x1566DBC: "je 0x1566dc4", 0x1566E24: "jmp 0x15668ed",
        0x1566FBB: "jmp 0x1567041", 0x1567049: "je 0x1567058",
        0x156708C: "add r12, 0x28", 0x15670A5: "call r14",
        0x15670F0: "jne 0x156608f", 0x1567676: "jmp 0x156774b",
        0x1567685: "call qword ptr [rax]", 0x1567687: "jmp 0x156774e",
        0x15676D1: "jmp 0x156774e", 0x156776A: "call 0x153e360", 0x15677A0: "call 0x1538160",
    }.items():
        require(pc in ins and f"{ins[pc].mnemonic} {ins[pc].op_str}" == expected, hex(pc))
    for pc in (0x1566E1E, 0x1567052, 0x1567076, 0x15670CF, 0x156775F):
        require(prior["rip"](ins[pc]) == 0x64DF4A0 and image.slots[0x64DF4A0] == "0x635de30",
                "release slot")
    landings = {}
    for pc, pad in [(0x1566881, 0x15676C4), (0x1566DE0, 0x15676C9), (0x1566F0A, 0x15676C4),
                    (0x1566FAD, 0x156767B), (0x1566FB9, 0x1567676), (0x156703C, 0x1567676)]:
        require(MONITOR + cleanup(frame["sites"], pc - MONITOR) == pad, "landing pad")
        landings[hex(pc)] = hex(pad)
    lines = ["pc\tbytes\tinstruction"]
    for start, end in SPANS:
        require(start in ins and end in ins, "instruction boundary")
        for pc, i in ins.items():
            if start <= pc <= end:
                lines.append(f"{pc:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}".rstrip())
    return "\n".join(lines) + "\n", dict(body_sha256=sha256(body).hexdigest(), landings=landings)


def compare(image, rows):
    row = rows["monitor"]
    raw = bytes.fromhex(row["raw"])
    require(sha256(raw).hexdigest() == row["digest"], "probe digest")
    fields = tuple((p, 4) for p in row["fields"])
    masked = {p + k for p, n in fields for k in range(n)}
    require(len(masked) == 4 * len(fields) and 0 <= min(masked) and max(masked) < len(raw),
            "relocation bounds")
    frame = prior["lib"]["decode"](row["frame"])
    require(frame["range"] == len(raw), "probe extent")
    target = image.frame(MONITOR)
    code = image.body(MONITOR, target["range"])
    diff = uc.differences(frame, target)
    first = next(i for i, (x, y) in enumerate(zip(raw, code)) if x != y and i not in masked)
    require(not uc.same_code(raw, fields, code) and "lsda" in diff, "negative control")
    sites = uc.parse_lsda(frame["lsda"], 0, len(frame["lsda"]), lambda *_: None)["sites"]
    calls = prior["check_calls"](row, rows["start"]["symbol"], False)
    pads = {str(reason): hex(cleanup(sites, int(pc, 16))) for pc, reason in calls}
    require(pads["2"] != pads["1"], "separate error cleanup")
    return dict(size=len(raw), fields=len(fields), first_difference=hex(first), unwind_diff=diff,
                calls=calls, cleanup_by_reason=pads)


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.write and not args.objects:
        parser.error("regeneration requires fresh compiler objects")
    image = uc.load_target()
    instructions, report = observe(image)
    if args.objects:
        records = {"target_sha256": uc.SHA256}
        for mode in MODES:
            records[mode] = prior["collect"](args.objects / mode / "x86_64-unknown-linux-gnu/release/deps")
        # Compare the in-memory type tuples with their archived JSON representation.
        records = json.loads(json.dumps(records))
    else:
        records = json.loads((HERE / "records.json").read_text())
    require(records["target_sha256"] == uc.SHA256, "node digest")
    control = json.loads((ORIGINAL / "records.json").read_text())
    prior["compare"](image, control)
    for mode in MODES:
        require(records[mode]["start"] == control["bound"]["start"], "start control")
        report[mode] = compare(image, records[mode])
    for name, content in [("target.tsv", instructions), ("records.json", json.dumps(records, sort_keys=True) + "\n"),
                          ("comparison.json", json.dumps(report, indent=2, sort_keys=True) + "\n")]:
        if args.write:
            (HERE / name).write_text(content)
        else:
            require((HERE / name).read_text() == content, name)
    print(uc.SHA256, prior["capstone"].__version__, len(instructions.splitlines()) - 1, "instructions")
    for mode in MODES:
        print(mode, report[mode])


if __name__ == "__main__":
    main()
