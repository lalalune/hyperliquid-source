"""RE-001 #3906. Critical-message state, control flow and typed map helpers on node #115."""
import argparse
from collections import Counter
from hashlib import sha256
import itertools
import json
import lzma
from pathlib import Path
import runpy
import struct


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
lib = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-smallmap")/"replay.py"))
uc, require, shared = (lib[k] for k in ("uc", "require", "shared"))
CALLER, HANDLER = 0x1544990, 0x1509B70
ALL, SELECTED, REPEATS = 0x1554750, 0x1554DC0, 0x15550F0
# Length, byte offsets of the two GOT references, reserve slot and reserve destination.
MAPS = {ALL: (823, 397, 811, 0x64E1128, 0x155ABB0),
        SELECTED: (807, 378, 795, 0x64E1138, 0x1556CB0),
        REPEATS: (844, 395, 832, 0x64E1140, 0x155B160)}
SIZES = {a: row[0] for a, row in MAPS.items()}
NEGATIVE = ("15CriticalHandler6handle", "11RepeatState18record_with_ignore", "14RepeatThrottle18record_with_ignore")


def functions(root, pattern):
    result = {}
    for path in sorted(root.glob(pattern)):
        obj = uc.Object(path.read_bytes())
        for names, sec, off, n in obj.functions():
            for sym in names:
                result.setdefault(sym, []).append((obj, sec, off, n, sym, names))
    return result


def rebuild(root):
    entries = functions(root, "client.typed.*rcgu.o")

    def targets(symbol):
        (obj, sec, off, n, *_), = entries[symbol]
        return [obj.symbol(j) for p, (_, j, _) in sorted(obj.relocations(sec).items()) if off <= p < off+n]

    # Bind each value type through the source-ordered pointers and the
    # corresponding std wrapper before measuring the hashbrown method.
    roots = targets("retain")
    require(len(roots) == 6, "typed root")
    rows = []
    for a, index, reserve_index in ((ALL, 3, 5), (SELECTED, 2, 4), (REPEATS, 0, 1)):
        outer = roots[index]
        inner, = targets(outer)
        require("5entry17" in outer and "11rustc_entry17" in inner, "entry wrapper")
        row = lib["record"](a, "typed", entries[inner])
        reserve = roots[reserve_index]
        rehash, = targets(reserve)
        require("11try_reserve17" in reserve and row["names"][1] == rehash, "typed reserve")
        rows.append({**row, "packet": HERE.name, "outer": lib["label"](outer),
                     "reserve": lib["label"](reserve), "rehash": rehash})
    probe = functions(root, "decision.decision.*rcgu.o")
    negative = {}
    for name in NEGATIVE:
        sym, = [s for s in probe if name+"17" in s]
        (obj, sec, off, n, *_), = probe[sym]
        raw, fields = obj.body(sec, off, n)
        negative[name] = dict(symbol=sym, body=raw.hex(), fields=list(map(list, fields)))
    return dict(target_sha256=uc.SHA256, rows=rows, negative=negative)


def maps(image, doc):
    require(doc["target_sha256"] == uc.SHA256, "node digest")
    shared["check"](doc["rows"], image, SIZES)
    section = image.secs[".rela.dyn"]
    start = section["offset"]
    rels = struct.iter_unpack("<QQq", image.data[start:start+section["size"]])
    (info, addend), = [(info, add) for p, info, add in rels if p == 0x64DF9F8]
    dynsym = list(image._symtab(".dynsym", ".dynstr"))
    require((info & 0xffffffff, addend, dynsym[info >> 32][0]) == (6, 0, "bcmp"), "byte comparison")
    placed = {}
    for row in doc["rows"]:
        a = row["start"]
        n, p, q, slot, reserve = MAPS[a]
        require("5entry17" in row["outer"] and "11rustc_entry17" in row["symbol"], "entry types")
        require(row["relocations"] == [[p, 9], [q, 9]] and row["addends"] == [-4, -4] and
                row["names"] == ["bcmp", row["rehash"]] and "reserve_rehash" in row["rehash"] and
                "11try_reserve17" in row["reserve"], "map operands")
        raw = bytearray.fromhex(row["body"])
        require(image.slots[slot] == hex(reserve) and reserve in image.fdes, "reserve target")
        for off, dest in ((p, 0x64DF9F8), (q, slot)):
            struct.pack_into("<i", raw, off, dest-a-off-4)
        require(raw == image.body(a, n), "placed entry")
        placed[hex(a)] = sha256(raw).hexdigest()
    require(set(doc["negative"]) == set(NEGATIVE), "negative definitions")
    for name, record in doc["negative"].items():
        require(name in record["symbol"] and len(bytes.fromhex(record["body"])) < image.frame(HANDLER)["range"],
                "separate Rust bodies")
    return placed


def observations(image):
    md = lib["decoder"]()
    ins, bodies = {}, {}
    for a, n in [(CALLER, 354), (HANDLER, 4485)]:
        raw = image.body(a, n)
        ops = list(md.disasm(raw, a))
        require(image.frame(a)["range"] == n == sum(i.size for i in ops), "full caller or handler")
        bodies[hex(a)] = [n, len(ops), sha256(raw).hexdigest()]
        ins.update((i.address, i) for i in ops)
    log = {}

    def check(pc, op, arg):
        i = ins[pc]
        require((i.mnemonic, i.op_str) == (op, arg), f"instruction {pc:#x}")
        log[hex(pc)] = [i.bytes.hex(), op, arg]

    def rip(pc, op, address, binding=None):
        i = ins[pc]
        require(i.mnemonic == op and "[rip" in i.op_str and i.address+i.size+i.disp == address, f"RIP {pc:#x}")
        if binding is not None:
            require(image.slots[address] == hex(binding), f"binding {pc:#x}")
        log[hex(pc)] = [i.bytes.hex(), op, hex(address), hex(binding) if binding else None]

    def literal(address, expected):
        pos = image._offset(".rodata", address)
        require(image.data[pos:pos+len(expected)] == expected, f"data {address:#x}")

    for line in (HERE/"instructions.txt").read_text().splitlines():
        pc, op, arg = line.split(" ", 2)
        check(int(pc, 16), op, arg)
    rip(0x1509D7D, "call", 0x64E0008, 0x154CE40)
    rip(0x1509D94, "call", 0x64E0008, 0x154CE40)
    rip(0x1509E17, "lea", 0x4399BA)
    rip(0x1509E67, "mov", 0x64E0998, 0x156D7F0)
    rip(0x1509E7D, "lea", 0x431560)
    rip(0x1509F76, "call", 0x64E0AF8, 0x1507F10)
    rip(0x150A1C6, "mov", 0x64E0918, 0x64F06C0)
    rip(0x150AA4E, "call", 0x64DF9F0, 0x5C87D50)
    rip(0x150A4F8, "lea", 0x440E4F)
    rip(0x150A6B9, "lea", 0x44D458)
    for pc in (0x150A577, 0x150A767):
        rip(pc, "call", 0x64E0AE8, 0x5C9B830)
    rip(0x150A75B, "lea", 0x4399C8)
    rip(0x150AC05, "movq", 0x4593D0)
    rip(0x150AC10, "call", 0x64E0B28, 0x1564220)
    rip(0x150AC1C, "call", 0x64E0B30, 0x15D6070)
    literal(0x4399BA, b"\xc0\x06label=\xc0\x02: \xc0\x00")
    literal(0x431560, b"\xc0\xc0\x01 \xc0\x00")
    literal(0x440E4F, b"\x1eAlerting if slack configured: \xc0\x01 \xc0\x00")
    literal(0x44D458, b"\xc0\x28 (not alerting because alerted recently)\x00")
    literal(0x4399C8, b"\xc0\x0b ERROR >>> \xc0\x04 @@ \xc0\x17 @@ [n_logs_swallowed: \xc0\x03]\n\n\x00")
    literal(0x4593D0, struct.pack("<d", 5.0))
    mask = ins[0x150A1E5].operands[1].imm
    limit = ins[0x150A1DC].operands[1].imm
    require(limit == ins[0x150AA5D].operands[1].imm, "Once bounds")
    tags = [tag for tag in range(256) if tag <= limit and (1 << tag) & mask]
    return dict(bodies=bodies, instructions=dict(sorted(log.items())), tags=tags)


def check_trace(trace, observed):
    """Project the checked admission, accounting and output branches for the probe inputs."""
    lines = trace.splitlines(keepends=True)
    cases = itertools.product(range(256), range(8), range(4), range(5))
    counts = Counter()
    for raw, (tag, bits, phase, mode) in zip(lines, cases, strict=True):
        first, second, ignored = (bool(bits & flag) for flag in (1, 2, 4))
        # Zero to three same-key warmups. The last probe advances by 1001 ms
        # only after three warmups, draining the single swallowed message.
        count = (1, 2, 2, 3)[phase]
        result, events = "-", ""
        selected = 0
        if phase != 2:
            events = "m"
            if first and not ignored:
                events += "c"
                selected = int(tag in observed["tags"])
            if not ignored:
                if phase:
                    events += "d0" if phase == 1 else "d1"
                elif mode == 1:
                    result = "C5"
                elif mode >= 2:
                    events += "pr"
                    if mode == 2:
                        result = "+B" if first or second else "+A"
                    elif mode == 4:
                        result = "+"
        expected = (f"{tag} {bits} {phase} {mode} {events} {result} "
                    f"{count if first else 0} {0 if first else count} {count} "
                    f"{int(phase != 2 and ignored)} {selected}\n")
        require(raw == expected.encode(), f"trace {tag} {bits} {phase} {mode}")
        counts[result] += 1
        counts["selected"] += selected
        counts["skipped"] += not events
    return dict(lines=len(lines), counts=dict(counts), sha256=sha256(trace).hexdigest())


def compare(doc, image, trace):
    flow = observations(image)
    return dict(target_sha256=uc.SHA256, flow=flow, placed=maps(image, doc),
                probe=check_trace(trace, flow))


def main():
    check_manifest()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    records = HERE/"records.json"
    log = HERE/"observed.json"
    saved = HERE/"trace.txt.xz"
    if args.write and not args.objects:
        parser.error("--write requires --objects")
    if args.objects:
        doc = rebuild(args.objects)
        trace = (args.objects/"trace.txt").read_bytes()
    else:
        doc = json.loads(records.read_bytes())
        trace = lzma.decompress(saved.read_bytes())
    observed = compare(doc, uc.load_target(), trace)
    if args.write:
        for path, data in ((records, doc), (log, observed)):
            path.write_text(json.dumps(data, indent=2)+"\n")
        saved.write_bytes(lzma.compress(trace))
    else:
        require(doc == json.loads(records.read_bytes()), "object records")
        require(observed == json.loads(log.read_bytes()), "static and probe observations")
        require(trace == lzma.decompress(saved.read_bytes()), "raw trace")
    print("node #115", uc.SHA256)
    print("typed entry matches", len(observed["placed"]), "bytes", sum(SIZES.values()))
    print("handler remains unmatched", {k: len(v["body"])//2 for k, v in doc["negative"].items()})
    print("probe", observed["probe"])


if __name__ == "__main__":
    main()
