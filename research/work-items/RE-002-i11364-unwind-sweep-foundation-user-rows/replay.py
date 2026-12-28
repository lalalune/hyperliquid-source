"""RE-001 #3906 / RE-002 #11364. Identify market-specific user maps on node #115."""
import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset(frozenset())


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
PRIOR = HERE.with_name("RE-001-node115-l1map-hinted-user-rows")
lib = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-smallmap")/"replay.py"))
uc, shared, require = (lib[k] for k in ("uc", "shared", "require"))
resume = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-map-visitors")/"replay.py"))["resume"]
SPOT, PERP = 0x5970100, 0x597DBA0
MARKETS = {SPOT: "Spot", PERP: "Perp"}
SIZES = {a: 1471 for a in MARKETS}
MODELS = {"both": None, "v3": PERP, "v4": SPOT}
# Book, byte visitor, dispatch, sequence, tuple, state wrapper, state decoder,
# conversion, constructor, then destructors for row, value and vector.
PATHS = {
    SPOT: (0x4AD3210, 0x47FFE40, 0x48E7150, 0x59BEB30, 0x4B17350, 0x5918400,
           0x4A20980, 0x58C25F0, 0x4DBBA70, 0x5B0B170, 0x5957DF0, 0x59494A0),
    PERP: (0x49C4280, 0x4800900, 0x4944230, 0x59948C0, 0x4AB2F30, 0x5918260,
           0x4C02160, 0x58C2440, 0x4DB3300, 0x5B0B0A0, 0x5957D20, 0x59493F0),
}
LENGTHS = (13934, None, 2073, 1050, 3667, 84, 7583, 431, 539, 204, 202, 172)
DIFFS = [0x4E4, 0x4E5, *range(0x4E7, 0x4EE)]


def rebuild(root):
    rows = []
    for model in MODELS:
        funcs, strings = defaultdict(list), defaultdict(set)
        for path in sorted((root/model).glob("*.user_rows.*.rcgu.o")):
            obj = uc.Object(path.read_bytes())
            for j, (_, _, sec, pos, size) in enumerate(obj.syms):
                if 0 < sec < len(obj.sh) and size == 4 and "anon." in obj.symbol(j):
                    strings[obj.symbol(j)].add(obj.section(sec)[pos:pos+size])
            for names, sec, pos, size in obj.functions():
                for name in names:
                    funcs[name].append((obj, sec, pos, size, name, names))
        for name, hits in sorted(funcs.items()):
            if "state_map_b..read" not in name or "9visit_map" not in name or hits[0][3] != 1471:
                continue
            (obj, sec, pos, *_), = hits
            bindings = {p-pos: (obj.symbol(j), obj.syms[j])
                        for p, (_, j, _) in obj.relocations(sec).items() if pos <= p < pos+1471}
            a, = [a for a, market in MARKETS.items() if market+"Market" in bindings[0x559][0]]
            row = lib["record"](a, model, hits)
            row["packet"] = HERE.name
            require(strings[bindings[0x13E][0]] == {b"User"}, "key literal")
            _, _, s, off, _ = bindings[0x53A][1]
            require(obj.section(s)[off:off+13] == b"duplicate key", "diagnostic")
            # Bind before stripping LLVM-private suffixes. Several internal
            # functions with the same stem have very different machine code.
            sizes = {}
            for p in (0x180, 0x19E, 0x39C, 0x4FE, 0x559, 0x56E, 0x58D):
                symbol = bindings[p][0]
                callee, = funcs[symbol]
                sizes[hex(p)] = callee[3]
            row["callee_bytes"] = sizes
            rows.append(row)
    return dict(target_sha256=uc.SHA256, rows=sorted(rows, key=lambda x: (x["model"], x["start"])))


def context(image, a):
    book, byte, dispatch, seq, pair, wrapper, decode, convert, make, drop, value, vec = PATHS[a]
    for va, n in zip(PATHS[a], LENGTHS, strict=True):
        require(image.frame(va)["range"] == (n or (2746 if a == SPOT else 2661)), "path extent")
    calls = []
    ins = {}

    def at(va, off):
        if va not in ins:
            size = image.frame(va)["range"]
            ins[va] = {pc-va: (n, op, arg) for pc, n, op, arg in
                       lib["decoder"]().disasm_lite(image.body(va, size), va)}
        return ins[va].get(off)

    def call(va, off, to):
        require(at(va, off) == (5, "call", hex(to)), "market call")
        calls.append([hex(va+off), hex(to)])

    call(book, 0xEF3, byte)
    if a == SPOT:
        site, pos, table, fmt, text = byte, 0x4F0, 0x649B5D8, 0x4D9C150, 0x7D3A0D
    else:
        site, pos, table, fmt, text = 0x5380020, 0x20, 0x64A5F60, 0x53D59D0, 0x7A02C8
        call(byte, 0x4DE, site)
        require(image.frame(site)["range"] == 114, "market error")
    field = image.body(site, image.frame(site)["range"])[pos:pos+7]
    require(at(site, pos)[:2] == (7, "lea") and field[:3] == b"\x48\x8d\x05" and
            site+pos+7+struct.unpack_from("<i", field, 3)[0] == table and
            image.slots.get(table+24) == hex(fmt), "market table")
    body = image.body(fmt, 25)
    require(image.frame(fmt)["range"] == 25 and body[:14].hex() == "488b3e488b4608488b4018488d35" and
            fmt+18+struct.unpack_from("<i", body, 14)[0] == text and
            body[18:].hex() == "ba11000000ffe0", "formatter")
    start = image._offset(".rodata", text)
    literal = image.data[start:start+17].decode()
    require(literal == "tuple struct "+MARKETS[a], "market literal")
    for offset in (0x6A3, 0x23E0):
        call(book, offset, dispatch)
    call(dispatch, 0x135, a)
    call(dispatch, 0x1E3, seq)
    call(seq, 0x126, pair)
    call(pair, 0x514, wrapper)
    call(wrapper, 0x12, decode)
    call(wrapper, 0x44, convert)
    call(a, 0x17F, decode)
    call(a, 0x19D, convert)
    for base, offsets in [(a, (0x39B, 0x4FD, 0x558, 0x56D, 0x58C)),
                          (seq, (0x2B5, 0x34D, 0x3A8, 0x407, 0x3CC))]:
        for off, dst in zip(offsets, (make, drop, value, vec, drop), strict=True):
            call(base, off, dst)
    call(vec, 0x2D, drop)
    call(vec, 0x7D, drop)
    require(at(drop, 8) == (4, "add", "rdi, 0x58") and at(value, 8) == (4, "add", "rdi, 0x40"),
            "destructor offset")
    frame = image.frame(a)
    sites = {}
    for pc, pad, action in [(0x142, 0x565, 0), (0x17F, 0x565, 0), (0x19D, 0x565, 0),
                            (0x366, 0x552, 0), (0x4FD, 0x57A, 0), (0x558, 0x55F, 1),
                            (0x56D, 0x574, 1), (0x58C, 0x5B9, 1)]:
        length, op, _ = at(a, pc)
        found = [(p, act) for lo, size, p, act in frame["sites"] if lo <= pc and pc+length <= lo+size]
        require(op == "call" and found == [(pad, action)] and pad in ins[a], "landing pad")
        sites[hex(a+pc)] = [hex(a+pad), action]
    return dict(literal=literal, literal_address=hex(text), table=hex(table), formatter=hex(fmt),
                calls=calls, cleanup=sites)


def place(row, image, ref, control):
    a = row["start"]
    raw = bytearray.fromhex(row["body"])
    require(len(raw) == SIZES[a] and ref["address"] == hex(a) and
            ref["end"] == hex(a+len(raw)), "extent")
    names = row["names"]
    role = ("_rjem_malloc", "12handle_error", "anon.", "26deserialize_newtype_struct",
            "9any_inner", "7convert", "8grow_one", "16from_unique_rows", "drop_in_place",
            "_rjem_sdallocx", "anon.", "6custom", "drop_in_place", "panic_in_cleanup",
            "drop_in_place", "panic_in_cleanup", "drop_in_place", "_rjem_sdallocx",
            "_Unwind_Resume", "panic_in_cleanup")
    require(names[8] == names[16] and all("..book.."+MARKETS[a]+"Market" in names[i]
                                         for i in (8, 12, 14)), "market cleanup")
    require(("..User$C$" in names[8]) == (not control) and "..User$C$" not in names[12] and
            "alloc..vec..Vec" in names[14] and "..User$C$" in names[14], "drop type")
    require(row["callee_bytes"] == {"0x180": 7809, "0x19e": 450, "0x39c": 539,
                                    "0x4fe": 172 if control else 174, "0x559": 112,
                                    "0x56e": 172, "0x58d": 172 if control else 174}, "callee sizes")
    last = 0
    for (p, k), add, name, part, field in zip(row["relocations"], row["addends"], names, role,
                                              ref["fields"], strict=True):
        require((p, k, add) == (field["offset"], field["kind"], field["addend"]) and
                last <= p and raw[p:p+4] == bytes(4) and add == -4 and part in name, "operand")
        target = int(field["target"], 16)
        if k == 9:
            dest = int(field["slot"], 16)
            require(image.slots.get(dest) == hex(target), "slot target")
        else:
            require(k in (2, 4), "relocation kind")
            dest = target
            if k == 2:
                offset = image._offset(".rodata", dest)
                literal = {0x13E: b"User", 0x53A: b"duplicate key"}[p]
                require(image.data[offset:offset+len(literal)] == literal, "literal")
        # The two state-only builds are never placed against a row destructor.
        if not control:
            struct.pack_into("<i", raw, p, dest+add-(a+p))
        last = p+4
    if control:
        return
    require(raw == image.body(a, SIZES[a]) and sha256(raw).hexdigest() == ref["target_body_sha256"],
            "placed code")


def compare(doc, image):
    old = json.loads((PRIOR/"records.json").read_bytes())
    require(doc["target_sha256"] == old["target_sha256"] == uc.SHA256, "target")
    refs = {int(r["address"], 16): r for r in old["models"]}
    require(resume(image) == 0x63F0A50, "resume")
    rows = doc["rows"]
    require([(r["model"], r["start"]) for r in rows] ==
            [(model, a) for model in MODELS for a in MARKETS], "model coverage")
    chosen = {r["start"]: r for r in rows if r["model"] == "both"}
    report = {hex(a): context(image, a) for a in chosen}
    for row in rows:
        a, model = row["start"], row["model"]
        require(row["packet"] == HERE.name and row["aliases"] == [row["symbol"]] and
                "state_map_b..read" in row["symbol"] and "9visit_map" in row["symbol"] and
                row["fde_bytes"] == 84 == 16+len(bytes.fromhex(row["frame"]["cfa"])), "identity")
        frame = shared["decode"](row["frame"])
        require(shared["ledger"].frame_digest(frame) == row["record"] and
                not uc.differences(frame, image.frame(a)), "frame")
        control = MODELS[model] == a
        place(row, image, refs[a], control)
        raw = bytes.fromhex(row["body"])
        diffs = [p for p, (x, y) in enumerate(zip(raw, bytes.fromhex(chosen[a]["body"]), strict=True))
                 if x != y]
        require(diffs == (DIFFS if control else []), "control difference")
        if control:
            require(raw[0x4E4:0x4F0].hex() == "4883c71849ffc70f1f440000", "state adjustment")
            report[hex(a)]["control"] = dict(model=model, differences=diffs)
    require(chosen[SPOT]["body"] == chosen[PERP]["body"] and
            chosen[SPOT]["symbol"] != chosen[PERP]["symbol"], "market instances")
    return shared["check"](list(chosen.values()), image, SIZES), report


if __name__ == "__main__":
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(not args.write or args.objects, "writing requires compiler output")
    doc = rebuild(args.objects) if args.objects else json.loads((HERE/"records.json").read_bytes())
    ledger, report = compare(doc, uc.load_target())
    for name, text in [("records.json", json.dumps(doc, indent=2)+"\n"),
                       ("paths.json", json.dumps(report, indent=2)+"\n"), ("results.tsv", ledger)]:
        if args.write:
            (HERE/name).write_text(text)
        require((HERE/name).read_text() == text, name)
    print(uc.SHA256, "compiler objects" if args.objects else "saved records")
    print(ledger.rstrip())
    for a, r in report.items():
        print(a, r["literal"], len(r["calls"]), "direct calls,", len(r["cleanup"]),
              "cleanup sites, control", r["control"])
