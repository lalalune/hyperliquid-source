"""RE-001 #3906 / RE-002 #11364. Parser result branches and startup time on Linux #115."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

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
import runpy
import struct

HERE = Path(__file__).resolve().parent
prev = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-entries")/"replay.py"))
lib, uc, shared, require, instructions = (prev[k] for k in ("lib", "uc", "shared", "require", "instructions"))
DATE, ADDRESS, GRACE = 0x150D330, 0x150D640, 0x1547310
SIZES = {DATE: 491, ADDRESS: 769, GRACE: 433}
SYMBOLS = {DATE: "14parse_yyyymmdd", ADDRESS: "17address_from_text", GRACE: "14in_start_grace"}
PROFILES = {
    "combined": "parsed.parsed.*.rcgu.o",
    "date": "date/x86_64-unknown-linux-gnu/release/deps/yyyymmdd_date-*.yyyymmdd_date.*.rcgu.o",
    "address": "address/release/deps/address_text.address_text.*.rcgu.o",
    "grace": "grace/x86_64-unknown-linux-gnu/release/deps/start_grace-*.start_grace.*.rcgu.o",
}
STARTED = {0x15: 16, 0x23: 8, 0x2E: 0, 0x177: 0, 0x18C: 16}
MAXIMUM = {0x13A: 0, 0x141: 8, 0x148: 4}


def extract(root, profile, targets):
    hits = {a: [] for a in targets}
    for path in sorted(root.glob(PROFILES[profile])):
        obj = uc.Object(path.read_bytes())
        for names, sec, off, n in obj.functions():
            for name in names:
                for a in targets:
                    if SYMBOLS[a] in name and n == SIZES[a]:
                        hits[a].append((obj, sec, off, n, name, list(names)))
    require(all(len(v) == 1 for v in hits.values()), "missing or duplicate symbol "+profile)
    require(len({id(v[0][0]) for v in hits.values()}) == 1, "one object required per profile")
    return [{**lib["record"](a, profile, hits[a]), "packet": HERE.name} for a in targets]


def rebuild(root):
    return dict(target_sha256=uc.SHA256,
                rows=extract(root, "combined", [DATE, ADDRESS])+extract(root, "grace", [GRACE]),
                controls=extract(root, "date", [DATE])+extract(root, "address", [ADDRESS]))


def place(row, ref, image):
    a = row["start"]
    require(row["packet"] == HERE.name and SYMBOLS[a] in row["symbol"] and
            row["symbol"] in row["aliases"], "source symbol")
    data = bytearray.fromhex(row["body"])
    target = image.body(a, SIZES[a])
    fields = {}
    for ins in lib["decoder"]().disasm(target, a):
        end = ins.address+ins.size
        if "[rip" in ins.op_str:
            # Capstone 5.0.7 reports disp_size=2 for 66 39 05 disp32.
            # The operand is a word, but its displacement occupies four bytes.
            p = ins.address-a+ins.disp_offset
            require(a+p+4 == end and (ins.disp_size == 4 or
                    (a == ADDRESS and p == 0xFF and ins.bytes[:3] == b"\x66\x39\x05")), "RIP encoding")
            fields[p] = end+struct.unpack_from("<i", target, p)[0]
        elif ins.mnemonic in ("call", "jmp") and ins.op_str.startswith("0x"):
            dest = int(ins.op_str, 16)
            if not a <= dest < a+len(target):
                require(ins.imm_size == 4, "external branch")
                fields[end-a-4] = dest
    require(end == a+len(target), "instruction extent")
    require(list(fields) == [p for p, _ in row["relocations"]], "operand positions")
    if a == DATE:
        # The earlier date witness was a linked executable, with two populated fields.
        old = HERE.with_name("RE-025-i3924-yyyymmdd-date")/"bodies.bin"
        src = bytearray(old.read_bytes()[365:856])
        require(sha256(src).hexdigest() == ref["source_body_sha256"] and list(fields) == [418, 446], "date witness")
        for p in fields:
            src[p:p+4] = bytes(4)
        require(src == data, "date object")
    else:
        require(sha256(data).hexdigest() == ref["source_body_sha256"], "compiler body")
    for (p, kind), add, sym, f in zip(row["relocations"], row["addends"], row["names"], ref["fields"], strict=True):
        dest = fields[p]
        require((p, kind, hex(dest)) == (f["offset"], f["kind"], f["destination"]), "linked operand")
        base = dest
        if a == GRACE and p in STARTED:
            base = 0x64F00F0
            require("STARTED" in sym and dest == base+STARTED[p], "lazy cell")
        elif a == GRACE and p in MAXIMUM:
            base = 0x4679D0
            require(dest == base+MAXIMUM[p], "date limit")
        require(base+add+4 == dest, "object addend")
        if kind == 9:
            require(image.slots[dest] == f["got_target"], "callee binding")
        elif f["section"] == ".text":
            require(dest in image.fdes, "helper extent")
        else:
            require(kind == 2, "data field")
            image._offset(f["section"], dest)
        struct.pack_into("<i", data, p, base+add-a-p)
    require(data == target and sha256(data).hexdigest() == ref["target_body_sha256"], "placed code")


def call(image, parent, pc, slot, dest):
    ins = instructions(image, parent)
    code = image.body(parent, image.frame(parent)["range"])
    off = pc-parent
    require(ins[pc][0] == "call" and code[off:off+2] == b"\xff\x15" and
            pc+6+struct.unpack_from("<i", code, off+2)[0] == slot and
            image.slots[slot] == hex(dest), "caller slot")
    return ins


def context(image):
    grace = instructions(image, GRACE)
    pos = image._offset(".rodata", 0x4597F8)
    require(struct.unpack_from("<d", image.data, pos)[0] == 180.0 and
            image.slots[0x64F00F0] == "0x1567a40", "startup data")
    for off, expected in [(0x152, "setl"), (0x15D, "setb"), (0x168, "setb")]:
        require(grace[GRACE+off] == (expected, "al"), "strict time order")
    check = call(image, 0x150B310, 0x150B40A, 0x64E0B50, GRACE)
    require(check[0x150B3FA] == check[0x150B418] == ("jne", "0x150b91b") and
            check[0x150B402] == ("je", "0x150b41e") and check[0x150B416] == ("test", "al, al")
            and check[0x150B91B] == ("add", "rsp, 0x158"), "startup early return")
    date = call(image, 0x4491D50, 0x44921C3, 0x64E0B80, DATE)
    require(date[0x44921C9] == ("cmp", "byte ptr [rsp + 0x30], 0") and
            date[0x44921D2] == ("jne", "0x4492d37") and
            date[0x44921D8] == ("mov", "edi, dword ptr [rsp + 0x34]") and
            date[0x44921DC] == ("mov", "esi, 1"), "date branch")
    call(image, 0x4491D50, 0x44921E1, 0x64E0AA0, 0x16290D0)
    require(instructions(image, DATE)[DATE+0x1C6] == ("mov", "dword ptr [rbx], 1"), "decimal error")
    addr = instructions(image, ADDRESS)
    require(addr[ADDRESS+0x1F4] == ("mov", "byte ptr [rbx], 0") and
            addr[ADDRESS+0x2E9] == ("mov", "byte ptr [rbx], 1"), "address tags")
    sites = {}
    for line in (HERE/"address-sites.txt").read_text().splitlines():
        parent, pc = (int(x, 16) for x in line.split())
        ins = call(image, parent, pc, 0x64E0B88, ADDRESS)
        op, operands = ins[pc+6]
        require(op == "cmp" and operands.startswith("byte ptr [rsp") and operands.endswith("], 1"), "result tag")
        branch = ins[next(i for i in ins if i > pc+6)]
        require(branch[0] in ("je", "jne") and int(branch[1], 16) in ins and hex(pc) not in sites, "address branch")
        sites[hex(pc)] = [hex(parent), operands, *branch]
    require(len(sites) == 21 and sum(r[2] == "je" for r in sites.values()) == 3, "address count")
    return sites


def compare(doc, image):
    prior = json.loads(prev["PRIOR"].read_bytes())
    require(doc["target_sha256"] == prior["target"]["sha256"] == uc.SHA256, "target digest")
    refs = {r["start"]: r for r in prior["records"] if r["start"] in SIZES}
    ledger = shared["check"](doc["rows"], image, SIZES)
    require([r["model"] for r in doc["rows"]] == ["combined", "combined", "grace"], "profiles")
    for row in doc["rows"]+doc["controls"]:
        place(row, refs[row["start"]], image)
    for control, row, name in zip(doc["controls"], doc["rows"][:2], ("date", "address"), strict=True):
        decoded = shared["decode"](control["frame"])
        require(control["model"] == name and row["start"] == control["start"] and
                control["record"] == shared["ledger"].frame_digest(decoded) and
                control["fde_bytes"] == row["fde_bytes"]+4 and
                control["frame"] == {**row["frame"], "cfa": row["frame"]["cfa"]+"00000000"} and
                uc.differences(decoded, image.frame(row["start"])) == ["cfa"], "separate object padding")
    return ledger, context(image)


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(not args.write or args.objects, "writing requires objects")
    path = HERE/"records.json"
    doc = rebuild(args.objects) if args.objects else json.loads(path.read_bytes())
    ledger, calls = compare(doc, uc.load_target())
    for file, data in [(path, json.dumps(doc, indent=2)+"\n"), (HERE/"results.tsv", ledger),
                       (HERE/"branches.json", json.dumps(calls, indent=2)+"\n")]:
        if args.write:
            file.write_bytes(data.encode())
        require(file.read_bytes() == data.encode(), file.name)
    print("Linux x86-64 node #115", uc.SHA256)
    print("Fresh builds" if args.objects else "Saved records")
    for r in doc["rows"]:
        a = r["start"]
        print(hex(a), SYMBOLS[a], SIZES[a], "bytes, unwind equal,", len(r["relocations"]), "operands")
    print(len(calls), "address tag branches, date success adds one day, startup early return")
    print("Two separate parser controls differ by four trailing zero CFA bytes")


if __name__ == "__main__":
    main()
