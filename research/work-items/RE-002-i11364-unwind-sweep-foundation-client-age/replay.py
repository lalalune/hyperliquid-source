"""RE-001 #3906 / RE-002 #11364. Two Foundation reads reached by node #115 monitors."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct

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
lib = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-smallmap") / "replay.py"))
uc, shared, require = (lib[k] for k in ("uc", "shared", "require"))
AGE, INDEX = 0x1567C10, 0x15880C0
SIZES = {AGE: 1543, INDEX: 1146}
# Earlier source wave, positive build, control, caller FDE, call, slot, following conditional.
PLAN = {AGE: (12, "client", "age16", 0x1565F40, 0x1566DE0, 0x64E1250, "je", 0x1566F29),
        INDEX: (21, "index2", "index16", 0x5A35F50, 0x5A35FE1, 0x64E1378, "jne", 0x5A360C0)}
GOT = {
    0x1501F40: 0x64E09C8, 0x1505B70: 0x64E0A50, 0x635DE30: 0x64DF4A0,
    0x1680C10: 0x64DF830, 0x1680CAB: 0x64DF4C0, 0x141E3A0: 0x64DF6E8,
    0x64F0210: 0x64E0B40, 0x1535E50: 0x64E0ED0, 0x5C87D50: 0x64DF9F0,
}


def extract(root, a, model):
    items = []
    key = "7fodname3Fod3age" if a == AGE else "19latest_remote_index"
    for path in sorted((root/model/"x86_64-unknown-linux-gnu/release/deps").glob("*.rcgu.o")):
        buf = path.read_bytes()
        if not buf.startswith(b"\x7fELF") or key.encode() not in buf:
            continue
        obj = uc.Object(buf)
        for names, sec, off, n in obj.functions():
            if n == SIZES[a] and key in names[0]:
                items.append((obj, sec, off, n, names[0], names))
    require(len(items) == 1, "unique compiler body for "+model)
    row = lib["record"](a, model, items)
    row["packet"] = HERE.name
    return row


def rebuild(root):
    return dict(target_sha256=uc.SHA256,
                rows=[extract(root, a, spec[1]) for a, spec in PLAN.items()],
                controls=[extract(root, a, spec[2]) for a, spec in PLAN.items()])


def caller(md, image, a):
    _, _, _, base, pc, slot, branch, dest = PLAN[a]
    n = image.frame(base)["range"]
    code = image.body(base, n)
    ops = list(md.disasm(code, base))
    i = next(i for i, ins in enumerate(ops) if ins.address == pc)
    call, cmp, jump = ops[i:i+3]
    require(call.bytes[:2] == b"\xff\x15" and call.address+call.size+call.disp == slot and
            image.slots[slot] == hex(a), "caller slot")
    expected = "dword ptr [rsp + 0xb0], 1" if a == AGE else "rax, 1"
    require((cmp.mnemonic, cmp.op_str, jump.mnemonic, jump.op_str) == ("cmp", expected, branch, hex(dest)),
            "caller result")
    return dict(start=hex(base), pc=hex(pc), slot=hex(slot), branch=hex(dest),
                instructions=[f"{x.bytes.hex()} {x.mnemonic} {x.op_str}" for x in (call, cmp, jump)])


def place(md, image, row, prior):
    a = row["start"]
    raw = bytearray.fromhex(row["body"])
    require(sha256(raw).hexdigest() == prior["source_body_sha256"], "prior object")
    fields = {}
    for (p, k), name, add, old in zip(row["relocations"], row["names"], row["addends"],
                                     prior["relocations"], strict=True):
        require([p, k, add, 4] == [old[key] for key in ("offset", "kind", "addend", "width")]
                and add == -4 and raw[p:p+4] == bytes(4), "relocation")
        if ":" not in old["symbol"]:
            require(name.startswith(old["symbol"]), "callee symbol")
        d = 0x63F0A50 if old["target"] == "_Unwind_Resume" else int(old["target"], 16)
        if k == 9:
            require(image.slots.get(GOT[d]) == hex(d), "GOT binding")
            d = GOT[d]
        fields[p] = d
        struct.pack_into("<i", raw, p, d+add-(a+p))
    require(raw == image.body(a, SIZES[a]) and sha256(raw).hexdigest() == prior["target_body_sha256"],
            "placed bytes")
    require(lib["references"](md, bytes(raw), a) == fields, "decoded references")
    return dict(destinations=[hex(x) for x in fields.values()], digest=sha256(raw).hexdigest())


def compare(doc, image):
    require(doc["target_sha256"] == uc.SHA256, "target")
    ledger = shared["check"](doc["rows"], image, SIZES)
    report = {}
    md = lib["decoder"]()
    for a, row, control in zip(PLAN, doc["rows"], doc["controls"], strict=True):
        wave, model, baseline, *_ = PLAN[a]
        folder = HERE.with_name(f"RE-001-i3906-foundation-dec24-wave{wave}")
        earlier = json.loads((folder/"records.json").read_bytes())
        require(earlier["target_sha256"] == uc.SHA256, "reference digest")
        prior, = earlier["records"]
        require((prior["start"], prior["end"]) == (a, a+SIZES[a]) and
                bytes.fromhex(row["body"]) == (folder/"bodies.bin").read_bytes(), "prior window")
        for rec, build, extent in [(row, model, 84), (control, baseline, 88)]:
            require(rec["start"] == a and rec["symbol"].startswith(prior["symbol"]) and
                    rec["packet"] == HERE.name and rec["model"] == build, "identity")
            require(rec["fde_bytes"] == extent == 16+len(bytes.fromhex(rec["frame"]["cfa"])), "FDE size")
        require(row["body"] == control["body"] and row["relocations"] == control["relocations"] and
                row["addends"] == control["addends"], "control code")
        old = shared["decode"](control["frame"])
        require(shared["ledger"].frame_digest(old) == control["record"], "control digest")
        linked = image.frame(a)
        require(uc.differences(old, linked) == ["cfa"] and old["cfa"] == linked["cfa"]+bytes(4),
                "control CFI")
        report[hex(a)] = dict(caller=caller(md, image, a), placed=place(md, image, row, prior),
                              control_diff=["cfa"], control_extra_hex="00000000")
    return ledger, report


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(not args.write or args.objects, "writing requires objects")
    image = uc.load_target()
    doc = rebuild(args.objects) if args.objects else json.loads((HERE/"records.json").read_bytes())
    ledger, report = compare(doc, image)
    for path, data in [("records.json", json.dumps(doc, indent=2)+"\n"),
                       ("placements.json", json.dumps(report, indent=2)+"\n"), ("results.tsv", ledger)]:
        if args.write:
            (HERE/path).write_text(data)
        require((HERE/path).read_text() == data, path)
    print(uc.SHA256, "compiled objects" if args.objects else "saved records")
    print(ledger.rstrip())
    for a in SIZES:
        r = report[hex(a)]
        print(hex(a), SIZES[a], "bytes placed,", len(r["placed"]["destinations"]),
              "operands, caller", r["caller"]["pc"], "control has four extra zero CFI bytes")


if __name__ == "__main__":
    main()
