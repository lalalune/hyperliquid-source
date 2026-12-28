"""RE-001 #3906 / RE-002 #11364. Registration cleanup on Linux x86-64 node #115."""
import argparse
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
PRIOR = HERE.with_name("RE-001-node115-foundation-registration-retry")
lib = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-smallmap")/"replay.py"))
uc, shared, require = (lib[k] for k in ("uc", "shared", "require"))
NAME, RETRY, SUFFIX = 0x1501360, 0x1560AB0, 0x1564620
SIZES = {NAME: 912, RETRY: 895, SUFFIX: 581}
SIBLINGS = {NAME: ("14generated_name", 642), SUFFIX: ("11name_suffix", 564)}
EDGES = {(RETRY, 0xD0): (0x64E11D8, SUFFIX), (SUFFIX, 0x19): (0x64E0978, NAME)}


def baseline():
    doc = json.loads((PRIOR/"records.json").read_bytes())
    require(doc["target_sha256"] == uc.SHA256, "prior target")
    return {r["start"]: r for r in doc["records"]}


def rebuild(root):
    prior = runpy.run_path(str(PRIOR/"verify.py"))
    im = prior["load_image"]()
    rows = []
    for model in ("joint", "control"):
        folder = root/model
        # Revalidate literals, locations, TLS layout, callees and static operands
        # against actual object symbols. The linker-local names can vary by build.
        result, raw = prior["verify"](im, *prior["objects"](folder))
        require(raw.hex() == (PRIOR/"rebuilt.hex").read_text().strip(), "raw compiler bodies")
        require(result["clock"]["source_size"] == 264, "clock control")
        for ref in result["records"]:
            a = ref["start"]
            if a == RETRY and model == "control":
                continue
            hits = []
            for path in sorted(folder.glob("park.*.rcgu.o")):
                if not path.name.startswith(("park.park.", "park.generator.", "park.external.")):
                    continue
                obj = uc.Object(path.read_bytes())
                for names, s, i, n in obj.functions():
                    if ref["symbol"] in names:
                        hits.append((obj, s, i, n, ref["symbol"], names))
            require(len(hits) == 1, "unique function")
            row = lib["record"](a, model, hits)
            row["packet"] = HERE.name
            obj = hits[0][0]
            if a in SIBLINGS:
                part, size = SIBLINGS[a]
                other = [n for ns, _, _, n in obj.functions() if any(part in sym for sym in ns)]
                require(other == ([size] if model == "joint" else []), "sibling in same object")
            # Preserve exact call symbols for the two inter-crate edges. The
            # imported verifier above already followed all other operands.
            names = row.pop("names")
            row["calls"] = {str(p-2): names[j] for j, (p, _) in enumerate(row["relocations"])
                            if (a, p-2) in EDGES}
            rows.append(row)
    return dict(target_sha256=uc.SHA256, rows=sorted(rows, key=lambda r: (r["start"], r["model"])))


def place(row, ref, image):
    a = row["start"]
    code = bytearray.fromhex(row["body"])
    require(len(code) == SIZES[a] == ref["end"]-a and
            sha256(code).hexdigest() == ref["source_body_sha256"], "source body")
    last = 0
    for (p, k), add, field, edge in zip(row["relocations"], row["addends"], ref["relocations"],
                                       ref["bindings"], strict=True):
        require((p, k, add) == (field["offset"], field["kind"], field["addend"]) and
                edge["offset"] == p and last <= p and code[p:p+4] == bytes(4), "operand")
        dest = edge["destination"]
        if k == 23:
            require(a == NAME and field["tls_offset"] == -0x4A8 and
                    {18: 8, 41: 0, 810: 0}[p] == add and dest == -0x4A8+add, "TLS")
            value = -0x4A8+add
        else:
            delta = 8 if dest == 0x64FFE68 else 0
            require(k in (2, 4, 9) and add == delta-4, "PC relative field")
            value = dest-delta+add-(a+p)
        struct.pack_into("<i", code, p, value)
        last = p+4
    require(code == image.body(a, SIZES[a]) and sha256(code).hexdigest() == ref["target_body_sha256"],
            "placed body")


def cleanup(rows, image):
    report = []
    for (a, off), (slot, target) in EDGES.items():
        ins = image.body(a, SIZES[a])[off:off+6]
        require(ins[:2] == b"\xff\x15" and a+off+6+struct.unpack("<i", ins[2:])[0] == slot and
                image.slots[slot] == hex(target) and rows[a]["calls"] == {str(off): rows[target]["symbol"]},
                "call edge")
    # (caller, call offset, landing pad offset, action). In particular the
    # first and second insertions must not share the same cleanup path.
    for a, off, landing, action in [
            (RETRY, 0xAA, 0x34F, 0), (RETRY, 0xD0, 0, 0), (RETRY, 0x17D, 0x30E, 0),
            (RETRY, 0x2E2, 0x309, 0), (RETRY, 0x347, 0x379, 1), (RETRY, 0x371, 0x379, 1),
            (SUFFIX, 0x19, 0, 0), (SUFFIX, 0x41, 0x223, 0),
            (NAME, 0xB5, 0x355, 0), (NAME, 0x112, 0x35A, 0), (NAME, 0x37C, 0x38A, 1)]:
        code = image.body(a, SIZES[a])
        call = next(lib["decoder"]().disasm(code[off:], a+off))
        sites = image.frame(a)["sites"]
        hits = [(pad, act) for lo, n, pad, act in sites if lo <= off and off+call.size <= lo+n]
        require(call.mnemonic == "call" and hits == [(landing, action)], "cleanup site")
        report.append(dict(call=hex(a+off), pad=hex(a+landing) if landing else None, action=action))
    return report


def compare(doc, image):
    require(doc["target_sha256"] == uc.SHA256, "target")
    refs = baseline()
    selected, controls = {}, {}
    for row in doc["rows"]:
        a, model = row["start"], row["model"]
        require(a in SIZES and model in ("control", "joint") and row["packet"] == HERE.name and
                row["symbol"] == refs[a]["symbol"] and row["aliases"] == [row["symbol"]], "identity")
        group = selected if model == "joint" else controls
        require(a not in group, "duplicate")
        group[a] = row
        place(row, refs[a], image)
        frame = shared["decode"](row["frame"])
        require(row["fde_bytes"] == 16+len(frame["cfa"]) and
                shared["ledger"].frame_digest(frame) == row["record"], "object frame")
        expected = [] if model == "joint" else ["cfa"]
        require(uc.differences(frame, image.frame(a)) == expected, "unwind fields")
    require(selected.keys() == SIZES.keys() and controls.keys() == SIBLINGS.keys(), "coverage")
    for a, row in controls.items():
        require(row["frame"]["cfa"] == selected[a]["frame"]["cfa"]+"00000000" and
                row["calls"] == selected[a]["calls"], "control padding")
    report = cleanup(selected, image)
    lines = ["start\tpacket\tresult\trecord\tsymbol"]
    for a in sorted(selected):
        row = selected[a]
        lines.append(f"{a:x}\t{HERE.name}\tequal\t{row['record']}\t{row['symbol']}")
    return "\n".join(lines)+"\n", report


if __name__ == "__main__":
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(not args.write or args.objects, "writing requires objects")
    doc = rebuild(args.objects) if args.objects else json.loads((HERE/"records.json").read_bytes())
    ledger, sites = compare(doc, uc.load_target())
    for name, text in [("records.json", json.dumps(doc, indent=2)+"\n"), ("results.tsv", ledger),
                       ("cleanup.json", json.dumps(sites, indent=2)+"\n")]:
        if args.write:
            (HERE/name).write_text(text)
        require((HERE/name).read_text() == text, name)
    print(uc.SHA256, "compiled objects" if args.objects else "saved records")
    print(ledger.rstrip())
    print(sum(SIZES.values()), "placed bytes,", len(sites), "cleanup sites, two padded controls")
