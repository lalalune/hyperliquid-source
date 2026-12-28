"""RE-002 #11364 / RE-001 #3906. Linux #115 settings and worker cleanup."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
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
prev = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-entries") / "replay.py"))
lib, shared, require, uc = (prev[k] for k in ("lib", "shared", "require", "uc"))
RESTART, SETTINGS, THREAD, TASK = 0x1562300, 0x1568B20, 0x15D63C0, 0x15D6730
PLAN = {
    RESTART: ("restart", 213, "5paths17restart_threshold17"),
    SETTINGS: ("settings", 600, "5sched4load17"),
    THREAD: ("supervision", 873, "5sched11supervision12spawn_thread17"),
    TASK: ("handoff", 1733, "5sched6worker7handoff17"),
}
SIZES = {a: n for a, (_, n, _) in PLAN.items()}


def extract(root, a, folder):
    _, size, marker = PLAN[a]
    found = []
    for path in sorted((root / folder).glob("*.rcgu.o")):
        data = path.read_bytes()
        if marker.encode() not in data:
            continue
        obj = uc.Object(data)
        for names, sec, off, n in obj.functions():
            if n != size or marker not in names[0]:
                continue
            raw, spans = obj.body(sec, off, n)
            fields = [(p-off, k, lib["label"](obj.symbol(j)), add)
                      for p, (k, j, add) in sorted(obj.relocations(sec).items()) if off <= p < off+n]
            require(spans == tuple((p-3, 7) if k == 22 else (p, 4) for p, k, *_ in fields),
                    "compiler field extents")
            frame = obj.frame(sec, off)
            section, lo, hi, *_ = obj._sites[sec, off]
            require(0 <= lo < hi <= len(obj.section(section)), "compiler FDE bounds")
            found.append(dict(start=a, packet=HERE.name, model=folder, symbol=names[0],
                              body=raw.hex(), relocations=[[p, k] for p, k, *_ in fields],
                              names=[s for _, _, s, _ in fields], addends=[v for *_, v in fields],
                              fde_bytes=hi-lo, record=shared["ledger"].frame_digest(frame),
                              frame={k: frame[k].hex() if isinstance(frame[k], bytes) else frame[k]
                                     for k in uc.FIELDS}))
    require(len(found) == 1, f"expected one {marker} under {folder}")
    return found[0]


def rebuild(root):
    return dict(target_sha256=uc.SHA256, rows=[
        extract(root, a, "four" if a == SETTINGS else PLAN[a][0]) for a in PLAN
    ], control=extract(root, SETTINGS, "settings"))


def role(name):
    name = re.sub(r"^\.(data|text|rodata)\.", "", name)
    name = re.sub(r"17h[0-9a-f]{16}E$", "E", name)
    return re.sub(r"anon\.[0-9a-f]{32}\.", "anon.", name)


def place(row, image):
    a = row["start"]
    name, n, marker = PLAN[a]
    require(row["packet"] == HERE.name and marker in row["symbol"]
            and row["model"] == ("four" if a == SETTINGS else name), "source identity")
    source = json.loads((HERE.with_name("RE-001-node115-foundation-"+name)/"records.json").read_bytes())
    require(source["target_sha256"] == uc.SHA256, "earlier target")
    old, = [r for r in source["records"] if r["start"] == a]
    require(row["fde_bytes"] == 16 + len(bytes.fromhex(row["frame"]["cfa"])), "source FDE length")
    raw = bytearray.fromhex(row["body"])
    target = image.body(a, n)
    require(sha256(raw).hexdigest() == old["source_body_sha256"] and
            sha256(target).hexdigest() == old["target_body_sha256"], "body digests")
    refs = lib["references"](lib["decoder"](), target, a)
    require(list(refs) == [p for p, k in row["relocations"] if k != 22], "reference positions")
    for (p, k), add, sym, f, binding in zip(row["relocations"], row["addends"], row["names"],
                                            old["relocations"], old["bindings"], strict=True):
        require(p == f["offset"] == binding["offset"] and k == f["kind"] and add == f["addend"],
                "relocation or addend")
        require(role(sym) == role(binding["symbol"]), "operand symbol")
        if k == 22:
            require((a, p, sym, add, binding["tls_displacement"]) ==
                    (THREAD, 42, binding["symbol"], -4, -0x428) and sym.endswith("7CURRENT")
                    and raw[p-3:p].hex() == "488b05", "current thread TLS")
            before = bytes(raw)
            raw[p-3:p] = bytes.fromhex("48c7c0")
            struct.pack_into("<i", raw, p, -0x428)
            require(uc.relaxation_bytes(before, raw, p, k, "gottpoff-ie-le"), "TLS encoding")
            continue
        dest = binding["destination"]
        require(refs[p] == dest, "target operand")
        if k == 9:
            if dest == 0x64DF508:
                require(sym == "memcpy", "copy import")
            else:
                require(image.slots.get(dest) == hex(binding["resolved"]), "GOT binding")
        elif k == 4:
            require(dest == 0x63F0A50 if sym == "_Unwind_Resume" else dest in image.fdes, "callee")
        else:
            require(k == 2, "data relocation")
        # The earlier destinations are effective addresses, including the
        # +16 interior reference to the interest byte in the callsite.
        if add != -4:
            require((a, p, add, dest) == (TASK, 351, 12, 0x64F03F0) and "__CALLSITE" in sym,
                    "interior reference")
        struct.pack_into("<i", raw, p, dest-(a+p+4))
    require(raw == target, "placed bytes")
    return {hex(p): hex(d) for p, d in refs.items()}


def edges(image):
    result = {}
    for a, calls in {
        RESTART: [(0x1562352, "0x1501b80", 0x15623B5)],
        SETTINGS: [(0x1568B84, "0x15016f0", 0x1568D41), (0x1568D54, "qword ptr [rax]", 0x1568D72)],
        THREAD: [(0x15D6587, "0x15c98c0", 0x15D66D1), (0x15D65A4, "qword ptr [rax + 0x20]", 0x15D66D1)],
        TASK: [(0x15D6A34, "0x15c94a0", 0x15D6D20), (0x15D6A55, "qword ptr [rax + 0x20]", 0x15D6D20),
               (0x15D6BD5, "0x15ca2d0", 0x15D6CDD), (0x15D6BF2, "qword ptr [rax + 0x20]", 0x15D6CDD)],
    }.items():
        ops = prev["instructions"](image, a)
        sites = image.frame(a)["sites"]
        for pc, operand, pad in calls:
            require(ops[pc] == ("call", operand), "protected call")
            active = [(b, n, a+d, action) for b, n, d, action in sites if b <= pc-a < b+n]
            require(len(active) == 1 and active[0][2:] == (pad, int(pc == 0x1568D54)), "landing")
            result[hex(pc)] = active[0]
        if a == SETTINGS:
            require(ops[0x1568D44] == ("jmp", "0x1568d56") and
                    ops[0x1568D54] == ("call", "qword ptr [rax]"), "error drop bypass")
        if a == TASK:
            require(ops[0x15D6CDD] == ("jmp", "0x15d6d20"), "shared spawn cleanup")
        if a in (THREAD, TASK):
            pc, label, literal = ((0x15D65BC, 0x469BE7, b"thread_spawn_forever") if a == THREAD else
                                  (0x15D6C21, 0x469BFB, b"tokio_spawn_forever"))
            at = image._offset(".rodata", label)
            require(ops[pc] == ("call", "0x15d60b0") and
                    image.data[at:at+len(literal)] == literal, "watcher dispatch")
    return result


def compare(doc, image):
    require(doc["target_sha256"] == uc.SHA256, "target")
    prev["imports"](image)
    ledger = shared["check"](doc["rows"], image, SIZES)
    placed = {hex(r["start"]): place(r, image) for r in doc["rows"]}
    old, new = doc["control"], doc["rows"][1]
    require(old["model"] == "settings" and old["start"] == SETTINGS and
            old["body"] == new["body"] and old["relocations"] == new["relocations"] and
            old["fde_bytes"] == new["fde_bytes"]+4 and
            old["frame"] == {**new["frame"], "cfa": new["frame"]["cfa"]+"00000000"} and
            shared["ledger"].frame_digest(shared["decode"](old["frame"])) == old["record"], "CFA control")
    return ledger, dict(placed=placed, cleanup=edges(image), target_sha256=uc.SHA256)


def main():
    check_manifest()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.write and not args.objects:
        parser.error("--write needs --objects")
    path = HERE/"records.json"
    doc = rebuild(args.objects) if args.objects else json.loads(path.read_bytes())
    ledger, observed = compare(doc, uc.load_target())
    for file, data in [(path, json.dumps(doc, indent=2)+"\n"), (HERE/"results.tsv", ledger),
                       (HERE/"edges.json", json.dumps(observed, indent=2)+"\n")]:
        if args.write:
            file.write_text(data)
        else:
            require(file.read_text() == data, "replay differs "+file.name)
    print("node #115", uc.SHA256)
    print("matching bodies and unwind records", len(SIZES), "bytes", sum(SIZES.values()))
    print("placed fields", sum(len(r["relocations"]) for r in doc["rows"]), "padding controls", 1)


if __name__ == "__main__":
    main()
