# SPDX-License-Identifier: MIT
"""Verify the borrowed exclusion collector called from the #115 IP builder."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
from tempfile import TemporaryDirectory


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
ROOT = HERE.parents[2]
C = runpy.run_path(str(HERE / "compiler.py"))
H = C["HARNESS"]
V = runpy.run_path(str(H / "verify.py"))
IP = runpy.run_path(str(HERE.parent / "RE-012-node115-gossip-computed-ips/ip115.py"))
CALLER = HERE.parent / "RE-012-i3927-computed-ips-placement"
X = IP["x"]
ENTRY, INSERT, MODEL = 0x5347470, 0x53e5830, 0x8000000
SHARD = ROOT / "research/byte-windows/node-runtime-exclusion-collect.json"
need = V["need"]


def check(node, name, f, sort=False):
    addr = INSERT if sort else ENTRY
    case = dict(address=hex(addr), component="node-runtime", dependency="rust-core" if sort else "rust-alloc",
                symbol=name, label="Insertion sort" if sort else "Borrowed exclusion set")
    # The earlier row collector bound another drift sort. Restrict this
    # comparison to the slot of the address-set copy in this FDE.
    drift, = [key for key in V["DOC"]["bindings"] if "driftsort_main" in key]
    case["bindings"] = {drift: "0x4f3cef0", r"^_RNvNtCs\w+_4core6option13unwrap_failed$": "0x1680c10",
                        r"^memcmp$": "memcmp"}
    result = V["compare"](node, case, f)
    for field in result["fields"]:
        need("node_object" not in field, "different location")
    result["body"] = f["body"].hex()
    return result


def place(record, base):
    data = bytearray.fromhex(record["body"])
    end = 0
    for field in record["fields"]:
        pos = field["offset"]
        need(end <= pos <= len(data)-4 and data[pos:pos+4] == bytes(4)
             and field["addend"] == -4, "field")
        dest = int(field.get("slot", field["target"]), 16)
        struct.pack_into("<i", data, pos, dest-(base+pos+4))
        end = pos+4
    return bytes(data)


def caller(node):
    at = 0x5b2aa70
    start = at+0x4b1
    raw = (CALLER / "placed.bin").read_bytes()
    need(node.extent(at) == len(raw) == 1760 and node.read(at, len(raw)) == raw, "builder")
    opcode, disp = struct.unpack_from("<Bi", raw, start-at)
    need(opcode == 0xe8 and start+5+disp == ENTRY, "exclusion call")
    return hex(start)


class End(Exception):
    pass


def replay(image, start, code):
    fixture = IP["Ips"](image)
    m = fixture.machine
    read, step = m.read_code, m.step
    addr, tree, it, out = [X.HEAP_BASE+i for i in (0x10000, 0x20000, 0x30000, 0x40000)]
    stops = {0x2f: "overflow", 0x392: "vector allocation", 0x364: "leaf allocation",
             0x382: "missing front", 0x373: "exhausted"}
    paths = {0x301: "bulk", 0x350: "small", 0x3a3: "large"}

    def fetch(pc, n):
        if start != ENTRY:
            need(not ENTRY <= pc < ENTRY+994, "original collector")
            if start <= pc < start+len(code):
                return bytearray(code[pc-start:pc-start+n])
        return read(pc, n)

    def observe(row):
        offset = row.va-start
        if offset in stops:
            raise End(stops[offset])
        if offset in paths:
            calls.append(paths[offset])
        return step(row)

    m.read_code, m.step = fetch, observe
    rows = []
    for n, variant in ([(n, v) for n in range(24) for v in ("low", "high")] +
                       [(2, "missing front"), (11, "exhausted"), (1, "overflow"),
                        (23, "vector allocation"), (23, "leaf allocation")]):
        fixture.start([0, 0])
        fixture.fail_at = {"vector allocation": 1, "leaf allocation": 2}.get(variant)
        values = [i << (152 if variant == "high" else 0) for i in range(n)]
        fixture.make_set(addr, tree, values)
        root, height, size = struct.unpack("<3Q", fixture.raw(addr, 24))
        tag = int(n != 0 and variant != "missing front")
        count = {"exhausted": n+1, "overflow": (1 << 64)-1}.get(variant, size)
        fixture.put(it, IP["words"](*([tag, 0, root, height]*2 + [count])))
        before = fixture.raw(tree, 1536)
        calls = []
        try:
            m.run(start, {X.RDI: out, X.RSI: it})
            expected = [] if not n else (["bulk"] if n == 1 else
                                         ["small" if n <= 20 else "large", "bulk"])
            need(variant in ("low", "high") and calls == expected, "sort path")
            need(fixture.addresses(out) == values, "copied keys")
            result = "returned"
        except End as exc:
            need(str(exc) == variant, "error boundary")
            result = variant
        need(fixture.raw(tree, 1536) == before, "borrowed input changed")
        rows.append([n, variant, result, calls, fixture.log])
    return dict(traces=rows, visited=sorted(pc-start for pc in m.seen if start <= pc < start+994),
                steps=m.steps)


def window(row):
    return dict(schema_version=1, windows=[
        dict(id="node115-runtime-exclusion-collect-5347470", component="node-runtime", target="node115",
             dependency="rust-alloc", start=ENTRY, end=ENTRY+994,
             label="BTreeSet copy of the computed peer exclusions at 0x5347470",
             source_kind="Rust 1.95.0 ThinLTO with local insertion sort and placed RELA",
             boundary_basis="Full FDE, IP builder call, checked unwind and 53 paired static cases",
             target_body_sha256=row["target_body_sha256"], evidence=str((HERE/"records.json").relative_to(ROOT)),
             source=dict(path=str((HERE/"placed.bin").relative_to(ROOT)), encoding="binary",
                         offset=0, length=994, body_sha256=row["target_body_sha256"]))])


def negative(pair):
    name, f = pair
    return dict(symbol=name, body=f["body"].hex(), fields=f["rel"], cfi=f["cfi"].hex(),
                lsda=f["lsda"].hex(), augmentation=f["augmentation"])


def measure(objects):
    node = V["Node"]()
    row = check(node, *objects["collector"])
    sort = check(node, *objects["separate_sort"], sort=True)
    plain = negative(objects["plain"])
    local = negative(objects["local_sort"])
    need(len(plain["body"]) == 2008 and len(local["body"]) == 456, "negative results")
    code = place(row, ENTRY)
    need(len(row["fields"]) == 14 and code == node.read(ENTRY, 994), "collector placement")
    need(place(sort, INSERT) == node.read(INSERT, 209), "sort placement")
    image = X.load_image()
    a = replay(image, ENTRY, code)
    b = replay(image, MODEL, place(row, MODEL))
    need(a == b, "paired traces")
    inputs = [HERE / "compiler.py", H / "verify.py", H / "cases.json", CALLER / "placed.bin",
              ROOT / "tools/staking_listed_set115.py", IP["HERE"] / "ip115.py",
              *sorted(p for p in (H / "harness").rglob("*") if p.is_file())]
    sources = {str(f.relative_to(ROOT)): sha256(f.read_bytes()).hexdigest() for f in inputs}
    return code, dict(target_sha256=V["SHA"], sources=sources, caller=caller(node), records=[row],
                      sort=sort, plain=plain, local_sort=local, replay=a)


def main():
    check_manifest()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    with TemporaryDirectory() as tmp:
        code, packet = measure(C["build"](Path(tmp)))
    row, = packet["records"]
    for path, value in ((HERE / "placed.bin", code), (HERE / "records.json", packet), (SHARD, window(row))):
        data = value if isinstance(value, bytes) else (json.dumps(value, indent=2)+"\n").encode()
        if args.write:
            path.write_bytes(data)
        need(path.read_bytes() == data, path.name)
    print("Linux x86-64 node #115", packet["target_sha256"])
    print("caller", packet["caller"], "collector", row["address"], row["raw_equal"], "raw equal,",
          len(code), "placed equal,", len(row["fields"]), "fields")
    print("unmodified collector 1004 bytes, local sort 228 bytes, separate sort 209 placed equal")
    print(len(packet["replay"]["traces"]), "paired cases,", len(packet["replay"]["visited"]),
          "collector instructions visited per side,", packet["replay"]["steps"], "steps")


if __name__ == "__main__":
    main()
