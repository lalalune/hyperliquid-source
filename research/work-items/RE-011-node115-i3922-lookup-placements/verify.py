#!/usr/bin/env python3
"""MIT. Rebuild and place #115 system sender lookup and its exception table."""
import argparse
from collections import Counter
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

P = Path(__file__).resolve().parent
ROOT = P.parents[2]
REL = P.relative_to(ROOT).as_posix()
DONOR = P.parent / "RE-011-node115-i3922-step2-b"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DRIVER = {
    "verify.py": "6df6cc941a652b41ed4fd16744cce9fb4a17032c4f3ea5a997ba82bfe5a61cfd",
    "build.py": "25ecd6d8f1b25144e5e08294f3a91c1ff4c34b90a049d1b2e88084bc05f9c58c",
    "oracle.py": "6af483fc491e0603e91fa1f82e094ff22fc5b2d7e0193bb6be83e59b9dd94ace",
}
VA = 0x2A35640
# Exclude all three intervals from the placement reads.
WITHHELD = [(VA, 0x2A35DDE), (0x251AF8, 0x251B44), (0x116C768, 0x116C7BC)]


def digest(b):
    return sha256(b).hexdigest()


def dump(x):
    return (json.dumps(x, indent=2) + "\n").encode()


def load():
    assert {k: digest((DONOR/k).read_bytes()) for k in DRIVER} == DRIVER
    sys.path.insert(0, str(DONOR))
    spec = importlib.util.spec_from_file_location("sender_lookup", DONOR / "verify.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Witnesses:
    """A narrow read interface for adjacent frames, sibling data and callers."""
    def __init__(self, node):
        self.fde = node.fde
        self.rel = node.rel
        self._read = node.read
        self.accesses = []

    def read(self, address, n):
        assert n > 0 and all(address+n <= a or b <= address for a, b in WITHHELD)
        data = self._read(address, n)
        self.accesses.append([hex(address), n, digest(data)])
        return data

    def func(self, address, table_length):
        # The donor uses these helper and caller bodies only. Avoid a broad
        # CIE-to-FDE span that might incidentally contain the held-out frame.
        assert table_length == 0 and address != VA
        at = self.fde[address]
        delta, size = struct.unpack("<iI", self.read(at+8, 8))
        assert at+8+delta == address
        return (self.read(address, size),)


def neighbor(node, va, pc):
    raw = node.read(va, 21)
    size, cie, delta, length, aug, offset = struct.unpack("<IIiIBi", raw)
    assert va+8+delta == pc and aug == 4 and va+4-cie == 0x103D604
    return dict(fde=va, fde_end=va+size+4, pc=pc, end=pc+length,
                lsda=va+17+offset, raw=raw.hex())


def predict(node, obj, name, f):
    by_fde = {va: pc for pc, va in node.fde.items()}
    addrs = sorted(by_fde)
    i = addrs.index(node.fde[VA])
    a, b = addrs[i-1], addrs[i+1]
    prev = neighbor(node, a, by_fde[a])
    nxt = neighbor(node, b, by_fde[b])
    assert prev["fde_end"] == node.fde[VA] and prev["end"] <= VA
    assert VA+len(f["body"]) <= nxt["pc"]

    # The preceding table has a one-byte type offset, one-byte call
    # table length, a negative action and an empty exception list.
    start = prev["lsda"]
    header = node.read(start, 5)
    assert header[:2] == b"\xff\x9b" and header[3] == 1 and max(header[2], header[4]) < 128
    base = 3+header[2]
    action = 5+header[4]
    assert base == (action+2+3) & ~3 and start % 4 == 0
    size = (base+1+3) & ~3
    left = node.read(start, size)
    assert left[action:] == b"\x7f"+bytes(size-action-1)
    address = start+size
    sym, = [s for s in obj.syms if s[0] == name and s[1] == 2]
    _, _, sec, offset, length = sym
    assert offset == 0 and length == len(obj.data(sec)) == len(f["body"])
    _, (table, pos), _ = obj.unwind[sec, offset]
    assert obj.names[table].startswith(".gcc_except_table.") and pos == 0
    assert obj.data(table) == f["lsda"] and not obj.rel.get(table)
    assert nxt["lsda"]-len(f["lsda"]) == address and len(f["lsda"]) == 76
    return dict(previous=prev, following=nxt, preceding_table=left.hex(),
                object_section=obj.names[table], address=address)


def relocate(body, refs, links, shift=None):
    out = bytearray(body)
    seen = set()
    for i, r in enumerate(refs):
        dest = links[r["symbol"]]
        offset = r["offset"]
        assert r["kind"] in (2, 4, 9) and (r["kind"] == 9) == ("slot" in dest)
        value = int(dest["slot"] if r["kind"] == 9 else dest["address"], 16)
        assert not seen.intersection(range(offset, offset+4))
        seen.update(range(offset, offset+4))
        assert body[offset:offset+4] == bytes(4)
        displacement = value + (i == shift) + r["addend"] - (VA+offset)
        struct.pack_into("<i", out, offset, displacement)
    assert len(seen) == 184
    return bytes(out)


def construct(donor, node, out):
    view = Witnesses(node)
    objects, name, f, sha = donor.extract(out)
    obj, = [o for o in objects if digest(o.b) == sha]
    assert sha == "bb721aea9aeb4ceafb25fe3a27c7a4dabac95b6327828ae28831caecc3e3d460"
    assert Counter(r["kind"] for r in f["rel"]) == {2: 23, 4: 10, 9: 13}
    edges = donor.edges(view)
    assert set(edges[-1]["calls"]) == {"0x29ba44a", "0x29babee"}
    witness = predict(view, obj, name, f)
    table, data = donor.bindings(view, objects, f)
    code = relocate(f["body"], f["rel"], table)
    paired, refs = donor.place(f["body"], f["rel"], table)
    assert paired == code
    return dict(object_sha256=sha, symbol=name, edges=edges, raw=f["body"].hex(),
                placed=code.hex(), lsda=f["lsda"].hex(), witness=witness,
                bindings=table, relocations=refs, data=data, reads=view.accesses)


def negatives(d, node, out, proof, target):
    objs, name, f, _ = d.extract(out)
    obj, = [o for o in objs if digest(o.b) == proof["object_sha256"]]
    table = proof["bindings"]
    for i, ref in enumerate(f["rel"]):
        code = relocate(f["body"], f["rel"], table, i)
        diff = [j for j, (x, y) in enumerate(zip(code, target, strict=True)) if x != y]
        assert diff and all(ref["offset"] <= j < ref["offset"]+4 for j in diff)
    mismatches = []
    for i in range(len(f["body"])):
        bad = bytearray(f["body"])
        bad[i] ^= 1
        try:
            changed = relocate(bad, f["rel"], table)
        except AssertionError:
            assert any(r["offset"] <= i < r["offset"]+4 for r in f["rel"])
            mismatches.append(i)
            continue
        assert changed != target

    assert len(mismatches) == 184
    lsda = f["lsda"]
    at = proof["witness"]["address"]
    for i in range(len(lsda)):
        bad = bytearray(lsda)
        bad[i] ^= 1
        assert bad != node.read(at, len(bad))
    for start, end in WITHHELD:
        try:
            Witnesses(node).read(start, end-start)
        except AssertionError:
            continue
        raise AssertionError("read an excluded interval")
    w = proof["witness"]
    choices = [w["previous"]["fde"]+17, w["following"]["fde"]+17, w["previous"]["lsda"]+2]
    for va in choices:
        view = Witnesses(node)

        def changed_read(a, n):
            raw = bytearray(node.read(a, n))
            if a <= va < a+n:
                raw[va-a] ^= 1
            return bytes(raw)
        view._read = changed_read
        try:
            predict(view, obj, name, f)
        except AssertionError:
            continue
        raise AssertionError("accepted a changed adjacent record")
    return dict(shifted_bindings=len(f["rel"]), changed_code_bytes=len(f["body"]),
                rejected_placeholders=mismatches, changed_table_bytes=len(lsda),
                adjacent_faults=[hex(v) for v in choices], excluded_ranges=WITHHELD)


def proposals(prior, code, data, at):
    def shared(off, payload):
        src = dict(path=REL+"/placed.bin", encoding="binary", offset=off, length=len(payload),
                   body_sha256=digest(payload))
        return dict(source=src, component="evm-rpc", target="node115", evidence=REL+"/records.json",
                    source_kind="Independent Rust 1.95.0 ThinLTO with explicit reference placement",
                    relocations=None, target_body_sha256=digest(payload))

    assert prior["target_body_sha256"] == digest(code)
    assert prior["start"] == VA and prior["end"] == VA+len(code)
    placed = dict(**shared(0, code), start=VA, end=VA+len(code), id=prior["id"], label=prior["label"],
                  prior_candidate=prior, boundary_basis="Complete #115 FDE and ThinLTO STT_FUNC")
    lsda = dict(**shared(len(code), data), section=".gcc_except_table", address=at, size=len(data),
                id=f"node115-evm-rpc-sender-lsda-{at:x}",
                label="EVM RPC system sender lookup exception table (0x2a35640)",
                boundary_basis="Complete compiler section between adjacent indexed exception tables")
    return dict(schema_version=1, windows=[placed], data_windows=[lsda])


def main():
    if not __debug__ or ROOT != Path.cwd():
        raise SystemExit("run from the repository root with assertions")
    parser = argparse.ArgumentParser()
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    d = load()
    node = d.Node()
    assert d.SHA == SHA == digest(node.d)
    print(P.name, "#115", SHA, flush=True)
    rust = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip()
    print(rust, flush=True)
    work = ROOT / "work/i3922-lookup-placements"
    work.mkdir(parents=True, exist_ok=True)
    for i in (1, 2):
        with tempfile.TemporaryDirectory(dir=work) as temp:
            out = Path(temp)
            h = d.prepare(out)
            inputs = {str(p.relative_to(h)): digest(p.read_bytes())
                      for p in sorted(h.rglob("*")) if p.is_file()}
            d.compile_probe(out, h)
            current = construct(d, node, out)
            print("Fresh build", i, current["object_sha256"], flush=True)
            if i == 1:
                proof = current
                code = bytes.fromhex(proof["placed"])
                data = bytes.fromhex(proof["lsda"])
                addr = proof["witness"]["address"]
                assert [(VA, VA+len(code)), (addr, addr+len(data))] == WITHHELD[:2]
                # First access to either proposed target body, after linking.
                target = node.read(VA, len(code))
                table = node.read(addr, len(data))
                assert target == code and table == data
                print("Disjoint placement", len(proof["reads"]), "reads, 46 fields")
                print(f"{VA:#x}..{VA+len(code):#x} placed {len(code)}/{len(code)}")
                print(f"{addr:#x}..{addr+len(data):#x} exception data {len(data)}/{len(data)}")
                checks = negatives(d, node, out, proof, target)
                print("Rejected 46 shifted fields, 1950 code and 76 table flips, 3 adjacent changes")
                archived = (DONOR/"records.json").read_bytes()
                assert digest(archived) == "774b1fe34045b5159734d1fdb0b2a1921f93b8777bed698a7a74a15717e8c9f5"
                old = json.loads(archived)
                prior, = json.loads((DONOR/"candidate.json").read_bytes())["windows"]
                record, f, links = d.verify_one(node, out)
                assert old["records"] == [record] and record["relocations"] == proof["relocations"]
                assert prior == d.candidate(record)["windows"][0]
                assert (DONOR/"body.bin").read_bytes() == f["body"]
                assert d.controls(node, f, links) == old["controls"]
                assert d.other_order(node, out, h) == old["alternate"]
                print("Historical controls passed, 52 comparison failures, 6 interpreter mutations")
                print("Alternate construction retained at 1910/1950")
            else:
                assert proof == current
                vectors, log = d.test_outputs(node, out, h)
                assert vectors == json.loads((DONOR/"vectors.json").read_bytes())
                raw = "".join(json.loads((DONOR/"rust-test.log").read_bytes()))
                assert log.split("finished in ")[0] == raw.split("finished in ")[0]
                print("Matched 204/204 synthetic Rust and interpreted outputs")
            assert old["build_inputs"] == inputs
    evidence = dict(target_sha256=SHA, driver_hashes=DRIVER, rustc=rust,
                    prior_sha256=digest(archived), source=proof, controls=checks,
                    target_hex=target.hex(), target_lsda=table.hex(),
                    raw_difference_offsets=[], lsda_difference_offsets=[])
    for name, raw in [("records.json", dump(evidence)), ("placed.bin", code+data),
                      ("candidates.json", dump(proposals(prior, code, data, addr)))]:
        file = P/name
        if args.record:
            file.write_bytes(raw)
        assert file.read_bytes() == raw
        print(name, digest(raw))
    print("PASS 1950 placed code bytes and 76 exception table bytes")


if __name__ == "__main__":
    main()
