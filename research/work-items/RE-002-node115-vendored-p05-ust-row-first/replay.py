"""RE-002 #11389. Compare the first-band (0x1e..) serde_json readers of the Exchange Locus.ust entry with the
RE-002-node115-elf-json-struct-readers harness built in its first mode (no io::Error drop users of the second crate),
using that packet's matcher. 0x1dcfff0, SeqAccess::next_element_seed of (User, UserState), is equal outside its
relocation fields, and so is 0x1dd2b70, the same seed for (User, EvmUserState) whose value reader is 0x1f16c30.
0x1e7f640, the UserState reader it calls, differs in eight bytes outside relocation fields
(MISMATCH): the stack slots 0x80 and 0x88 of two presence flags are exchanged, as in the second-band twin 0x40630d0 of
RE-001-node115-l1-ust-row. The matcher resolves call and data fields on a copy of that body whose MISMATCH bytes are
taken from #115; the differing bytes are recorded, never hidden.

replay.py                    check records.json and bodies.bin against the capture
replay.py BUILD BUILD2       extract from two builds of build.sh (they must agree) and check
replay.py BUILD BUILD2 --write    also rewrite records.json and bodies.bin
"""
from pathlib import Path
import argparse
import importlib.util
import json

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "struct_readers", HERE.parent / "RE-002-node115-elf-json-struct-readers/replay.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
require, digest, SHA = base.require, base.digest, base.SHA

SEED = "<SeqAccess<StrRead> as SeqAccess>::next_element_seed::<PhantomData<(New<Hash<20: usize>>, at_40630d0::UserState)>>"
READER = "<&mut Deserializer<StrRead> as Deserializer>::deserialize_struct::<<at_40630d0::UserState as Deserialize>::__Visitor>"
EVM_SEED = "<SeqAccess<StrRead> as SeqAccess>::next_element_seed::<PhantomData<(New<Hash<20: usize>>, at_1f16c30::EvmUserState)>>"
EVM_READER = "<&mut Deserializer<StrRead> as Deserializer>::deserialize_struct::<<at_1f16c30::EvmUserState as Deserialize>::__Visitor>"
WANTED = {SEED: 0x1dcfff0, READER: 0x1e7f640, EVM_SEED: 0x1dd2b70}
MISMATCH = {0x1dcfff0: [], 0x1dd2b70: [], 0x1e7f640: [0x1d7, 0x1f7, 0x3fa, 0x5e3, 0x8b4, 0x9e8, 0xaa8, 0xad4]}
CALLS = {
    0x1dcfff0: {READER: 0x1e7f640,
                "<&mut Deserializer<StrRead> as Deserializer>::deserialize_str::<HexVisitor>": 0x1e3e180,
                "<SeqAccess<_> as SeqAccess>::has_next_element::<StrRead>": 0x1dbe700},
    0x1e7f640: {},
    0x1dd2b70: {EVM_READER: 0x1f16c30,
                "<&mut Deserializer<StrRead> as Deserializer>::deserialize_str::<HexVisitor>": 0x1e3e180,
                "<SeqAccess<_> as SeqAccess>::has_next_element::<StrRead>": 0x1dbe700},
}


def extract(directory):
    rows = list(base.Objects(directory / "first" / "objects").functions())
    out = [m for m in rows if m["role"] in WANTED]
    require(sorted(m["role"] for m in out) == sorted(WANTED), "every function is built once")
    require(not any("unread" in f for m in out for f in m["fields"]), "every constant is read")
    return sorted(out, key=lambda m: WANTED[m["role"]])


def outside(m, code):
    fixed = {f["offset"] + j for f in m["fields"] for j in range(4)}
    body = bytes.fromhex(m["body"])
    return fixed, [i for i in range(len(body)) if i not in fixed and (i >= len(code) or code[i] != body[i])]


def replay(models):
    image = base.Image()
    records = []
    for i, m in enumerate(models):
        start, size = WANTED[m["role"]], len(m["body"]) // 2
        require(image.fdes.get(start) == start + size, f"extent of {start:#x}")
        code = image.read(start, size, ".text")
        fixed, bad = outside(m, code)
        require(bad == MISMATCH[start], f"mismatch outside relocations at {start:#x}: {[hex(b) for b in bad]}")
        probe = bytearray.fromhex(m["body"])
        for b in bad:
            probe[b] = code[b]
        edges = base.match(dict(m, body=probe.hex()), code, start, image)
        require(edges is not None, f"fields at {start:#x}")
        calls = {}
        for role, dest in edges:
            require(calls.setdefault(role, dest) == dest, f"one target for {role}")
        for role, dest in CALLS[start].items():
            require(calls.get(role) == dest, f"call of {role}")
        body = bytes.fromhex(m["body"])
        records.append(dict(start=start, end=start + size, sha256=digest(code), model=i, role=m["role"],
                            raw_equal=sum(a == b for a, b in zip(code, body)), outside=size - len(fixed),
                            mismatch_outside=[dict(offset=b, ours=body[b], node115=code[b]) for b in bad],
                            calls=[dict(role=r, target=t) for r, t in sorted(calls.items())]))
    return dict(target_sha256=SHA, models=models, records=records)


def image_of(models):
    return b"".join(bytes.fromhex(m["body"]) for m in models)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs="*", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    records, bodies = HERE / "records.json", HERE / "bodies.bin"
    if args.builds:
        compiled = extract(args.builds[0])
        for build in args.builds[1:]:
            require(extract(build) == compiled, "object drift")
    else:
        compiled = json.loads(records.read_bytes())["models"]
    proof = replay(compiled)
    if args.write:
        require(len({b.resolve() for b in args.builds}) == 2, "two builds required")
        records.write_text(json.dumps(proof, separators=(",", ":")) + "\n", encoding="utf-8")
        bodies.write_bytes(image_of(proof["models"]))
    require(json.loads(records.read_bytes()) == proof and bodies.read_bytes() == image_of(proof["models"]),
            "packet drift")
    print(HERE.name, SHA, "builds", len(args.builds))
    for r in proof["records"]:
        print(hex(r["start"]), r["end"] - r["start"], "outside relocations", r["outside"], "raw equal", r["raw_equal"],
              "mismatch outside", [hex(x["offset"]) for x in r["mismatch_outside"]], r["role"])
        for c in r["calls"]:
            if c["role"] in CALLS[r["start"]]:
                print("   ", hex(c["target"]), c["role"])


if __name__ == "__main__":
    main()
