"""Compare the reverse map used before fee trial child selection."""
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "child-writer"))
import replay as w

v, require = w.v, w.require
CORE = 0x3ed25b0


def rebuild(f, test=False, wide=False):
    with tempfile.TemporaryDirectory(dir=v.ROOT / "work") as tmp:
        root = Path(tmp)
        for file in ["Cargo.lock", "Cargo.toml"]:
            shutil.copy(w.BASE / file, root)
        source = (w.BASE / "lookup.rs").read_text(encoding="utf-8").replace("fn main() {", """fn main() {
    std::hint::black_box(Reverse::insert as *const ());
    std::hint::black_box(Alternate::get_index_of::<Account> as *const ());
    std::hint::black_box(blocked as *const ());""")
        probe = (HERE / "reverse.rs").read_text(encoding="utf-8")
        if wide:
            probe = probe.replace("IndexMap<Account, Account", "IndexMap<Account, [u8; 28]")
        (root / "lookup.rs").write_text(source + probe, encoding="utf-8")
        base = w.BASE
        w.BASE = root
        try:
            obj = w.build(True)
        finally:
            w.BASE = v.HERE = base
        if test:
            cargo = root / "Cargo.toml"
            cargo.write_text(cargo.read_text(encoding="utf-8").replace("../../../../src", str(v.ROOT / "src")), encoding="utf-8")
            subprocess.run(["cargo", "+1.95.0", "test", "--quiet", "--offline", "--locked",
                            "--release", "--", "--test-threads=1"], cwd=root, check=True)
    if wide:
        (name,) = [k for k in obj.data if k.startswith(".text.") and
                   "IndexMapCore" in k and "12get_index_of" in k]
        body = obj.data[name]
        require(len(body) != 290 or body[:150] != f.read(CORE, 150), "stride control")
        print("56-byte entry control", len(body), body.hex())
        return
    get, search, h, writer = w.compare(obj, f, True)
    # Both searches use the same four locations and panic slots.
    v.PLAN[CORE] = ("IndexMapCore", 290, v.PLAN[0x3ee6c20][2])
    try:
        core = v.measure(obj, f)[2]
    finally:
        del v.PLAN[CORE]
    (caller,) = [k for k in obj.data if k.startswith(".text.") and "7blocked17" in k]
    edges = list(obj.relocations(caller))
    require([(kind, name, a) for _, kind, name, a in edges] ==
            [(4, ".text." + row["symbol"], -4) for row in [h, core]], "shared calls")
    require(core["locations"] == search["locations"], "diagnostic identity")
    return dict(core=core, probe_edges=edges, shared=[r["source_sha256"]
                                                     for r in [get, search, h, writer]])


def main():
    f = v.u.Frames(v.d.read_target(v.d.NODE.read_bytes()))
    first = rebuild(f, True)
    require(first == rebuild(f), "repeat")
    print(v.d.SHA)
    rebuild(f, wide=True)
    print(json.dumps(first, sort_keys=True))
    for start in [0x5133510, 0x51336a0]:
        require(f.get(start)["size"] == 391, "caller extent")
        for offset, dest in [(104, w.HASH), (120, CORE), (231, 0x4716880)]:
            va = start + offset
            op, disp = struct.unpack("<Bi", f.read(va, 5))
            require(op == 232 and va + 5 + disp == dest, "native edge")
            print(hex(va), f.read(va, 5).hex(), hex(dest))
        branch = f.read(start + 131, 12)
        require(branch.hex() == "4883f801753b66c74310ea00", "hit tag")
        print(hex(start + 131), branch.hex(), "miss", hex(start + 137 + branch[5]))
    print("two builds agree, 290 changed bytes individually rejected")


if __name__ == "__main__":
    main()
