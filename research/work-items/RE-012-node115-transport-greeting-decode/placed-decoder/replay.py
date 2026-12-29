"""Rebuild the #115 greeting specialization without modifying the prior packet."""
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
BASE = HERE.parent
sys.path.insert(0, str(BASE))
import rebuild as old
from verify import Object, require, sha, select

FLAGS = ["-Cno-prepopulate-passes", "-Cpasses=function(sroa,memcpyopt),default<O3>"]
DECODE = Path("src/net-utils/src/gossip/greeting/decode.rs")
BOOL = """match bool::decode(decoder) {
                Ok(value) => value,
                Err(error) => return Err(error),
            }"""


def source(explicit):
    # Keep the shared type definitions, both enum decoders and the prior probe test.
    main = (BASE / "src/main.rs").read_text(encoding="utf-8")
    body = DECODE.read_text(encoding="utf-8")
    token = "bool::decode(decoder)?"
    require(body.count(token) == 1, "boolean decode site")
    if explicit:
        body = body.replace(token, BOOL)
    start = main.index("#[path =")
    return (main[:start] + "mod decode {\n" + body + "}\n" +
            main[main.index("fn main()"):] + (HERE / "cases.rs").read_text(encoding="utf-8"))


def build(directory, explicit, early):
    args = ["rustc", "+1.95.0", "--edition=2021", "--crate-name=greetings",
            "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=1",
            "-Ldependency=" + str(directory / "debug/deps")]
    for crate in ("net_utils", "bincode_fork", "tikv_jemallocator"):
        lib, = (directory / "debug/deps").glob(f"lib{crate}-*.rlib")
        args.extend(["--extern", f"{crate}={lib}"])
    if early:
        args.extend(FLAGS)
    (directory / "scalar.rs").write_bytes((BASE / "src/scalar.rs").read_bytes())
    main = directory / "main.rs"
    main.write_text(source(explicit), encoding="utf-8")
    args.append(str(main))
    path = directory / "decoder.o"
    subprocess.run(args + ["--emit=obj", "-o", path], check=True)
    if explicit and early:
        test = directory / "cases"
        subprocess.run(args + ["--test", "-o", test], check=True)
        subprocess.run([test], check=True)
    obj = Object(path)
    _, sym, sec, raw = select([obj], "TcpGreeting$GT$6decode", old.START)
    _, _, scalar, helper = select([obj], "u32$u20$as$u20$greetings..scalar..Decode", old.SCALAR)
    rows = []
    for at, kind, addend, (name, segment, value, _, _) in obj.rela(sec):
        dest = old.EDGES[at]
        if dest == old.SCALAR:
            require(segment == scalar and value == 0 and raw[at-1] == 232, "u32 call")
        else:
            data = old.DATA[dest]
            require(segment.startswith(".rodata") and
                    obj.data[segment][value:value+len(data)] == data, "metadata")
        rows.append(dict(offset=at, kind=kind, addend=addend, destination=dest,
                         symbol=name, section=segment, value=value))
    return raw, dict(symbol=sym, relocations=rows, scalar_bytes=len(helper),
                     scalar_sha256=sha(helper))


def place(raw, rows):
    code = bytearray(raw)
    for r in rows:
        i = r["offset"]
        require(raw[i:i+4] == bytes(4), "nonzero relocation field")
        struct.pack_into("<i", code, i, r["destination"] + r["addend"] - old.START - i)
    return bytes(code)


def run(directory, image):
    off = image.offset(old.START)
    target = image.blob[off:off+414]
    trials = []
    for explicit, early, count in [(False, False, 34), (False, True, 12), (True, True, 0)]:
        raw, obj = build(directory, explicit, early)
        row = old.measure(image, raw, obj)
        fields = obj["relocations"]
        placed = place(raw, fields)
        diff = [i for i, (a, b) in enumerate(zip(placed, target)) if a != b]
        require(len(raw) == 414 and len(diff) == count, "unexpected comparison")
        if not early:
            require(raw == bytes.fromhex((BASE / "rebuilt.hex").read_text(encoding="utf-8")), "prior object")
        print("explicit bool", explicit, "early passes", early, "differences", diff)
        trials.append(dict(explicit=explicit, early=early, raw=raw.hex(), differences=diff,
                           source_sha256=sha(source(explicit).encode())))
    for i in range(len(placed)):
        bad = bytearray(placed)
        bad[i] ^= 1
        require(bad != target, "undetected byte mutation")
    for j, field in enumerate(fields):
        bad = fields.copy()
        bad[j] = dict(field, destination=field["destination"] + 1)
        require(place(raw, bad) != target, "undetected edge shift")
    print("414 byte mutations and 6 destination shifts rejected")
    row.update(ownership="first-party", source_offset=0, source_body_sha256=sha(placed),
               object_body_sha256=sha(raw), target_hex=target.hex(), trials=trials,
               placed_equal_bytes=len(placed))
    return row, placed


def main():
    old.replay()
    image = old.load_image()
    print("RE-012 #3911", old.SHA256)
    scalar = BASE.parent / "RE-005-node115-bincode-fork-cross-cgu-reloc-placements"
    windows = json.loads((scalar / "linked-comparison.json").read_text(encoding="utf-8"))["windows"]
    record, = [r for r in windows if int(r["start"], 16) == old.SCALAR]
    i = record["linked_offset"]
    helper = (scalar / "linked-code.bin").read_bytes()[i:i+243]
    off = image.offset(old.SCALAR)
    require(helper == image.blob[off:off+243] and sha(helper) == record["linked_sha256"],
            "independent scalar body")
    print("RE-005 scalar", hex(old.SCALAR), sha(helper))
    a, b = map(Path, sys.argv[1:])
    require(a.resolve() != b.resolve(), "separate builds")
    row, placed = run(a, image)
    require((row, placed) == run(b, image), "build drift")
    for name, data in [("placed.hex", placed.hex()), ("results.json", json.dumps(row, indent=2))]:
        path = HERE / name
        if path.exists():
            require(path.read_text(encoding="utf-8") == data + "\n", name + " drift")
        else:
            path.write_text(data + "\n", encoding="utf-8")
    print("two matching builds", hex(old.START), len(placed), sha(placed))


if __name__ == "__main__":
    main()
