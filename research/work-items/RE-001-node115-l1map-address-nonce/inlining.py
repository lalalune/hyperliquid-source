"""Build x86-64 objects and check the boundaries of the 96-byte deque drop."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess
import sys

sys.path.insert(0, str(Path.cwd() / "tools"))
from unwind_compare_115 import Image, Object, SHA256, TARGET, TARGET_NAMES, require

HERE = Path(__file__).resolve().parent
ORIGINAL = "f44c107282767db37b1a9efacb281d2726495d3128d8c5def942aecc93627d81"
QUEUE, GUARD, VOTE = 0x585ff10, 0x57e11b0, 0x57d9c10
DEST = {"value": VOTE, "guard": GUARD, "panic": 0x1680cab, "resume": 0x63f0a50,
        "free": 0x635de30, "next": 0x51e48d0, "empty": 0x524d700}
FIELDS = {
    QUEUE: {126: "value", 174: "value", 221: "value", 232: "panic", 254: "value",
            270: "guard", 278: "resume", 284: "panic", 290: "panic"},
    GUARD: {46: "value", 93: "value", 106: "resume", 112: "panic"},
    VOTE: {111: "free", 167: "next", 204: "empty", 237: "empty", 245: "resume", 251: "panic"},
}


def role(symbol):
    for tag, parts in (
        ("queue", ("_RNvXs_", "8VecDequeTAhj20_", "5inner4Vote", "4Drop4drop")),
        ("guard", ("7DropperTAhj20_", "5inner4Vote")),
        ("value", ("13drop_in_placeNt", "5inner4Vote")),
        ("tuple", ("13drop_in_placeTAhj20_", "5inner4Vote")),
        ("tree", ("8BTreeMapAhj20_u", "4Drop4drop")),
        ("empty", ("8BTreeMap", "7Missingu")),
        ("next", ("8IntoIterAhj20_u", "10dying_next")),
        ("panic", ("9panicking16panic_in_cleanup",)),
    ):
        if all(part in symbol for part in parts):
            return tag
    return {"_rjem_sdallocx": "free", "_Unwind_Resume": "resume"}.get(symbol)


def build(units, *features):
    with TemporaryDirectory() as tmp:
        def compile_rs(*args):
            subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--target=x86_64-unknown-linux-gnu",
                            "-Copt-level=3", "-Coverflow-checks=yes", "-Csymbol-mangling-version=v0",
                            f"-Ccodegen-units={units}", "--out-dir", tmp, *args], cwd=HERE, check=True)

        lib = ("--crate-type=lib", "-Clinker-plugin-lto")
        compile_rs(*lib, "inner.rs")
        compile_rs(*lib, "ring.rs", "--extern", f"inner={tmp}/libinner.rlib",
                   *(f"--cfg={x}" for x in features))
        # Stop at saved ThinLTO objects. No executable or allocator library is required.
        compile_rs("--extern", f"ring={tmp}/libring.rlib", "-L", tmp, "--crate-type=cdylib",
                   "-Clto=thin", "-Csave-temps", "-Clinker=/usr/bin/true", "driver.rs")
        found = {}
        for file in Path(tmp).glob("driver.ring.*.o"):
            obj = Object(file.read_bytes())
            for names, sec, off, size in obj.functions():
                key = role(names[0])
                if key not in ("queue", "guard", "value", "tuple"):
                    continue
                require(key not in found, f"ambiguous {key}")
                rel = {at - off: (kind, obj.symbol(sym), add)
                       for at, (kind, sym, add) in obj.relocations(sec).items()
                       if off <= at < off + size}
                found[key] = names[0], obj.body(sec, off, size)[0], rel, obj.frame(sec, off)
        return found


def compare(va, src, dst, rel, names, slots):
    require(len(src) == len(dst), "extent")
    require(set(rel) == set(FIELDS[va]), "relocation set")
    patched = bytearray(src)
    for at, tag in FIELDS[va].items():
        kind, sym, add = rel[at]
        require(role(sym) == tag and sym == names.get(tag, sym), f"symbol +{at:#x}")
        indirect = tag in ("panic", "free")
        op = b"\xff\x15" if indirect else (b"\xe9" if (va, at) == (VOTE, 204) else b"\xe8")
        require(kind == (9 if indirect else 4) and add == -4, "kind/addend")
        require(src[at-len(op):at] == op and src[at:at+4] == bytes(4), "opcode/placeholder")
        field = dst[at:at+4]
        dest = va + at + 4 + int.from_bytes(field, "little", signed=True)
        if indirect:
            require(slots.get(dest) == hex(DEST[tag]), "relative slot")
        else:
            require(dest == DEST[tag], "direct destination")
        patched[at:at+4] = field
    require(patched == dst, "body outside fields")


def check(image, result, key, va):
    _, src, rel, frame = result[key]
    dst = image.body(va, image.fdes[va]["end"] - va)
    compare(va, src, dst, rel, {k: item[0] for k, item in result.items()}, image.slots)
    target = image.frame(va)
    for field in ("range", "cfa", "cie", "personality", "lsda", "sites", "types", "filters"):
        require(frame[field] == target[field], field)
    print(f"{key} {va:#x} length={len(src)} raw={sum(a == b for a,b in zip(src,dst))} "
          f"outside={len(src)-4*len(rel)} lsda={len(frame['lsda'])} sha256={sha256(src).hexdigest()}")
    for at, tag in FIELDS[va].items():
        start = at - (2 if tag in ("free", "panic") else 1)
        print(f"  {va+start:#x} {dst[start:at+4].hex()} {tag} -> {DEST[tag]:#x}")


def main():
    data = Path(TARGET).read_bytes()
    require(sha256(data).hexdigest() == SHA256, "node digest")
    image = Image(data, TARGET_NAMES)
    _, src, rel, _ = build(16)["queue"]
    require(len(src) == 516 and sha256(src).hexdigest() == ORIGINAL, "archived queue")
    roles = [role(rel[k][1]) for k in sorted(rel)]
    require(roles == "free tree empty tree free empty empty panic empty panic tuple panic "
                     "tuple guard resume panic panic".split(), "inline references")
    print(f"A 16 CGU queue={len(src)} sha256={ORIGINAL}")
    print(" ".join(f"{k:#x}:{role(rel[k][1])}" for k in sorted(rel)))
    mid = build(16, "extra")
    require(len(mid["queue"][1]) == 262, "intermediate size")
    require(sum(s == mid["tuple"][0] for _, s, _ in mid["queue"][2].values()) == 4, "tuple use")
    print("B 16 CGU extra queue=262 tuple calls=4")
    out = build(2, "extra")
    require(len(out["value"][1]) == 213, "inner control")
    print("C 2 CGU extra value=213")
    check(image, out, "queue", QUEUE)
    check(image, out, "guard", GUARD)
    tree = build(2, "extra", "force_tree")
    require("queue" not in tree, "unexpected stand-alone queue")
    print("D 2 CGU extra force_tree no standalone queue")
    check(image, tree, "value", VOTE)


if __name__ == "__main__":
    main()
