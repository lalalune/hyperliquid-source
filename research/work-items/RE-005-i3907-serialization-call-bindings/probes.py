"""Independent rustc inputs for the #115 cleanup comparisons. Never run the output."""
from pathlib import Path
import runpy
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = HERE.parent
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as elf  # noqa: E402
from byte_progress import digest, require  # noqa: E402

OWNER = WORK / "RE-008-node115-consensus-writer-depth"
JOIN = WORK / "RE-005-node115-serialization-heartbeat-bindings"
RUST = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes"]
PREFIX, SNAP, GROUP_DROP, PREFIX_DROP, OUTER_DROP = 0x2CF04A0, 0x2702800, 0x2E064E0, 0x2781DA0, 0x2784440
PENDING, PARENT, PAIR, BLOCK = 0x4F353A0, 0x4F34080, 0x4F35D10, 0x4F35B70


def pinned(folder, name, sha):
    data = (folder / name).read_bytes()
    require(digest(data) == sha, f"input changed: {name}")
    return data


def objects(folder, pattern):
    for path in sorted(folder.glob(pattern)):
        obj = elf.Object(path.read_bytes())
        for names, i, off, n in obj.functions():
            if off == 0 and len(obj.section(i)) == n:
                yield obj, i, names[0]


def local(obj, section, pos, part):
    kind, ref, add = obj.relocations(section)[pos]
    _, _, index, value, _ = obj.syms[ref]
    require((kind, add, value) == (4, -4, 0) and index and part in obj.symbol(ref), "local callee")
    return index


def pending(tmp, cache):
    """Compile an owning envelope, including the two words preceding the data."""
    pinned(OWNER, "Cargo.toml", "8f135cba7a25e7fd322a0117afce6dd24c9442b03faa04de41179d01eb6bfab7")
    pinned(OWNER, "Cargo.lock", "b8aaeb5dc9c40d9e544d13169f37db9b472533a3e1ea308e24cf719da72993ef")
    src = pinned(OWNER, "cleanup.rs", "6688e2eb81dc5947258d7644384dec30d164dc25554814a5ef661ba1a995760f")
    (tmp / "joined.rs").write_bytes(src + b"\n" + (HERE / "pending.rs").read_bytes())
    subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--offline", "--release", "-j2",
                    "--manifest-path", str(OWNER / "Cargo.toml"), "--target-dir", str(cache),
                    "-p", "tikv-jemallocator"], cwd=ROOT, check=True)
    deps = cache / "release/deps"
    allocator, = deps.glob("libtikv_jemallocator-*.rlib")
    subprocess.run(RUST + ["-Ldependency=" + str(deps), "--extern", "tikv_jemallocator=" + str(allocator),
                    "--target=x86_64-unknown-linux-gnu", "-Ccodegen-units=16", "-Clto=thin", "-Csave-temps",
                    "--crate-type=cdylib", "--crate-name=cleanup", "joined.rs"], cwd=tmp, check=True)
    (o, i), = [(o, i) for o, i, name in objects(tmp, "cleanup.cleanup.*.rcgu.o")
               if "drop_in_place$LT$cleanup..Pending$GT$" in name]
    parent = local(o, i, 37, "cleanup..Parent$")
    option = "option..Option$LT$$LP$cleanup..Block$C$cleanup..Qc$RP$"
    pair = local(o, i, 59, option)
    block, = [sec for names, sec, _, _ in o.functions()
              if "drop_in_place$LT$cleanup..Block$GT$" in names[0]]
    require(local(o, i, 77, option) == pair and
            local(o, pair, 48, "cleanup..Parent$") == local(o, block, 40, "cleanup..Parent$") == parent,
            "cleanup paths disagree")
    return {va: (o, sec) for va, sec in [(PENDING, i), (PARENT, parent), (PAIR, pair), (BLOCK, block)]}


def groups(code):
    """Move the existing prefix to its own rlib with a concrete SliceReader entry."""
    src = code[:code.index("pub struct Snapshot")]
    src = src.replace("fn main()", "pub fn roots()").replace(
        " black_box(Snapshot::decode::<SliceReader> as *const ());", "")
    src = src.replace("Prefix::decode::<SliceReader>", "Prefix::read")
    top, body = src.split("impl Decode for Prefix {")
    body = body.replace("fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>)",
                        "pub fn read(d: &mut DecoderImpl<SliceReader, Configuration>)")
    return top + "impl Prefix {" + body


def linked_call(image, caller, pos, callee):
    buf = image.body(caller, image.frame(caller)["range"])
    displacement, = struct.unpack_from("<i", buf, pos)
    require(buf[pos-1] == 0xE8 and caller + pos + 4 + displacement == callee, "linked call")


def heartbeat(tmp, drain=True):
    """Test one real ThinLTO link for the two optional-stakes cleanup sites."""
    pinned(JOIN, "join.py", "8ba16615c000523ed7510f50146b1df7812f3577fd79c80b7c6a60f34f7d800f")
    join = runpy.run_path(str(JOIN / "join.py"))
    join["build"](tmp, 5)
    # The original joint build has just one section for all four calls.
    single = list(objects(tmp, "node.node.*.rcgu.o"))
    (p, pi), = [(o, i) for o, i, name in single if "6Prefix" in name and "6Decode6decode" in name]
    (s, si), = [(o, i) for o, i, name in single if "8Snapshot" in name and "6Decode6decode" in name]
    require(p is s and local(p, pi, 705, "5Group") == local(p, pi, 723, "5Group") ==
            local(s, si, 645, "5Group"), "single crate control")

    source = groups((tmp / "snapshot.rs").read_text())
    outer = (HERE / "outer.rs").read_text()
    if drain:
        source += """
#[inline(never)]
pub fn drain(it: &mut std::collections::btree_set::IntoIter<Key>) -> Option<Key> {
    it.next()
}
"""
    else:
        outer = outer.replace("    black_box(groups::drain as *const ());", "")
    (tmp / "groups.rs").write_text(source)
    (tmp / "outer.rs").write_text(outer)
    (tmp / "cases.rs").write_bytes((HERE / "cases.rs").read_bytes())
    out = tmp / "split"
    out.mkdir()
    flags = RUST + ["-Csymbol-mangling-version=v0", "-Crelocation-model=pie", "-Ccodegen-units=5",
                    "--out-dir", "split"]
    for lib in ("bincode_fork", "support", "jem_shim", "options"):
        flags += ["--extern", f"{lib}=lib{lib}.rlib"]
    subprocess.run(flags + ["--crate-type=rlib", "-Cembed-bitcode=yes", "groups.rs"], cwd=tmp, check=True)
    subprocess.run(flags + ["--crate-type=bin", "--crate-name=node", "--extern", "groups=split/libgroups.rlib",
                            "-Ldependency=.", "-Ldependency=split", "-Clto=thin", "-Csave-temps", "outer.rs"],
                   cwd=tmp, check=True)
    inner = list(objects(out, "node.groups.*.rcgu.o"))
    outer = list(objects(out, "node.node.*.rcgu.o"))
    targets = {}
    for va, scope, role in [(PREFIX, inner, "6Prefix4read"), (SNAP, outer, "8Snapshot4read"),
                            (PREFIX_DROP, outer, "drop_in_placeNt"), (GROUP_DROP, inner, "6option6Option"),
                            (OUTER_DROP, outer, "6option6Option")]:
        matches = [f for f in scope if role in f[2]]
        if va in (GROUP_DROP, OUTER_DROP):
            matches = [f for f in matches if "5Group" in f[2] and "drop_in_place" in f[2]]
        if va == PREFIX_DROP:
            matches = [f for f in matches if "6Prefix" in f[2]]
        targets[va], = matches
    if not drain:
        return {va: len(o.section(i)) for va, (o, i, _) in targets.items()}

    # Only the independent test runner executes. The inspected link stays data.
    subprocess.run(flags + ["--test", "--extern", "groups=split/libgroups.rlib",
                            "-Ldependency=.", "-Ldependency=split", "outer.rs"], cwd=tmp, check=True)
    subprocess.run([str(out / "outer"), "--test-threads=1"], cwd=tmp, check=True)
    link = elf.Image((out / "node").read_bytes())
    addresses = {va: link.symbols[name] for va, (_, _, name) in targets.items()}
    require(len(set(addresses.values())) == len(targets), "folded cleanup")
    for va, (o, i, _) in targets.items():
        local_va = addresses[va]
        body, fields = o.body(i, 0, len(o.section(i)))
        require(link.frame(local_va)["range"] == len(body) and
                elf.same_code(body, fields, link.body(local_va, len(body))), "linked body")
    for va, pos, dst in [(SNAP, 24, PREFIX), (SNAP, 645, OUTER_DROP), (SNAP, 838, PREFIX_DROP),
                         (PREFIX_DROP, 15, OUTER_DROP), (PREFIX, 705, GROUP_DROP), (PREFIX, 723, GROUP_DROP)]:
        o, i, _ = targets[va]
        kind, ref, add = o.relocations(i)[pos]
        child, sec, name = targets[dst]
        require((kind, add, o.symbol(ref)) == (4, -4, name), "link symbol")
        if va != SNAP or dst != PREFIX:
            require(child is o and o.syms[ref][2] == sec, "wrong local cleanup")
        linked_call(link, addresses[va], pos, addresses[dst])
    # The range literal originates in a different codegen unit. Read all
    # six literals at the actual addresses selected by this probe's linker.
    p, i, _ = targets[PREFIX]
    pc = addresses[PREFIX]
    data, gaps = {}, {}
    for pos, (kind, ref, add) in p.relocations(i).items():
        if kind == 2:
            size = {473: 72, 606: 101}.get(pos, 16)
            addr = pc + pos + 4 + struct.unpack("<i", link.body(pc + pos, 4))[0]
            at = link._offset(".rodata", addr)
            data[pos] = link.data[at:at+size]
        if pos in (161, 432):
            require(("5Group" if pos == 161 else "7members") in p.symbol(ref), "prefix helper")
            gaps[pos] = len(p.section(p.syms[ref][2]))
    return {va: (o, i) for va, (o, i, _) in targets.items()}, addresses, data, gaps
