"""RE-002 #11390. Bind the two owning iterator drops to their cleanup chains."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uw  # noqa: E402

PRIOR = HERE.parent / "RE-001-i3929-row-stride-registers"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SOURCE = "27ad3bee74aa225da68a1b06c1602467cc54dabffea8aaaee7c77ee50a1b302a"
# Outer records differ in their tails. The inner records differ at the front.
CHAINS = {
    0: (0x59CE170, 0x594E120, 0x59556B0),
    4: (0x2824570, 0x277FF30, 0x2776E90),
}
OPEN = [59, 98, 111, 120, 178, 204, 243, 251, 274, 283, 292]
FREE, SLOW, PANIC, RESUME = 0x64DF4A0, 0x64E4CB8, 0x64DF4C0, 0x63F0A50


def check(ok, why):
    if not ok:
        raise ValueError(why)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def encode(doc):
    return (json.dumps(doc, default=bytes.hex, sort_keys=True, separators=(",", ":")) + "\n").encode()


def source(tail, rows):
    raw = (PRIOR / "probe.rs").read_bytes()
    check(digest(raw) == SOURCE, "row probe")
    text = raw.decode()
    # Replace the untyped middle in the pinned projection. Header keeps
    # the transaction vector at zero and the parent at byte 24.
    start = text.index('extern "C-unwind"')
    end = text.index("#[repr(C)]\nstruct Row", start)
    text = text[:start] + (HERE / "parent.rs").read_text() + "\n" + text[end:]
    text = text.replace("Vec<[u64; 4]>, Middle,", "Header<N>,")
    text = text.replace("fn main() {", "fn main() {\n    retain::<0>(); retain::<4>();")
    if tail:
        text = text.replace("Vec<Row<N>>);", "Vec<Row<N>>, [u64;N]);")
    if not rows:
        text = text.replace("Vec<Row<N>>", "Vec<Row<0>>")
    entries = "".join(
        f"\n    std::hint::black_box(std::ptr::drop_in_place::<std::vec::IntoIter<Owner<{n}>>> as *const ());"
        for n in CHAINS
    )
    return text.replace("fn main() {", "fn main() {" + entries)


def extract(objects):
    """Collect definitions once. Parent cleanup crosses codegen units."""
    functions = {}
    for obj in objects:
        for names, sec, pos, size in obj.functions():
            for name in names:
                check(name not in functions, "multiple definitions")
                functions[name] = obj, sec, pos, size

    def read(name):
        obj, sec, pos, size = functions[name]
        check(pos == 0 and obj.sh[sec][5] == size, "whole section")
        blob, spans = obj.body(sec, pos, size)
        fields = []
        for off, (kind, index, addend) in sorted(obj.relocations(sec).items()):
            symbol, _, section, _, _ = obj.syms[index]
            label = obj.text(symbol) or obj.section_name(section)
            fields.append([off, kind, addend, label])
        check(spans == tuple((f[0], 4) for f in fields), "field extent")
        return dict(symbol=name, code=blob.hex(), fields=fields, frame=obj.frame(sec, pos))

    def follow(row, index):
        return read(row["fields"][index][3].removeprefix(".text."))

    for name in functions:
        if "8IntoIter" not in name or "5OwnerKj" not in name or "4Drop4drop" not in name:
            continue
        n, = [n for n in CHAINS if f"5OwnerKj{n}_" in name]
        outer = read(name)
        owner = follow(outer, 0)
        vector = follow(owner, 4)
        parent = follow(owner, 1)
        timeout = follow(parent, 0)
        optional = follow(parent, 4)
        rows = follow(timeout, 4)
        step = follow(parent, 2)
        tree = follow(timeout, 2)
        yield str(n), [outer, owner, vector, parent, timeout, optional, rows, step, tree]


def build(tail=True, rows=True):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        folder = Path(tmp)
        path = folder / "probe.rs"
        path.write_text(source(tail, rows))
        subprocess.run([
            "rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
            "-Copt-level=3", "-Coverflow-checks=yes", "-Csymbol-mangling-version=v0",
            "-Clto=thin", "-Ccodegen-units=16", "-Csave-temps", "-Clinker=true",
            "--out-dir", str(folder), str(path),
        ], check=True)
        pairs = list(extract(uw.Object(f.read_bytes()) for f in sorted(folder.glob("probe.probe.*rcgu.o"))))
    check(len(pairs) == 2 and set(dict(pairs)) == {"0", "4"}, "two iterator instances")
    return json.loads(encode(dict(pairs)))


# FDEs in order after the original three: parent, timeout, optional QC,
# timeout rows, consuming iterator step, timeout tree.
PARENTS = {
    0: (0x5953E40, 0x59532F0, 0x5957530, 0x594D010, 0x51DDA90, 0x524E570),
    4: (0x2780350, 0x277FAF0, 0x27832D0, 0x277A560, 0x2448AA0, 0x247E180),
}
# Local calls (source row, relocation index, target row). Two tail calls
# from timeout and row cleanup use JMP. The others use CALL.
LINKS = (
    (0, 0, 1), (0, 2, 1), (1, 4, 2), (1, 1, 3),
    (3, 0, 4), (3, 2, 7), (3, 3, 7), (3, 4, 5),
    (4, 1, 7), (4, 2, 8), (4, 4, 6), (5, 1, 7), (6, 0, 8),
)


def check_links(chain, n):
    """Check the local calls without the capture, including repeated references."""
    check(len(chain) == 9, "chain length")
    tag = f"Kj{n}_"
    for row, role in zip(chain[3:], ("6Middle", "7Timeout", "2Qc", "4Rows", "10dying_next", "8BTreeMap"),
                         strict=True):
        check(role in row["symbol"] and tag in row["symbol"], "parent role")
    for caller, field, callee in LINKS:
        at, kind, addend, symbol = chain[caller]["fields"][field]
        prefix = ".text." if callee in (4, 5, 6) else ""
        check(symbol == prefix + chain[callee]["symbol"], "local callee")
        code = bytes.fromhex(chain[caller]["code"])
        check(kind == 4, "relocation kind")
        check(0 < at <= len(code) - 4 and addend == -4 and code[at:at+4] == bytes(4), "compiler field")
        check(code[at-1] == (0xE9 if callee == 8 else 0xE8), "local opcode")


def parent_records(target, n, chain):
    """Walk each side at its own field offsets. Only the four wide records agree."""
    parent, timeout, optional, rows, step, tree = PARENTS[n]
    layouts = (
        (443, 411, (115, 203, 327, 391, 425, 433, 439), (53, 116, 295, 359, 393, 401, 407),
         (timeout, FREE, step, step, optional, RESUME, PANIC)),
        (272, 262, (103, 151, 199, 229, 254, 262, 268), (45, 151, 204, 229, 244, 252, 258),
         (FREE, step, tree, FREE, rows, RESUME, PANIC)),
        (187, 187, (55, 167), (52, 167), (FREE, step)),
        (39, 39, (16, 34), (19, 35), (tree, FREE)),
    )
    for va, obj, (size, narrow, offsets, other, targets) in zip(PARENTS[n][:4], chain[3:7], layouts, strict=True):
        length = size if n else narrow
        code = bytes.fromhex(obj["code"])
        check(len(code) == size and target.fdes[va]["end"] == va + length, "parent extent")
        native = target.body(va, length)
        frame = json.loads(encode(target.frame(va)))
        fields = set()
        edges = []
        for row, at, pos, dest in zip(obj["fields"], offsets, offsets if n else other, targets, strict=True):
            off, kind, add, symbol = row
            check(at == off and add == -4 and code[off:off+4] == bytes(4), "compiler field")
            check(kind == (9 if dest in (FREE, PANIC) else 4), "relocation kind")
            if dest == FREE:
                check(symbol == "sdallocx", "external")
            elif dest == PANIC:
                check(symbol.endswith("panic_in_cleanup"), "cleanup panic")
            elif dest == RESUME:
                check(symbol == "_Unwind_Resume", "external")
            opcode = code[at-2:at] if kind == 9 else code[at-1:at]
            allowed = (b"\xff\x15", b"\xff\x25") if kind == 9 else (b"\xe8", b"\xe9")
            check(opcode in allowed and native[pos-len(opcode):pos] == opcode, "parent opcode")
            check(va + pos + 4 + struct.unpack_from("<i", native, pos)[0] == dest, "parent destination")
            edges.append([at, pos, dest])
            fields.update(range(at, at + 4))
        differences = uw.differences(obj["frame"], frame)
        for key in ("sites", "filters"):
            if obj["frame"][key] != frame[key]:
                differences.append(key)
        if n:
            check(not differences, "parent unwind")
            check(all(i in fields or x == y for i, (x, y) in enumerate(zip(code, native, strict=True))),
                  "parent fixed byte")
        yield dict(start=va, size=length, built=size, edges=edges, object_sha256=digest(code),
                   target_sha256=digest(native), unwind_differences=differences, sites=frame["sites"],
                   raw_equal=sum(x == y for x, y in zip(code, native)) if size == length else None,
                   fixed=size-len(fields) if n else None)

    # These two callees are endpoints, not part of the parent match.
    for va, size, obj in zip((step, tree), (938, 849), chain[7:], strict=True):
        code = bytes.fromhex(obj["code"])
        check(len(code) == size and target.fdes[va]["end"] == va + size, "map extent")
        native = target.body(va, size)
        excluded = set()
        offsets = (394, 454, 856, 904, 911, 917, 926, 932) if va == step else (51, 694, 785, 828, 835, 841)
        for i, ((off, kind, add, sym), at) in enumerate(zip(obj["fields"], offsets, strict=True)):
            check(off == at and add == -4 and code[off:off+4] == bytes(4), "compiler field")
            if i < 4:
                check(kind == 9 and sym == "sdallocx", "map free")
            elif i % 2:
                check(kind == 9 and sym.endswith("13unwrap_failed"), "map panic")
            else:
                check(kind == 2 and sym.startswith("anon."), "map source location")
            excluded.update(range(off, off+4))
        delta = [i for i, (a, b) in enumerate(zip(code, native, strict=True)) if a != b and i not in excluded]
        check(len(delta) == (766 if va == step else 14), "map comparison")
        yield dict(start=va, size=size, built=size, object_sha256=digest(code), target_sha256=digest(native),
                   raw_equal=sum(x == y for x, y in zip(code, native)), fixed=None,
                   unequal_outside_object_fields=len(delta),
                   unwind_differences=uw.differences(obj["frame"], json.loads(encode(target.frame(va)))))


def verify(target, chains):
    check(set(chains) == {"0", "4"}, "chain keys")
    prior = (PRIOR / "bodies.bin").read_bytes()
    check(len(prior) == 608, "owner archive")
    for slot, callee in ((FREE, 0x635DE30), (SLOW, 0x5A8E7C0), (PANIC, 0x1680CAB)):
        check(target.slots[slot] == hex(callee), "loader slot")
    records = []
    for n, (outer, owner, vector) in CHAINS.items():
        chain = chains[str(n)]
        check_links(chain, n)
        caller, element, cleanup = chain[:3]
        tag = f"Kj{n}_"
        check("8IntoIter" in caller["symbol"] and "5Owner" + tag in caller["symbol"], "iterator type")
        check("5Owner" + tag in element["symbol"] and "drop_in_place" in element["symbol"], "owner type")
        check("3Vec" in cleanup["symbol"] and "3Row" + tag in cleanup["symbol"], "vector type")
        iterator = bytes.fromhex(caller["code"])
        stride = 400 + 8 * n
        for pos in (0x39, 0x59, 0x88, 0xA8):
            check(struct.unpack_from("<I", iterator, pos)[0] == stride, "outer stride")
        factor, = struct.unpack_from("<Q", iterator, 0x1D)
        check(factor * (stride // 16) % (1 << 64) == 1, "stride constant")

        # Targets are checked as destinations only. Leave all ET_REL placeholders untouched.
        edges = [
            [(65, owner), (106, FREE), (144, owner), (176, FREE), (184, RESUME), (190, PANIC)],
            list(zip((32, 41, 80, 168, 196, 204, 247, 255, 300) if n else
                     (32, 41, 76, 162, 190, 198, 237, 245, 300),
                     (FREE, 0x2780350 if n else 0x5953E40, SLOW, FREE, vector, PANIC, FREE, RESUME, PANIC))),
            list(zip((52, 136, 187, 196, 252) if n else (49, 132, 179, 188, 236),
                     (SLOW, FREE, FREE, RESUME, PANIC))),
        ]
        for va, length, obj, expected in zip(CHAINS[n], (194, 304, 256 if n else 240),
                                              (caller, element, cleanup), edges, strict=True):
            body = bytes.fromhex(obj["code"])
            check(va + len(body) == target.fdes[va]["end"] == va + length, "FDE extent")
            native = target.body(va, length)
            frame = json.loads(encode(target.frame(va)))
            check(not uw.differences(obj["frame"], frame), "unwind record")
            for key in ("sites", "filters"):
                check(obj["frame"][key] == frame[key], "exception entries")
            fields = set()
            for (at, kind, add, symbol), (position, dest) in zip(obj["fields"], expected, strict=True):
                check(at == position and add == -4 and body[at:at+4] == bytes(4), "compiler field")
                check(kind == (9 if dest in (FREE, PANIC, SLOW) else 4), "relocation kind")
                if dest in (owner, vector):
                    child = element if dest == owner else cleanup
                    check(symbol == child["symbol"] and body[at-1] == 0xE8, "local callee")
                elif dest in (FREE, SLOW, RESUME):
                    check(symbol == {FREE: "sdallocx", SLOW: "slow", RESUME: "_Unwind_Resume"}[dest], "external")
                elif dest == PANIC:
                    check(symbol.endswith("panic_in_cleanup"), "cleanup panic")
                else:
                    check("6Middle" + tag in symbol and "4Drop4drop" in symbol, "middle type")
                check(va + at + 4 + struct.unpack_from("<i", native, at)[0] == dest, "node edge")
                fields.update(range(at, at + 4))
            fixed = [i for i in range(length) if body[i] != native[i] and i not in fields]
            check(fixed == (OPEN if va == 0x594E120 else []), "fixed-byte differences")
            if va == owner:
                check(body == (prior[:304] if n else prior[304:]), "owner code changed")
            records.append(dict(start=va, size=length, raw_equal=sum(x == y for x, y in zip(body, native)),
                                fixed=length-len(fields), fixed_differences=fixed, edges=expected,
                                object_sha256=digest(body), target_sha256=digest(native), sites=frame["sites"]))
        records.extend(parent_records(target, n, chain))
    return records


def perturb(target, chains):
    def reject(sample, expected):
        try:
            verify(target, sample)
        except ValueError as err:
            check(str(err) == expected, "unexpected rejection: " + str(err))
            return
        raise ValueError("accepted " + expected)

    for key in ("0", "4"):
        peer = chains["4" if key == "0" else "0"]
        for index, position, _ in LINKS:
            sample = copy.deepcopy(chains)
            sample[key][index]["fields"][position][3] = peer[index]["fields"][position][3]
            reject(sample, "local callee")
        for i, obj in enumerate(chains[key]):
            for j in range(len(obj["fields"])):
                sample = copy.deepcopy(chains)
                sample[key][i]["fields"][j][2] = -3
                reject(sample, "compiler field")
            if i >= 3:
                if key == "4" and i < 7:
                    sample = copy.deepcopy(chains)
                    sample[key][i]["frame"]["cfa"] = ""
                    reject(sample, "parent unwind")
                    sample = copy.deepcopy(chains)
                    body = bytearray.fromhex(obj["code"])
                    body[0] ^= 1
                    sample[key][i]["code"] = body.hex()
                    reject(sample, "parent fixed byte")
                continue
            for field in ("cfa", "lsda"):
                sample = copy.deepcopy(chains)
                frame = sample[key][i]["frame"]
                data = bytearray.fromhex(frame[field])
                data[0] ^= 1
                frame[field] = data.hex()
                reject(sample, "unwind record")
        sample = copy.deepcopy(chains)
        sample[key][0]["code"] = peer[0]["code"]
        reject(sample, "outer stride")
    print("rejected 26 crossed call edges, 104 wrong addends, 16 damaged unwind fields,"
          " 4 wrong opcodes and 2 wrong strides")


def replay(rebuild):
    chains = json.loads((HERE / "compiler.json").read_bytes())
    if rebuild:
        for _ in range(2):
            check(build() == chains, "compiler replay")
        print("two fresh builds reproduced 18 unplaced bodies, fields and unwind records")
        short = build(tail=False)
        narrow = build(rows=False)
        for k in ("0", "4"):
            for i in range(3):
                outer = chains["0" if i == 0 else k][i]
                inner = chains[k if i == 0 else "0"][i]
                check(short[k][i]["code"] == outer["code"], "tail control")
                check(narrow[k][i]["code"] == inner["code"], "row control")
        print("no tail: only the wide iterator changed to the narrow body")
        print("no row prefix: only the wide owner and vector changed to the narrow bodies")
    target = uw.load_target()
    check(uw.SHA256 == SHA, "node #115")
    records = verify(target, chains)
    check((HERE / "records.json").read_bytes() == encode(records), "record replay")
    for r in records:
        if r["fixed"] is None:
            print(hex(r["start"]), "open", r["built"], "built,", r["size"], "in #115")
        else:
            print(hex(r["start"]), "raw", r["raw_equal"], "/", r["size"],
                  "fixed", r["fixed"] - len(r.get("fixed_differences", [])), "/", r["fixed"], "unwind equal")
    perturb(target, chains)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    files = ["README.md", "compiler.json", "offline.log", "parent.rs", "records.json", "verify.py"]
    manifest = "".join(f"{digest((HERE / f).read_bytes())}  {f}\n" for f in files)
    check((HERE / "MANIFEST.sha256").read_bytes() == manifest.encode(), "evidence manifest")
    replay(args.rebuild)
