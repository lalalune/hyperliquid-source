"""RE-011 #3922. Check the named bytes visitor in two ThinLTO builds. MIT."""
import argparse
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, "research/work-items/RE-011-i3922-using-big-blocks")
from verify import direct, digest, readers, require, unwind
from key import measure, name
import byte_progress
import vaults_registry_i3925 as registry

HERE = Path(__file__).resolve().parent
BIN, DOC = HERE / "visitor.bin", HERE / "records.json"
A, WRAPPER, FORMAT = 0x1707920, 0x16ffb20, 0x174c790
# ELF VAs observed in the visitor, including both Expected vtable methods.
DEST = {
    "<&str as Expected>::fmt": 0x5c4f180,
    "<<at_1707920::ParamsObject as Deserialize>::__Visitor as Expected>::fmt": 0x174c790,
    "<Deserializer<StrRead>>::peek_error": 0x16ffc80,
    "<MapAccess<_> as MapAccess>::has_next_key::<StrRead>": 0x17053a0,
    "<StrRead as Read>::parse_str": 0x5c56b60,
    "<MapAccess<StrRead> as MapAccess>::next_value::<IgnoredAny>": 0x16ff3c0,
    "<PhantomData<Bytes> as DeserializeSeed>::deserialize::<&mut Deserializer<StrRead>>": 0x1702c60,
    "<SeqAccess<_> as SeqAccess>::has_next_element::<StrRead>": 0x1705620,
    "<Deserializer<StrRead>>::end_seq": 0x1700ad0,
    "drop_in_place::<Error>": 0x1704360,
    "<&str as Display>::fmt": 0x16c7ba0,
    "<Error as Error>::custom::<Arguments>": 0x1742090,
    "<Deserializer<StrRead>>::end_map": 0x1700a10,
    "_rjem_je_sdallocx": 0x635de30,
    "<Error as Error>::invalid_length": 0x173d830,
    "<Deserializer<StrRead>>::peek_invalid_type": 0x17006b0,
    "<Error>::fix_position::<<Deserializer<StrRead>>::fix_position::{closure#0}>": 0x173ed60,
    "panic_const_add_overflow": 0x1681da0,
    "panic_const_sub_overflow": 0x1681e40,
    "_Unwind_Resume": 0x63f0a50,
    "drop_in_place::<Result<at_1707920::ParamsObject, Error>>": 0x1704150,
    "panic_in_cleanup": 0x1680cab,
}
DATA = {1061: 0x47e5b2, 1112: 0x4325c4, 1493: 0x640bf58, 1500: 0x640bf08,
        1542: 0x47e5b2, 1593: 0x43351a, 1666: 0x640c180, 1718: 0x640c070,
        1733: 0x640c070, 1746: 0x640c168, 1759: 0x640c150, 1772: 0x640c150, 1787: 0x640c168}


def bound(model, code, image):
    edges = readers.match(model, code, A, image)
    return edges and len(edges) == 39 and dict(edges) == DEST and all(
        DEST.get(role) == address for role, address in edges)


def linked(funcs, owner, off):
    obj, _, sec, pos, _ = owner
    _, index, _ = obj.relocations(sec)[pos+off]
    text, _, sh, value, _ = obj.syms[index]
    if sh:
        child, = [f for f in funcs if f[0] is obj and f[2:4] == (sh, value)]
    else:
        child, = [f for f in funcs if obj.text(text) in f[1]]
    return child


def helper(f, a, image, target):
    obj, names, section, pos, size = f
    if a not in (0x16ffc80, 0x16c7ba0, 0x173ed60):
        return measure(f, a, image, target)[0]
    body, mask = obj.body(section, pos, size)
    code = image.read(a, image.fdes[a]-a, ".text")
    want, have = target.frame(a), obj.frame(section, pos)
    out = dict(start=a, symbol=name(names[0]), source_body_sha256=digest(body),
               target_body_sha256=digest(code), bytes=size, target_length=len(code),
               frame_differences=unwind.differences(have, want))
    if a == 0x16ffc80:
        require((size, len(code)) == (207, 102), "peek_error extents")
        return out
    require(out["frame_differences"] == ["cfa"] and have["sites"] == want["sites"]
            and have["filters"] == want["filters"], "CFA-only discrepancy")
    fields = [dict(offset=k, width=w, kind=obj.relocations(section)[pos+k][0], addend=obj.relocations(section)[pos+k][2]) for k, w in mask]
    stats = byte_progress.compare(body, code, fields)
    require(stats["relocation_qualified"], "helper body")
    out.update(stats, relocations=fields, source_cfa=have["cfa"].hex(), target_cfa=want["cfa"].hex())
    return out


def negative(d):
    candidates = []
    for path in (d / "without").glob("visitor.visitor*.rcgu.o"):
        obj = unwind.Object(path.read_bytes())
        for names, sec, pos, n in obj.functions():
            if any("at_1707920" in s and "18deserialize_struct" in s for s in names):
                body, mask = obj.body(sec, pos, n)
                require(n == 1939 and len(mask) == 49, "context control")
                candidates.append(dict(bytes=n, fields=len(mask), sha256=digest(body)))
    result, = candidates
    return result


def extract(d, image, target):
    files = d / "objects"
    require((d / "visitor.rs").read_bytes() == (HERE / "visitor.rs").read_bytes(), "input")
    rows = list(readers.Objects(files).functions())
    model, = [m for m in rows if readers.stated(m["role"]) == A]
    objects = [unwind.Object(p.read_bytes()) for p in sorted(files.glob("*.o"))]
    funcs = [(obj, *f) for obj in objects for f in obj.functions()]
    def select(token):
        f, = [f for f in funcs if any("at_1707920" in s and token in s for s in f[1])]
        return f
    wrapper = select("10from_trait")
    root = linked(funcs, wrapper, 77)
    require(root == select("18deserialize_struct"), "caller binding")
    row, body, code = measure(root, A, image, target)
    require(len(body) == 1973 and len(row["sites"]) == 22 and len(row["relocations"]) == 50,
            "visitor bounds")
    require(model["body"] == body.hex() and bound(model, code, image), "visitor edges/data")
    require(not readers.maps.same(model, code[:-1]), "short body")
    require(not readers.maps.same(dict(model, fields=model["fields"][1:]), code), "omitted field")
    children = {WRAPPER: wrapper, FORMAT: select("8Expected")}
    # Follow the compiler references to the actual local definitions.
    for f, r in zip(model["fields"], row["relocations"], strict=True):
        require(all(f[k] == r[k] for k in ("offset", "kind", "addend")) and r["addend"] == -4,
                "unplaced RELA")
        k = r["offset"]
        ref = A+k+4+struct.unpack_from("<i", code, k)[0]
        dest = image.relative[ref] if f["kind"] == 9 else ref
        require(dest == (DEST[f["role"]] if "role" in f else DATA[k]), "reference")
        r.update(f, reference=ref, destination=dest)
        if f["kind"] != 9 and "role" in f and dest != 0x63f0a50:
            child = linked(funcs, root, k)
            require(children.setdefault(dest, child) == child, "split binding")
        bad = bytearray(code)
        wrong = 0x1700a10 if k == 512 else ref + 8
        struct.pack_into("<i", bad, k, wrong-A-k-4)
        require(readers.maps.same(model, bad) and not bound(model, bad, image), f"redirect {k}")
    require(len(children) == 16, f"definitions {len(children)}")
    for addr, who in [(FORMAT, " as Expected>::fmt"), (WRAPPER, "from_trait::")]:
        m, = [m for m in rows if "at_1707920" in m["role"] and who in m["role"]]
        b = image.read(addr, image.fdes[addr]-addr, ".text")
        edges = readers.match(m, b, addr, image)
        require(edges is not None, "caller/formatter")
        if addr == FORMAT:
            require(readers.text_of(m) == "struct ParamsObject", "type name")
        else:
            require(all(v == (A if role == model["role"] else DEST[role]) for role, v in edges),
                    "wrapper references")
    helpers = [helper(f, a, image, target) for a, f in sorted(children.items())]
    return dict(target_sha256=readers.SHA, records=[row], helpers=helpers, without=negative(d),
                poll=direct(image, 0x16b3dd0, WRAPPER, 1),
                wrapper=direct(image, WRAPPER, A, 1),
                bytes_calls=direct(image, A, 0x1702c60, 2)), body


def register(row):
    ident = "node115-fp-i3922-send-raw-visitor-1707920"
    for w in registry.load()["windows"]:
        if w["target"] == "node115" and w["start"] < row["end"] and A < w["end"]:
            require(w["id"] == ident and w["source"]["body_sha256"] == row["source_body_sha256"],
                    f"already registered: {w['id']}")
    source, proof = [str(p.relative_to(Path.cwd())) for p in (BIN, DOC)]
    w = dict(id=ident, component="evm-rpc", target="node115", start=A, end=row["end"],
             label="eth_sendRawTransaction ParamsObject visitor for bytes (0x1707920)",
             target_body_sha256=row["target_body_sha256"],
             source=dict(path=source, encoding="binary", offset=0, body_sha256=row["source_body_sha256"]),
             source_kind="Rust derived named request reader, unplaced ThinLTO object",
             boundary_basis="Whole node #115 FDE, 22 LSDA rows and caller checked in verify.py",
             evidence=proof, relocations=dict(path=proof, pointer=["records", 0, "relocations"]))
    registry.upsert_windows([w], shard="research/byte-windows/fp-evm-rpc.json",
                            evidence={p: digest(Path(p).read_bytes()) for p in (source, proof)})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    require(args.first.resolve() != args.second.resolve(), "distinct builds")
    readers.EARLIER.clear()
    image, target = readers.Image(), unwind.load_target()
    proof, body = extract(args.first, image, target)
    require((proof, body) == extract(args.second, image, target), "build drift")
    data = (json.dumps(proof, indent=2, sort_keys=True)+"\n").encode()
    if args.write:
        DOC.write_bytes(data)
        BIN.write_bytes(body)
    require(DOC.read_bytes() == data and BIN.read_bytes() == body, "packet drift")
    print("RE-011 #3922 node #115", readers.SHA)
    for k in ("poll", "wrapper", "bytes_calls"):
        print(k, *map(hex, proof[k]))
    for r in proof["records"] + proof["helpers"]:
        print(hex(r["start"]), r["bytes"], r.get("target_length", r["bytes"]),
              r.get("raw_equal_bytes", "-"), len(r.get("relocations", [])),
              r.get("frame_differences", []), r["source_body_sha256"], r["symbol"])
    print("without skipped owner", proof["without"])
    row, = proof["records"]
    print("FDE CIE LSDA rows", hex(row["fde"]), hex(row["cie"]), hex(row["lsda"]), len(row["sites"]))
    print("two builds equal, 50 redirected references rejected, short frame/body, opcode and omitted field rejected")
    if args.register:
        register(row)
