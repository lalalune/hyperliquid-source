"""Compare the Pc rmp serializers of the probe with node #115 0x2bbb0b0 and 0x2bbb250 (partial: 8 bytes differ in each).

census.py                 verify census.json and bodies.bin against the authenticated capture
census.py --write BUILD   select both bodies from build.sh output (BUILD/u16)
"""
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, require  # noqa: E402

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REL = HERE.relative_to(ROOT).as_posix()
helper = runpy.run_path(str(HERE.parent / "RE-002-i3929-serde-content-visitor-census/census.py"))
SYMBOL = "_ZN7deps_pc1_68_$LT$impl$u20$serde_core..ser..Serialize$u20$for$u20$deps_pc..Pc$GT$9serialize"
# Target start, length, writer the serializer is instantiated for.
TARGETS = ((0x2BBB0B0, 403, "rmp_serde::Serializer over a borrowed writer (to_vec_named path)"),
           (0x2BBB250, 680, "rmp_serde::Serializer<Vec<u8>> owned buffer (one_buffered path)"))
NAMES = ["p", "P", "c"]
# Copies of the same shape elsewhere in node 115 (identical apart from call and rip-relative displacements):
# copy start, primary start, component, caller chain read from the target.
COPIES = ((0x537EBF0, 0x2BBB0B0, "abci", "collect_seq 0x52a53b0 called from S323 copy 2 (0x537f140)"),
          (0x537E940, 0x2BBB250, "abci", "collect_seq 0x52a53b0 called from S323 copy 2 (0x537f140)"),
          (0x3694D30, 0x2BBB0B0, "exchange",
           "collect_seq 0x418d3e0 <- e/er struct 0x37bb4f0 <- exchange 22-field Locus record 0x3699a90"),
          (0x3695200, 0x2BBB250, "exchange",
           "collect_seq 0x418d3e0 <- e/er struct 0x37bb4f0 <- exchange 22-field Locus record 0x3699a90"))


def digest(data):
    return sha256(data).hexdigest()


def image():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == NODE, "target digest")
    text, _, _, frames = helper["load_node115_elf"](data)
    return data, text["offset"] - text["address"], frames


def loaded(data, address, length):
    phoff, phnum = struct.unpack_from("<Q", data, 32)[0], struct.unpack_from("<H", data, 56)[0]
    for i in range(phnum):
        kind, _, offset, vaddr, _, filesz, _, _ = struct.unpack_from("<IIQQQQQQ", data, phoff + 56 * i)
        if kind == 1 and vaddr <= address and address + length <= vaddr + filesz:
            return data[offset + address - vaddr:offset + address - vaddr + length]
    return b""


def field_names(data, shift, start, rels):
    """One-byte keys passed as (lea rsi, [rip+X]; mov edx, 1) to the msgpack string writer."""
    found = []
    for offset, kind, addend in rels:
        at = start + offset
        if kind == 2 and data[at + shift - 3:at + shift] == bytes.fromhex("488d35") \
                and data[at + shift + 4:at + shift + 9] == bytes.fromhex("ba01000000"):
            disp = int.from_bytes(data[at + shift:at + shift + 4], "little", signed=True)
            found.append(loaded(data, at + 4 + disp, 1).decode())
    if not found:
        # Inlined into a Vec writer: mov byte [rcx+rsi], 0xa1 (fixstr of length 1), then the key byte.
        body = data[start + shift:start + shift + frame_size(data, start)]
        imms = [body[i + 3] for i in range(len(body) - 3) if body[i:i + 3] == bytes.fromhex("c60431")]
        found = [chr(b) for a, b in zip(imms, imms[1:]) if a == 0xA1]
    return found


def frame_size(data, start):
    sizes = dict((a, n) for a, n, _ in TARGETS)
    return sizes.get(start) or next(sizes[of] for a, of, _, _ in COPIES if a == start)


def bodies(build):
    found = {}
    for path in sorted((Path(build) / "u16/release/deps").glob("pc-*.o")):
        for names, body, rels in helper["object_functions_xindex"](path.read_bytes()):
            for n in names:
                if n.startswith(SYMBOL):
                    found[len(body)] = (n, bytes(body), tuple(rels))
    return found


def fields(rels):
    return [dict(offset=o, width=4, kind=k, addend=a) for o, k, a in rels]


def select(build):
    data, shift, frames = image()
    found, blob, records = bodies(build), bytearray(), []
    for start, size, writer in TARGETS:
        require(frames.get(start) == start + size and size in found, "complete FDE and probe body of equal length")
        symbol, body, rels = found[size]
        target = data[start + shift:start + shift + size]
        res = compare(body, target, fields(rels))
        records.append(dict(
            start=start, end=start + size, symbol=symbol, writer=writer, source_offset=len(blob),
            source_body_sha256=digest(body), target_body_sha256=digest(target),
            raw_equal_bytes=res["raw_equal_bytes"], relocation_qualified=res["relocation_qualified"],
            non_relocation_difference_offsets=res["non_relocation_difference_offsets"],
            target_field_names=field_names(data, shift, start, rels), relocations=fields(rels)))
        blob += body
    doc = dict(target_sha256=NODE, bodies_sha256=digest(bytes(blob)), records=records)
    doc["copies"] = copy_records(doc, bytes(blob))
    return bytes(blob), doc


def copy_records(doc, blob):
    """Compare each copy with the probe body already selected for its primary (one compiled body, other callees)."""
    data, shift, frames = image()
    prim = {r["start"]: r for r in doc["records"]}
    out = []
    for start, of, component, chain in COPIES:
        r = prim[of]
        size = r["end"] - r["start"]
        require(frames.get(start) == start + size, "complete FDE of the primary's length")
        body = blob[r["source_offset"]:r["source_offset"] + size]
        target = data[start + shift:start + shift + size]
        res = compare(body, target, r["relocations"])
        rels = tuple((f["offset"], f["kind"], f["addend"]) for f in r["relocations"])
        out.append(dict(
            start=start, end=start + size, primary=of, component=component, caller_chain=chain,
            source_offset=r["source_offset"], source_body_sha256=r["source_body_sha256"],
            target_body_sha256=digest(target), raw_equal_bytes=res["raw_equal_bytes"],
            relocation_qualified=res["relocation_qualified"],
            non_relocation_difference_offsets=res["non_relocation_difference_offsets"],
            target_field_names=field_names(data, shift, start, rels), relocations=r["relocations"]))
    return out


def verify(doc, blob):
    data, shift, frames = image()
    require(doc["target_sha256"] == NODE and digest(blob) == doc["bodies_sha256"], "stored digests")
    require([(r["start"], r["end"] - r["start"]) for r in doc["records"]] == [t[:2] for t in TARGETS], "scope")
    out = []
    for r in doc["records"]:
        a, b = r["start"], r["end"]
        require(frames.get(a) == b, "complete FDE")
        body, target = blob[r["source_offset"]:r["source_offset"] + b - a], data[a + shift:b + shift]
        require(digest(body) == r["source_body_sha256"] and digest(target) == r["target_body_sha256"], "body digest")
        require(r["symbol"].startswith(SYMBOL), "probe symbol")
        rels = tuple((f["offset"], f["kind"], f["addend"]) for f in r["relocations"])
        require(field_names(data, shift, a, rels) == r["target_field_names"] == NAMES, "target field names p, P, c")
        res = compare(body, target, r["relocations"])
        require(res["raw_equal_bytes"] == r["raw_equal_bytes"]
                and res["relocation_qualified"] == r["relocation_qualified"]
                and res["non_relocation_difference_offsets"] == r["non_relocation_difference_offsets"], "comparison")
        out.append((hex(a), b - a, res["raw_equal_bytes"], len(res["non_relocation_difference_offsets"])))
    require([(c["start"], c["primary"], c["component"], c["caller_chain"]) for c in doc["copies"]]
            == list(COPIES), "copy scope")
    fresh = copy_records(doc, blob)
    require(fresh == doc["copies"], "copy comparison")
    for c in fresh:
        require(c["target_field_names"] == NAMES, "copy field names p, P, c")
        out.append((hex(c["start"]), c["end"] - c["start"], c["raw_equal_bytes"],
                    len(c["non_relocation_difference_offsets"])))
    return out


def windows(doc):
    return [dict(
        id=f"node115-deps-pc-serialize-{r['start']:x}",
        label=("abci S323 er element (fields p, P, c; empty ones skipped) derived rmp-serde Serialize, "
               f"{r['writer']}; partial: {len(r['non_relocation_difference_offsets'])} non-relocation bytes differ"),
        component="abci", target="node115", start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
        source=dict(path=f"{REL}/bodies.bin", encoding="binary", offset=r["source_offset"],
                    length=r["end"] - r["start"], body_sha256=r["source_body_sha256"]),
        source_kind="rustc 1.95.0 ThinLTO build (16 codegen units) of a serde-derive stand-in type with rmp-serde 1.3.0",
        boundary_basis="Complete .eh_frame .text FDE and complete compiler function",
        evidence=f"{REL}/census.json",
        relocations=dict(path=f"{REL}/census.json", pointer=["records", i, "relocations"]))
        for i, r in enumerate(doc["records"])] + [dict(
        id=f"node115-deps-pc-serialize-{c['start']:x}",
        label=(f"same compiled body as node115-deps-pc-serialize-{c['primary']:x} (Pc rmp-serde Serialize, fields p, P, c), "
               f"copy reached via {c['caller_chain']}; callees differ; partial: "
               f"{len(c['non_relocation_difference_offsets'])} non-relocation bytes differ"),
        component=c["component"], target="node115", start=c["start"], end=c["end"],
        target_body_sha256=c["target_body_sha256"],
        source=dict(path=f"{REL}/bodies.bin", encoding="binary", offset=c["source_offset"],
                    length=c["end"] - c["start"], body_sha256=c["source_body_sha256"]),
        source_kind=("rustc 1.95.0 ThinLTO build (16 codegen units) of a serde-derive stand-in type with rmp-serde 1.3.0; "
                     "body compiled once for the primary and compared with this copy"),
        boundary_basis="Complete .eh_frame .text FDE and complete compiler function",
        evidence=f"{REL}/census.json",
        relocations=dict(path=f"{REL}/census.json", pointer=["copies", i, "relocations"]))
        for i, c in enumerate(doc["copies"])]


def main(argv):
    if argv[:1] == ["--write"]:
        blob, doc = select(argv[1])
        (HERE / "bodies.bin").write_bytes(blob)
        (HERE / "census.json").write_text(json.dumps(doc, indent=1) + "\n")
    elif argv[:1] == ["--copies"]:
        doc = json.loads((HERE / "census.json").read_bytes())
        doc["copies"] = copy_records(doc, (HERE / "bodies.bin").read_bytes())
        (HERE / "census.json").write_text(json.dumps(doc, indent=1) + "\n")
    doc = json.loads((HERE / "census.json").read_bytes())
    for row in verify(doc, (HERE / "bodies.bin").read_bytes()):
        print("verified", *row)


if __name__ == "__main__":
    main(sys.argv[1:])
