"""Compare unmodified log4rs writer sections with FDEs identified through paired tables."""
import argparse
from io import BytesIO
import json
from pathlib import Path
import struct
import sys

PACKET = Path(__file__).resolve().parent
SIBLING = PACKET.parent / "RE-002-node115-hashbrown-io-dispatch-raw"
sys.path.insert(0, str(SIBLING))
import rebuild as dispatch
from rebuild import ROOT, PRIOR, TARGET, ELFFile, digest, require, compare, fde_extents

SIBLING_SHA = "6c4946dc75f8811cef6e134df71494a37bfd93229a32923d9c185ddf8ad278a9"
W6 = "w6_log4rs_chrono_hyper16"
INPUTS = {
    "Cargo.lock": "e57a3bd96e81dde29ff5ed13e0d9ce41f0a77c29d9bcb9fcbc35ad4dbb775c82",
    "Cargo.toml": "b62aec2168f71e1ef30b3cdc50dacae1ca5182f3073eb42bde3a2242ef0cc84d",
    "src/main.rs": "afc86501e2d26f9d43e0bc9af7f71a801f41f41290fce96387e8f4b7806c4710",
}
CGU = "c2872308872486f5cded10cd465659f4e9e5df0cc27069c5348702d65459a2a6"
SLOTS = {
    "RightAlignWriter": {
        0: ("drop_in_place", "rust-core"),
        32: ("write_vectored", "rust-std"),
        56: ("write_all", "rust-std"),
    },
    "LogWriter": {48: ("flush", "vendored-crates")},
    "WriterLock": {24: ("write", "vendored-crates"), 72: ("write_fmt", "vendored-crates"),
                   80: ("set_style", "vendored-crates")},
}


def destinations(code, native, v, rels, dynamic, frames):
    observed = []
    for r in rels:
        o = r["offset"]
        require(r["kind"] in (2, 4, 9) and r["width"] == 4 and r["addend"] == -4, "PC-relative field")
        require(code[o:o+4] == bytes(4), "nonzero compiler field")
        pc_target = v+o+4+struct.unpack_from("<i", native, o)[0]
        if r["kind"] == 4:
            require(native[o-1] in (0xe8, 0xe9) and pc_target in frames, "direct call or jump")
        elif r["kind"] == 9:
            register = native[o-3:o] == b"\x4c\x8b\x2d" and b"\x41\xff\xd5" in native[o+4:]
            require((native[o-2:o] in (b"\xff\x15", b"\xff\x25") or register) and dynamic[pc_target] in frames,
                    "indirect control transfer")
        else:
            require(native[o-3:o-1] in (b"\x4c\x8d", b"\x48\x8d") and pc_target in dynamic, "lea")
        observed.append(dict(site=v+o, destination=pc_target, relative=dynamic.get(pc_target)))
    return observed


def controls(code, native, rels):
    require(not compare(code, native, [])["relocation_qualified"], "unmasked")
    for i in range(len(rels)):
        require(not compare(code, native, rels[:i]+rels[i+1:])["relocation_qualified"], "missing field")
    for i in range(len(code)):
        bad = bytearray(code)
        bad[i] ^= 1
        masked = any(r["offset"] <= i < r["offset"]+4 for r in rels)
        require(compare(bad, native, rels)["relocation_qualified"] == masked, "mask boundary")
    for wrong in (code[:-1], code+b"\0"):
        try:
            compare(wrong, native, rels)
        except ValueError:
            continue
        raise ValueError("extent accepted")


def analyze(args):
    fresh = dispatch.analyze(args)["records.json"]
    require(fresh == (SIBLING / "records.json").read_bytes() and digest(fresh) == SIBLING_SHA, "table replay")
    prior = json.loads(fresh)
    root = args.prior / PRIOR / "harness" / W6
    require(all(digest((root / f).read_bytes()) == pin for f, pin in INPUTS.items()), "Wave 6 inputs")
    path, = sorted((args.wave6 / "release/deps").glob(W6+"-*.log4rs-*.log4rs.*-cgu.00.rcgu.o.rcgu.o"))
    alternatives = {tuple(t["layout"]): (src, t) for src, t in dispatch.read(path, CGU)
                    if t["family"] == "RightAlignWriter"}
    require(set(alternatives) == {(56, 8), (64, 8)}, "Wave 6 layouts")
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == prior["target_sha256"] == TARGET, "target")
    elf = ELFFile(BytesIO(image))
    text = elf.get_section_by_name(".text")
    bias = text["sh_offset"]-text["sh_addr"]
    frames = {f["start"]: f for f in fde_extents(image)[1] if f["section"] == ".text"}
    dynamic = {q: v for q, kind, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
               if kind == 8}

    def body(v):
        return image[bias+v:bias+frames[v]["end"]]

    records, blob = [], bytearray()
    for t in prior["tables"]:
        family = t["family"]
        if family not in SLOTS:
            continue
        native, = t["admitted"]
        base, refs = native["base"], native["evidence"]
        obj = args.target / "x86_64-unknown-linux-gnu/release/deps" / t["member"]
        index = obj.name.split("-cgu.")[1].split(".")[0]
        (codes, info), = [(src, tab) for src, tab in dispatch.read(obj, dispatch.OBJECTS["log4rs"][index])
                          if tab["name"] == t["name"] and tab["layout"] == t["layout"]]
        for k, (role, dependency) in SLOTS[family].items():
            v = dynamic[base+k]
            peer = refs[str(k)]
            require(peer["start"] == v and digest(body(v)) == peer["sha256"], "native slot")
            code, symbol, descriptor = codes[k], info["symbols"][k], info
            baseline = None
            if k == 0:
                require(len(code) == 129 and len(body(v)) == 124 and peer["comparison"] is None,
                        "prior destructor miss")
                baseline = dict(member=t["member"], symbol=symbol)
                alternate, descriptor = alternatives[tuple(t["layout"])]
                for j in (24, 32, 40, 48, 56):
                    require(alternate[j] == codes[j], "table peer mismatch")
                code, symbol = alternate[k], descriptor["symbols"][k]
            rels = symbol["relocations"]
            require(role in symbol["symbol"] and digest(code) == symbol["sha256"], "compiler symbol")
            score = compare(code, body(v), rels)
            require(score["relocation_qualified"] and not score["raw_equal"] and
                    (k == 0 or score == peer["comparison"]), "fields only")
            observed = destinations(code, body(v), v, rels, dynamic, frames)
            if family == "RightAlignWriter" and k in (32, 56):
                direct = [o["destination"] for o, r in zip(observed, rels) if r["kind"] == 4]
                require(direct == [dynamic[base+24]]*(2 if k == 32 else 1), "receiver write entry")
            if k == 0:
                require(observed[0]["destination"] == observed[1]["destination"], "shared drop helper")
            controls(code, body(v), rels)
            frame = frames[v]
            row = dict(id=f"node115-io-dispatch-qualified-{v:x}", start=v, end=frame["end"],
                       fde=frame["fde"], lsda=frame["lsda"], source_offset=len(blob), bytes=len(code),
                       source_body_sha256=digest(code), target_body_sha256=digest(body(v)),
                       family=family, role=role, dependency=dependency, slot=k, table=base,
                       member=descriptor["member"], compiler_table=descriptor["name"],
                       symbol=symbol["symbol"], relocations=rels, comparison=score,
                       native_references=observed, rejected=baseline)
            records.append(row)
            blob.extend(code)
    raw = sum(r["comparison"]["raw_equal_bytes"] for r in records)
    outside = sum(r["comparison"]["equal_non_relocation_bytes"] for r in records)
    fields = sum(len(r["relocations"]) for r in records)
    require((len(records), raw, len(blob), outside, fields) == (10, 558, 624, 544, 20), "scope")
    require(len({r["start"] for r in records}) == 10 and
            sum(bool(r["rejected"]) for r in records) == 2, "unique rows and negatives")
    report = dict(target_sha256=TARGET, bodies_sha256=digest(blob), records=records,
                  sibling_records_sha256=SIBLING_SHA, wave6_object=CGU)
    print("10 FDEs, 558/624 raw, 544/544 outside 20 unresolved fields")
    print("624 byte controls, 20 missing-field, 20 extent, 10 unmasked, 2 prior extent failures")
    return {"bodies.bin": bytes(blob), "records.json": (json.dumps(report, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    parser.add_argument("wave6", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in analyze(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift "+name)
        print(digest(data), name)
