"""Resolve the node 115 codec TypeId reference using a disjoint h2 comparison."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct
import tarfile
import tempfile
from hashlib import sha256
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
CODEC = ROOT / "RE-002-node115-tokio-codec-link"
VENDOR = ROOT / "RE-002-node115-vendor-census"
LINKER = CODEC / "rebuild.py"
if sha256(LINKER.read_bytes()).hexdigest() != "bcc8bb97f5d9b2fd8a14447d12a03b5ef908111034813c3bae8e31400afe93bd":
    raise ValueError("codec linker changed")
codec = SimpleNamespace(**runpy.run_path(str(LINKER)))
require, digest, checked = codec.require, codec.digest, codec.db.checked
H2 = {
    "0.3.26": "81fe527a889e1532da5c525686d96d4c2e74cdd345badf8dfef9f6b39dd5f5e8",
    "0.3.27": "0beca50380b1fc32983fc1cb4587bfa4bb9e78fc259aad4a0032d2080309222d",
    "0.4.11": "17da50a276f1e01e0ba6c029e47b7100754904ee8a278f886546e98575380785",
}
HUNK = "472f6693801855aaacb056ca6e65e4b28a8ae8140eedf93d5af089f4171a36b9"
FOLLOWING = {
    "tokio-codec": "2879cb46c23253d54b51dc087257651fbb4c6413e1c22accada8046567342a08",
    "tracing-log": "cf45786cd1d429161ab8a713a6dd8749abd415fa92bce876057268dc535d34a1",
    "tracing-dispatch": "77950f89cd4c34ec255539e22f03aee032e9be723b95edb4da6dcbe8bcf46816",
}


def caller(e, cache):
    # All matching versions use one concrete downcast at this source site.
    for version, checksum in H2.items():
        stem = "h2-" + version
        archive = checked(cache / (stem + ".crate"), checksum)
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            src = tar.extractfile(stem + "/src/codec/framed_read.rs").read()
        start = src.index(b"fn map_err(err: io::Error)")
        body = src[start:src.index(b"\n}\n", start) + 3]
        require(digest(body) == HUNK and body.count(b".is::<") == 1
                and b"custom.is::<LengthDelimitedCodecError>()" in body, "downcast")
    census = json.loads(checked(VENDOR / "census.json",
                                "cf08908c4648115c71f5e323737047eb7ee0f0e5dc1a80ba7e33d9ec88c66f94"))
    bodies = checked(VENDOR / "bodies.bin", "44ebbe7b8ba45093ba63061bbb02101bd894c46ca818a00d378e0177e9bbb80c")
    row, = [r for r in census["records"] if r["start"] == 0x17895f0]
    require(row["symbol"].startswith("_ZN2h25codec11framed_read7map_err17h")
            and set(row["candidate_versions"]) == set(H2), "h2 caller")
    va = row["start"]
    require(e.frames[va]["end"] == row["end"], "caller FDE")
    raw = bodies[row["source_offset"]:row["source_offset"] + row["end"] - va]
    actual = codec.expected(e, va)
    require(digest(raw) == row["source_body_sha256"] and digest(actual) == row["target_body_sha256"], "caller hashes")
    positions = set()
    for r in row["relocations"]:
        p = r["offset"]
        require(r["kind"] in (2, 4, 9) and r["width"] == 4 and r["addend"] == -4
                and raw[p:p+4] == bytes(4), "caller operand")
        positions.update(range(p, p + 4))
    unequal = [i for i, (a, b) in enumerate(zip(raw, actual)) if a != b]
    require(len(positions) == 32 and len(unequal) == 28 and set(unequal) <= positions, "caller shape")
    # call *56(%rcx), load the returned 16 bytes, pcmpeqb, pmovmskb, compare all lanes.
    tag = bytes.fromhex("ff5138 660f6f0424 660f7405")
    p, = [r["offset"] for r in row["relocations"] if r["kind"] == 2 and
          raw[r["offset"]-len(tag):r["offset"]] == tag]
    require(raw[p+4:p+13] == bytes.fromhex("660fd7c0 3dffff0000"), "all lanes")
    dest = va + p + 4 + struct.unpack_from("<i", actual, p)[0]
    require(e.rb <= dest <= e.rb + len(e.ro) - 16 and dest % 16 == 0, "aligned read-only data")
    return dest, dict(start=va, end=row["end"], symbol=row["symbol"], source_sha256=digest(raw),
                      target_sha256=digest(actual), unequal_offsets=unequal, field_offset=p,
                      type_id_slot=tag[2], h2_archives=H2, map_err_sha256=HUNK)


def rebuild(args, tmp):
    e = codec.load(args)
    dest, witness = caller(e, args.cache)
    # Recompute method addresses from section size and alignment alone.
    cursor = codec.START
    unit = "tokio_util-06"
    for u, indices in [(unit, [3, 5, 6, 7]), ("tokio_util-07", [3, 5, 7, 10, 11]), ("tokio_util-10", [3])]:
        o = e.objects[u]
        for i in indices:
            alignment = o.sec[i][8]
            cursor = (cursor + alignment - 1) & -alignment
            require(e.frames[cursor]["end"] == cursor + len(o.data(i)), "codec layout")
            e.placed[u, i] = cursor
            cursor += len(o.data(i))
    require((cursor+15) & -16 == codec.END, "codec endpoint")
    codec.data(e)
    va = e.placed[unit, 7]
    table = e.placed[unit, 15]
    require(e.relative[table + witness["type_id_slot"]] == va, "Error vtable")
    o = e.objects[unit]
    (pos, kind, (_, _, section, value), addend), = o.relocations(7)
    require((pos, kind, section, value, addend) == (6, 2, 12, 0, -4)
            and "7type_id" in o.names[7] and len(o.data(12)) == 16, "source method")
    e.placed[unit, section] = dest
    rec, code = codec.link(e, unit, 7)
    rec.update(id=f"node115-tokio-typeid-{va:x}", offset=0, end=va+len(code), status="new")
    require(not any(r["start"] < rec["end"] and va < r["end"] for r in e.old), "overlap")
    controls = []
    for shift in (-16, 16):
        wrong = codec.db.prior.apply_pc32(o.data(7), va, [(pos, dest+shift, addend)])
        count = sum(x != y for x, y in zip(code, wrong))
        require(count > 0, "alternate constant")
        controls.append(dict(shift=shift, mismatches=count, sha256=digest(wrong)))
    # Link the three preceding methods too, without crediting them a second time.
    packed, layout = bytearray(), []
    for i in (3, 5, 6, 7):
        r, body = codec.link(e, unit, i)
        layout.append(dict(start=r["start"], end=r["start"] + len(body), offset=len(packed)))
        packed.extend(body)
    full = codec.uw.z.align_text(tmp, layout, packed, codec.START)
    require(len(full) == 64, "prefix length")
    for group, checksum in FOLLOWING.items():
        full += checked(ROOT / ("RE-002-node115-" + group + "-link") / "linked-text.bin", checksum)
    stop = codec.START + len(full)
    require(stop == 0x5d006a0 and full == e.text[codec.START-e.base:stop-e.base], "combined raw comparison")
    report = dict(target_sha256=codec.db.prior.TARGET, registry_sha256=codec.REGISTRY,
                  lock_sha256=codec.LOCK, caller=witness, table=table, slot=table+witness["type_id_slot"],
                  relro=e.report["relro"], destination=dest, missing_probe_type_id=e.report["unresolved"]["source"],
                  records=[rec], code_sha256=digest(code), controls=controls, prefix=layout,
                  following=FOLLOWING, start=codec.START, stop=stop, text_sha256=digest(full))
    return {"linked-code.bin": code, "linked-text.bin": full,
            "linked-comparison.json": (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", required=True, type=Path)
    parser.add_argument("--registry", required=True, type=Path)
    parser.add_argument("--cache", required=True, type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = rebuild(args, Path(tmp))
    for name, content in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(content)
        else:
            require((HERE / name).read_bytes() == content, "changed " + name)
        print(digest(content), name)
