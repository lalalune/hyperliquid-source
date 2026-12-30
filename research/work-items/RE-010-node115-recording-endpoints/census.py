"""RE-010 #3924. Compare recording SendAsset and AgentSendAsset admission."""
import argparse
from contextlib import ExitStack
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-010-node115-dispatch-low-endpoint-keys"
spec = importlib.util.spec_from_file_location("endpoint", BASE / "verify.py")
ep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ep)
import unwind_compare_115 as unwind

v = ep.v
check, sha, read = v.check, v.sha, v.read
START, TIMED, SIZE = 0x557dbc0, 0x557dd70, ep.SIZE
WINDOW_PREFIX = "node115-fp-ad-recording-endpoints-"


def build(tests):
    with ExitStack() as stack:
        root = v.ROOT / "work" / HERE.name
        root.mkdir(parents=True)
        stack.callback(shutil.rmtree, root)
        dest = root / BASE.name
        dest.mkdir()
        for name in ("Cargo.toml", "Cargo.lock"):
            shutil.copy(BASE/name, dest/name)
        for folder, sub in [(ep.EVM, "venue"), (ep.evm.SPOT, "lookup")]:
            shutil.copytree(folder/sub, root/folder.name/sub)
        source = (BASE/"main.rs").read_text(encoding="utf-8")
        for old, new in [("0x7c0", "0x1330"), ("0x42ac", "0x4e1c")]:
            check(source.count(old) == (4 if old == "0x7c0" else 2), "layout sites")
            source = source.replace(old, new)
        (dest/"main.rs").write_text(source, encoding="utf-8")
        inputs = {str(p.relative_to(root)): sha(p.read_bytes())
                  for p in sorted(root.rglob("*")) if p.is_file()}
        env = dict(os.environ, CARGO_HOME=str(root/"home"),
                   CARGO_TARGET_DIR=str(root/"target"), CARGO_BUILD_JOBS="4")
        subprocess.run(v.BUILD, cwd=dest, env=env, check=True)
        exe = root/"target/release/endpoint_keys"
        with exe.open("rb") as f:
            record, body = ep.evm.extract(ELFFile(f), "endpoint_keys", SIZE, ep.FIELDS)
        frame = unwind.Image(exe.read_bytes()).frame(record["compiled_start"])
        if tests:
            subprocess.run(["cargo", "+1.95.0", "test", "--release", "--offline", "--locked"],
                           cwd=dest, env=env, check=True)
        return record, body, frame, inputs


def callers(elf, image):
    router, table = 0x4e0fd10, 0x915b34
    check(image.fdes[router]["end"] == router + 873, "router extent")
    check(read(elf, router + 28, 17) == b"\x48\x8d\x0d" + struct.pack("<i", table-router-35)
          + bytes.fromhex("4e6304814901c841ffe0"), "table reference")
    routes = []
    for index, arm, guard, wrapper, size in [
        (69, 0x4e0fead, 0x59daa00, 0x55049d0, 2252),
        (81, 0x4e0ff61, 0x5868e40, 0x551b1f0, 2332),
    ]:
        slot = read(elf, table + index*4, 4)
        check(table + struct.unpack("<i", slot)[0] == arm, "switch target")
        check(image.fdes[guard]["end"] == guard+122 and
              image.fdes[wrapper]["end"] == wrapper+size, "caller bounds")
        edges = []
        for pc, target in [(arm+7, guard), (guard+108, START), (wrapper+0x680, START)]:
            call = read(elf, pc, 5)
            check(v.dest(call, pc, 1, 4) == target, "direct edge")
            edges.append(dict(pc=pc, target=target, call=call.hex()))
        routes.append(dict(index=index, slot=slot.hex(), arm=arm, guard=guard,
                           wrapper=wrapper, edges=edges))
    return dict(router=router, table=table, routes=routes)


def compare(elf, im, record, body, frame):
    check(im.fdes[START]["end"] == START + SIZE, "target extent")
    fields, target = record["relocations"], im.body(START, SIZE)
    ep.validate(body, record["compiled_start"], fields, "compiled")
    ep.validate(target, START, fields, "target")
    ep.evm.verify_callees(elf, {k: f["end"] for k, f in im.fdes.items()}, fields, ep.FIELDS)
    metrics = v.compare(body, target, fields)
    check(metrics["relocation_qualified"], "instruction difference")
    check(unwind.cause(frame, im.frame(START)) == "equal", "frame mismatch")
    for key in ("cie", "cfa"):
        bad = dict(frame)
        bad[key] = bytes([frame[key][0] ^ 1]) + frame[key][1:]
        check(unwind.differences(bad, im.frame(START)) == [key], "unwind control")
    controls = {}
    for va in (ep.START, TIMED):
        check(im.fdes[va]["end"] == va + SIZE, "peer extent")
        peer = im.body(va, SIZE)
        ep.validate(peer, va, fields, "target")
        diff = v.compare(body, peer, fields)["non_relocation_difference_offsets"]
        check(diff == [32, 33, 112, 113], "peer layout")
        for off, before, after in [(32, 0x7c0, 0x1330), (112, 0x42ac, 0x4e1c)]:
            check(struct.unpack_from("<I", peer, off)[0] == before and
                  struct.unpack_from("<I", body, off)[0] == after, "state offsets")
        controls[hex(va)] = dict(sha256=sha(peer), differences=diff)
    rejected = 0
    for side, base, data in [("compiled", record["compiled_start"], body), ("target", START, target)]:
        for field in fields:
            bad = bytearray(data)
            bad[field["offset"]] ^= 1
            try:
                ep.validate(bad, base, fields, side)
            except ValueError as err:
                check(str(err) == "wrong destination", "unrelated failure")
                rejected += 1
            else:
                raise ValueError("redirect accepted")
    masked = {i for r in fields for i in range(r["offset"], r["offset"]+4)}
    for i in set(range(SIZE)) - masked:
        bad = bytearray(body)
        bad[i] ^= 1
        check(not v.compare(bad, target, fields)["relocation_qualified"], "mutation accepted")
    record.update(metrics, source_offset=0, start=START, end=START+SIZE, target_body_sha256=sha(target),
                  target_hex=target.hex(), callers=callers(elf, im), compiled_frame=frame,
                  target_frame=im.frame(START), redirects_rejected=rejected,
                  mutations_rejected=SIZE-len(masked), layout_controls=controls)


def build_delta(records, bodies_sha, census_sha):
    row, = records
    base = str(HERE.relative_to(v.ROOT))
    bodies, census = base + "/bodies.bin", base + "/census.json"
    window = dict(id=WINDOW_PREFIX + format(START, "x"),
                  label="Recording SendAsset and AgentSendAsset shared key selection",
                  component="action-dispatch", target="node115", start=START, end=START+SIZE,
                  boundary_basis="Complete #115 FDE and linked rustc symbol, four direct callers",
                  target_body_sha256=row["target_body_sha256"], source_kind="first-party rebuild",
                  source=dict(path=bodies, encoding="binary", offset=0, length=SIZE,
                              body_sha256=row["source_body_sha256"]), evidence=census,
                  relocations=dict(path=census, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={bodies: bodies_sha, census: census_sha})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--tests", action="store_true")
    args = parser.parse_args()
    im = unwind.load_target()
    check(sha(im.data) == v.SHA, "node digest")
    record, body, frame, inputs = build(args.tests)
    with v.NODE.open("rb") as f:
        compare(ELFFile(f), im, record, body, frame)
    doc = dict(target_sha256=v.SHA, build=v.BUILD, inputs=inputs, records=[record])
    data = (json.dumps(doc, indent=2, default=bytes.hex) + "\n").encode()
    for name, contents in [("census.json", data), ("bodies.bin", body)]:
        path = HERE/name
        if args.write:
            path.write_bytes(contents)
        check(path.read_bytes() == contents, "packet drift " + name)
    print(HERE.name, v.SHA)
    print(hex(START), hex(START+SIZE), "raw", record["raw_equal_bytes"], "/", SIZE,
          "outside fields", record["equal_non_relocation_bytes"], "/", record["non_relocation_bytes"])
    print("frame equal", "CIE", len(frame["cie"]), "CFA", len(frame["cfa"]), "LSDA", frame["lsda"])
    print("rejected", record["redirects_rejected"], "redirects,", record["mutations_rejected"],
          "mutations, 2 peer layouts, 2 frame mutations")


if __name__ == "__main__":
    main()
