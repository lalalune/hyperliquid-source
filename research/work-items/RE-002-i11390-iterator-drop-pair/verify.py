"""Check the pair, subroutine references and unwind records for Linux node #115."""
import argparse
import copy
import json
from pathlib import Path
import struct
import tempfile

from build_pair import HERE, PREVIOUS, allocator, compile_pair, require, sha, u
import x86_115 as x

DROP, NEXT = 0x24842D0, 0x2441210
FREE = "_rjem_sdallocx"
UNWRAP = "_RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed"
PEER = HERE.parent / "RE-002-node115-l1map-drop-layouts/comparison.json"
SIZES = {"drop": (DROP, 379), "iterator": (NEXT, 938)}


def edge(body, start, offset, opcode):
    require(body[offset-len(opcode):offset] == opcode, "unexpected peer instruction")
    return start + offset + 4 + struct.unpack_from("<i", body, offset)[0]


def bindings(image):
    """Read witnesses outside the two destination FDEs before comparing either body."""
    raw = PEER.read_bytes()
    require(sha(raw) == "2c35decd02628a66f308c5614bba90078869a1d2f2d3472ae05342b7625ff084",
            "unexpected peer record")
    record = json.loads(raw)
    links = image.relative()

    def peer(start, digest):
        _, end = image.exact_fde(start)
        require(all(start >= a + n or end <= a for a, n in SIZES.values()), "overlap")
        p = image.offset(start)
        data = image.blob[p:p+end-start]
        require(sha(data) == digest, "changed peer")
        return data

    calls = []
    for row in record["records"]:
        if not any(f["destination"] == NEXT for f in row["fields"]):
            continue
        a = row["start"]
        body = peer(a, row["target_sha256"])
        calls.append((edge(body, a, 135, b"\xe8"), edge(body, a, 94, b"\xff\x25")))
    require(len(calls) == 9 and len(set(calls)) == 1, "iterator and allocator references")
    iterator, free = calls[0]
    require(iterator == NEXT and links[free] == 0x635DE30, "allocator GOT or iterator")
    result = {FREE: free}
    # Use three neighboring iterators that call the same panic routine.
    for a in (0x2440350, 0x2440AB0, 0x2440E60):
        body = peer(a, record["witnesses"][str(a)]["sha256"])
        for offset in (911, 926):
            at = edge(body, a, offset, b"\x48\x8d\x3d")
            slot = edge(body, a, offset+6, b"\xff\x15")
            require(links[slot] == 0x1680C10, "unwrap GOT")
            require(result.setdefault(UNWRAP, slot) == slot, "unwrap peer disagreement")
            size, line, column = struct.unpack_from("<QII", image.blob, image.offset(at) + 8)
            file = image.offset(links[at])
            key = (image.blob[file:file+size].decode(), line, column)
            require(result.setdefault(key, at) == at, "Location peer disagreement")
    require(len(result) == 4, "two distinct panic locations")
    return result


def placed(data, metadata, destinations):
    require(len(data) == 1317, "pair length")
    parent, child = metadata["drop"], metadata["iterator"]
    helper, = child["symbols"]
    require("10dying_next" in helper and "IntoIter" in helper, "helper symbol")
    require(len(parent["symbols"]) == 1 and "IntoIter" in parent["symbols"][0]
            and "main..Row" in parent["symbols"][0], "drop symbol")
    out = bytearray()
    for key, (address, length) in SIZES.items():
        row = metadata[key]
        part = bytearray(data[len(out):len(out)+length])
        require(sha(part) == row["sha256"], "object digest")
        expected = ((28, 4), (59, 9), (91, 4)) if key == "drop" else (
            (229, 9), (298, 9), (499, 9), (904, 9), (911, 2), (917, 9), (926, 2), (932, 9))
        require(tuple((r["offset"], r["kind"]) for r in row["fields"]) == expected, "relocation inventory")
        for field in row["fields"]:
            pos, name, kind = field["offset"], field["symbol"], field["kind"]
            require(field["addend"] == -4 and field["width"] == 4 and part[pos:pos+4] == bytes(4),
                    "compiler field")
            if kind == 4:
                require(name == helper and part[pos-1] == 0xE8, "same-object call")
                destination = NEXT
            elif kind == 9:
                require(name == (UNWRAP if pos in (917, 932) else FREE), "GOT symbol")
                destination = destinations[name]
            else:
                require(name.startswith("rel.ro..Lanon."), "Location symbol")
                location = field["path"], field["line"], field["column"]
                require(location in destinations, "Location contents")
                destination = destinations[location]
            struct.pack_into("<i", part, pos, destination + field["addend"] - address - pos)
        out.extend(part)
    return bytes(out)


def compare(target, data, metadata, linked, verbose=False):
    i = 0
    for key, (addr, size) in SIZES.items():
        want = target.body(addr, size)
        require(linked[i:i+size] == want, "placed body")
        frame = metadata[key]["unwind"].copy()
        for name in ("cie", "cfa", "lsda"):
            if frame[name] is not None:
                frame[name] = bytes.fromhex(frame[name])
        if frame["types"] is not None:
            frame["types"] = tuple(frame["types"])
        require(not u.differences(frame, target.frame(addr)), "unwind")
        eq = sum(x == y for x, y in zip(data[i:i+size], want))
        require(eq == size - 4 * len(metadata[key]["fields"]), "raw count")
        if verbose:
            print(f"{addr:#x}: {eq}/{size} raw, {eq}/{eq} fixed, {size}/{size} after placement, unwind equal")
        i += size


def controls(target, data, metadata, destinations, linked):
    def reject(fn):
        try:
            fn()
        except ValueError:
            return
        raise ValueError("control survived")

    # Change every compiled byte, updating the checksum as well. Either an
    # unplaced field ceases to be zero or the placed body no longer agrees.
    for i in range(len(data)):
        bad = bytearray(data)
        bad[i] ^= 1
        m = copy.deepcopy(metadata)
        if i < 379:
            m["drop"]["sha256"] = sha(bad[:379])
        else:
            m["iterator"]["sha256"] = sha(bad[379:])
        reject(lambda: compare(target, bad, m, placed(bad, m, destinations)))
    for name, row in metadata.items():
        for n in range(len(row["fields"])):
            m = copy.deepcopy(metadata)
            m[name]["fields"][n]["addend"] -= 1
            reject(lambda: placed(data, m, destinations))
        for k in ("cie", "cfa", "lsda"):
            for n in range(len(bytes.fromhex(row["unwind"][k] or ""))):
                m = copy.deepcopy(metadata)
                b = bytearray.fromhex(row["unwind"][k])
                b[n] ^= 1
                m[name]["unwind"][k] = b.hex()
                reject(lambda: compare(target, data, m, linked))
    wrong = copy.deepcopy(metadata)
    wrong["drop"]["fields"][0]["symbol"] += "_other"
    reject(lambda: placed(data, wrong, destinations))
    for k in destinations:
        shifted = dict(destinations)
        shifted[k] += 1
        reject(lambda: compare(target, data, metadata, placed(data, metadata, shifted)))
    old = (PREVIOUS / "rebuilt.bin").read_bytes()
    require([i for i in range(379) if data[i] != old[i]] == [228, 289], "old branch differences")
    print("Rejected 1317 byte changes, 11 addends, all CIE/CFA/LSDA byte changes, "
          "a wrong callee and four shifted bindings")


def main():
    options = argparse.ArgumentParser()
    options.add_argument("--build", action="store_true")
    args = options.parse_args()
    data = (HERE / "objects.bin").read_bytes()
    metadata = json.loads((HERE / "records.json").read_text())
    if args.build:
        with tempfile.TemporaryDirectory() as temp:
            deps = allocator(Path(temp))
            for _ in range(2):
                blob, info = compile_pair(deps)
                require(data == blob and json.loads(json.dumps(info)) == metadata, "rebuild disagreement")
        print("Two rustc builds reproduced the objects and records")
    image = x.load_image()
    target = u.Image(image.blob, u.TARGET_NAMES)
    destinations = bindings(image)
    linked = placed(data, metadata, destinations)
    compare(target, data, metadata, linked, True)
    controls(target, data, metadata, destinations, linked)


if __name__ == "__main__":
    main()
