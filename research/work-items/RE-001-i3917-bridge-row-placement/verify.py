"""Place three Rust sections from earlier measurements. No #115 bytes enter place()."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402
from byte_progress import compare  # noqa: E402
from packet_files import as_registered  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
USD, NONCE, PRETTY = 0x5AFCC70, 0x5AFD6B0, 0x44D46B0
SWEEP = HERE.parent / "RE-001-node115-unit-sweep"
ROW = HERE.parent / "RE-001-i3929-pretty-un-row"
RETIRED = HERE.parent / "RE-008-staking-retired-json-3c39420"
INDEX = ROOT / "research/byte-windows.json"
SHARDS = {USD: "residual-unit-sweep", NONCE: "residual-unit-sweep", PRETTY: "foundation-pretty-un-row"}
# Offset in the six-unit serializers -> offset in another serializer in that build.
COMMON = {94: 94, 195: 207, 265: 319, 309: 389, 328: 408, 335: 415,
          346: 426, 373: 453, 392: 472, 398: 478}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def path(file):
    return file.relative_to(ROOT).as_posix()


def pinned(file, pins):
    data = file.read_bytes()
    require(sha(data) == pins[path(file)], file)
    return data


def addresses(start, r, sweep, retired):
    if start == PRETTY:
        # The retired row has different keys, number writer and overflow locations.
        for f, old, edge in zip(r["relocations"], retired["relocations"], r["edges"], strict=True):
            pos = f["offset"]
            require(all(f[k] == old[k] for k in ("offset", "width", "kind", "addend")), pos)
            if pos in (87, 222, 304, 747, 760):
                yield edge, start, pos
            else:
                yield int(old["destination"], 16), retired["start"], pos
        return

    peers = {off: (0x5AF8DE0, site) for off, site in COMMON.items()}
    if start == USD:
        peers[228] = (0x5AFE610, 246)
    else:
        peers[81] = (0x5AFDA20, 82)
    for f, binding in zip(r["relocations"], r["bindings"], strict=True):
        pos = f["offset"]
        source, at = peers.get(pos, (start, pos))
        other, = [b for b in sweep[source]["bindings"] if b["offset"] == at]
        require(binding["offset"] == pos and binding["kind"] == other["kind"] == f["kind"]
                and binding["symbol"] == other["symbol"], (start, pos))
        yield int(other["slot" if f["kind"] == 9 else "node"], 16), source, at


def place(body, start, fields, plan):
    out = bytearray(body)
    end = 0
    for f, (dest, _, _) in zip(fields, plan, strict=True):
        pos = f["offset"]
        require(f["kind"] in (2, 4, 9) and f.get("width", 4) == 4 and f["addend"] == -4,
                "unexpected relocation")
        require(end <= pos and body[pos:pos + 4] == bytes(4), "overlap or nonzero operand")
        struct.pack_into("<i", out, pos, dest + f["addend"] - start - pos)
        end = pos + 4
    return bytes(out)


def check_objects(folder, r, body):
    """Read the fresh compiler sections before any placement or target comparison."""
    from elftools.elf.elffile import ELFFile
    token = r["symbol"].split("17h")[0]
    found = 0
    for obj in sorted(folder.glob("trading_state_encoders_bin-*.rcgu.o")):
        with obj.open("rb") as stream:
            require(stream.read(4) == b"\x7fELF", f"not an ELF object: {obj.name}")
            stream.seek(0)
            elf = ELFFile(stream)
            for symbol in elf.get_section_by_name(".symtab").iter_symbols():
                if not symbol.name.startswith(token) or symbol["st_size"] != len(body):
                    continue
                sec = elf.get_section(symbol["st_shndx"])
                require(symbol["st_value"] == 0 and sec.data() == body, "different object body")
                rel = elf.get_section_by_name(".rela" + sec.name)
                fields = [dict(offset=f["r_offset"], kind=f["r_info_type"], addend=f["r_addend"])
                          for f in rel.iter_relocations()]
                require(fields == r["relocations"], "different compiler relocations")
                found += 1
    require(found == 1, f"{found} compiler sections for {token}")


def replay(pins, objects):
    sweep = {}
    for r in json.loads(pinned(SWEEP / "records.json", pins))["records"]:
        require(r["start"] not in sweep, f"duplicate sweep record {r['start']:#x}")
        sweep[r["start"]] = r
    pretty, = json.loads(pinned(ROW / "records.json", pins))["records"]
    retired, = json.loads(pinned(RETIRED / "census.json", pins))["records"]
    placed = bytearray()
    records = []
    # Construct all three candidates before opening the capture.
    for start in SHARDS:
        r = pretty if start == PRETTY else sweep[start]
        size = r["end"] - start
        off = r["source_offset"]
        raw = pinned((ROW if start == PRETTY else SWEEP) / "bodies.bin", pins)[off:off + size]
        require(r["start"] == start and sha(raw) == r["source_body_sha256"], "source")
        if objects and start != PRETTY:
            check_objects(objects, r, raw)
        plan = list(addresses(start, r, sweep, retired))
        candidate = place(raw, start, r["relocations"], plan)
        # Swap to a real but incorrect sibling. Equal field width does not imply the same helper or key.
        wrong = {USD: (228, 0x506B0F0), NONCE: (81, 0x7D1144), PRETTY: (304, 0x4504E20)}
        site, replacement = wrong[start]
        bad = [(replacement if f["offset"] == site else dest, src, at)
               for f, (dest, src, at) in zip(r["relocations"], plan, strict=True)]
        control = place(raw, start, r["relocations"], bad)
        sites = [dict(offset=f["offset"], kind=f["kind"], destination=hex(dest),
                      witness=hex(src), witness_offset=at)
                 for f, (dest, src, at) in zip(r["relocations"], plan, strict=True)]
        records.append((r, raw, candidate, control, sites))
        placed.extend(candidate)

    image = x.load_image(ROOT / "artifacts/node/115/hl-node", SHA)
    # Check the key data as well as the references. Two 'u' locations
    # have identical bytes, but substituting one changes the operand.
    for addr, key in ((0x459FA4, b"user"), (0x93EAFC, b"usd"), (0x93E6FD, b"u"),
                      (0x93EAFF, b"n"), (0x7D1144, b"u"), (0x7D0933, b"n")):
        pos = image.offset(addr)
        require(image.blob[pos:pos + len(key)] == key, f"key at {addr:#x}")
    report = []
    offset = 0
    for r, raw, candidate, control, sites in records:
        start = r["start"]
        require(image.exact_fde(start) == (start, r["end"]), "extent")
        at = image.offset(start)
        target = image.blob[at:at + len(raw)]
        before = compare(raw, target, r["relocations"])
        # Unit-sweep serializes the counts but omits both offset lists.
        recorded = dict(before)
        if start != PRETTY:
            del recorded["raw_difference_offsets"], recorded["non_relocation_difference_offsets"]
        require(recorded == r["comparison"] and sha(target) == r["target_body_sha256"], "prior")
        masked = {f["offset"] + i for f in sites for i in range(4)}
        require(not before["non_relocation_difference_offsets"]
                and set(before["raw_difference_offsets"]) <= masked, "unexpected source difference")
        require(control != target and candidate == target, "placement control or body")
        require(len(sites) == (20 if start == PRETTY else 13), "field count")
        for f in sites:
            source = int(f["witness"], 16)
            site = source + f["witness_offset"]
            require(image.exact_fde(source)[1] >= site + 4, "witness extent")
            delta, = struct.unpack_from("<i", image.blob, image.offset(site))
            require(site + 4 + delta == int(f["destination"], 16), "witness")
        report.append(dict(start=start, end=r["end"], source_offset=offset, source_body_sha256=sha(candidate),
                           target_body_sha256=sha(target), unplaced_sha256=sha(raw), placements=sites,
                           before=before["raw_equal_bytes"], after=len(candidate), relocations=[],
                           wrong_sibling_differences=compare(control, target, [])["raw_difference_offsets"]))
        offset += len(candidate)
    return bytes(placed), dict(target_sha256=SHA, records=report)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--objects", type=Path, help="fresh six-unit release/deps directory")
    args = parser.parse_args()
    index = json.loads(INDEX.read_bytes())
    pins = index["evidence_sha256"]
    data, doc = replay(pins, args.objects)
    require(data == pinned(HERE / "placed.bin", pins), "placed archive")
    require(doc == json.loads(pinned(HERE / "records.json", pins)), "report")
    for r in doc["records"]:
        start = r["start"]
        shard = "research/byte-windows/" + SHARDS[start] + ".json"
        require(index["shards"].count(shard) == 1, shard)
        # Some shards are also pinned evidence. A stale pin makes the
        # entire registry fail to load, even if these rows are correct.
        raw = pinned(ROOT / shard, pins) if shard in pins else (ROOT / shard).read_bytes()
        rows = json.loads(raw)["windows"]
        live, = [w for w in rows if w["start"] == start]
        row, = as_registered([live], HERE.name)
        require(row["evidence"] == path(HERE / "records.json") and "relocations" not in row
                and row["source"] == dict(path=path(HERE / "placed.bin"), encoding="binary",
                                          offset=r["source_offset"], length=r["after"],
                                          body_sha256=r["source_body_sha256"]), "registered source")
        old = row["prior_candidate"]
        require(old["source"]["body_sha256"] == r["unplaced_sha256"]
                and old["target_body_sha256"] == row["target_body_sha256"] == r["target_body_sha256"]
                and old["end"] == row["end"] == r["end"]
                and old["start"] == row["start"] == start and old["id"] == row["id"], "prior row")
        peers = sum(int(f["witness"], 16) != start for f in r["placements"])
        print(hex(start), r["before"], "->", r["after"], "other sites", peers, "of", len(r["placements"]),
              "wrong sibling differs at", r["wrong_sibling_differences"])


if __name__ == "__main__":
    main()
