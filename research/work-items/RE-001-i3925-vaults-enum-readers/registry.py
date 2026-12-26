"""Place and check the four enum-reader candidates against node #115 and the live registry."""
import argparse
import json

from verify import HERE, ROOT, REL, SHA, SPOT, digest, fields, place, require, verify, x86_115

PATH = HERE.relative_to(ROOT).as_posix()
INDEX = "research/byte-windows.json"
SHARDS = {REL: INDEX, 0x22a79f0: "research/byte-windows/fp-action-wire.json",
          0x4515ea0: "research/byte-windows/exact-copies-differing-callees.json",
          0x4d43240: "research/byte-windows/fp-action-wire.json"}


def build():
    source = bytes.fromhex((HERE / "unlinked.hex").read_text())
    doc = verify(x86_115.load_image(expected=SHA), source)
    require(doc == json.loads((HERE / "records.json").read_text()), "reader evidence")
    return b"".join(place(source[:378] if va == REL else source[378:], va, fields(va))
                    for va in (REL, *SPOT))


def check(blob):
    index = json.loads((ROOT / INDEX).read_text())
    for name in ("placed.bin", "records.json"):
        require(index["evidence_sha256"][f"{PATH}/{name}"] == digest((HERE / name).read_bytes()), name)
    tables = {INDEX: index}
    cursor = 0
    for va, shard in SHARDS.items():
        if shard not in tables:
            tables[shard] = json.loads((ROOT / shard).read_text())
        row, = (r for r in tables[shard]["windows"] if r["start"] == va)
        prior = row["prior_candidate"]
        for k in ("id", "target", "start", "end", "target_body_sha256"):
            require(row[k] == prior[k], k)
        require(row["component"] == "vaults" and "dependency" not in row, "owner")
        require("relocations" not in row and prior["relocations"], "comparison modes")
        require(row["evidence"] == PATH + "/records.json", "evidence")
        n = row["end"] - va
        raw = blob[cursor:cursor+n]
        require(row["source"] == dict(path=PATH + "/placed.bin", encoding="binary", offset=cursor,
                                      length=n, body_sha256=digest(raw)), "source")
        require(row["target_body_sha256"] == digest(raw), "placed body")
        src = prior["source"]
        before = (ROOT / src["path"]).read_bytes()[src["offset"]:src["offset"]+n]
        require(len(before) == n and digest(before) == src["body_sha256"], "prior body")
        original = bytes.fromhex((HERE / "unlinked.hex").read_text())
        rust = original[:378] if va == REL else original[378:]
        require(before == rust, "prior and rebuilt unlinked bodies differ")
        print(hex(va), "same unlinked body, placed", n)
        cursor += n
    require(cursor == len(blob) == 1104, "total")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", action="store_true", help="generate the placed candidate before registration")
    blob = build()
    path = HERE / "placed.bin"
    if cli.parse_args().emit:
        path.write_bytes(blob)
    else:
        require(path.read_bytes() == blob, "placed.bin")
        check(blob)
