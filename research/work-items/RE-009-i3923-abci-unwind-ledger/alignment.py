"""Rebuild the same ABCI functions in alternative object layouts."""
import argparse
import json
from pathlib import Path
import tempfile

import blocking
import checkpoint
import digest
import state
from ledger import CHECKPOINT, HERE, ITEMS, LINKED_DIGEST, STATE_BUILDS, digest_source, require, state_source, uc
from orders import recover_object


def locate(directory, expected, frame):
    """Keep the real FDE, including the compiler's original CIE pointer and padding."""
    matches = []
    for path in sorted(directory.glob("*.rcgu.o")):
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        obj = uc.Object(raw)
        for _, section, offset, length in obj.functions():
            if length != len(expected) or obj.body(section, offset, length)[0] != expected:
                continue
            emitted = obj.frame(section, offset)
            require(all(emitted[k] == v for k, v in frame.items()), "layout compiler frame")
            index, start, end, _, cie = obj._sites[section, offset]
            data = obj.section(index)
            matches.append(dict(offset=start, section_size=len(data), cie_offset=cie, fde=data[start:end].hex()))
    require(bool(matches) and all(m == matches[0] for m in matches), "ambiguous frame location")
    return matches[0]


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--stdout", action="store_true")
    args = parser.parse_args()
    target = uc.load_target()
    records = []
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        blocking.build(directory, explicit=True, neighbor=True)
        body, bindings, frame = checkpoint.extract(directory, neighbor=True)
        require(body == (HERE / "checkpoint.bin").read_bytes(), "checkpoint code")
        require(bindings == json.loads((HERE / "checkpoint.json").read_bytes())["relocations"], "checkpoint bindings")
        records.append(dict(start=CHECKPOINT, compiled=frame, **locate(directory, body, frame)))
    with tempfile.TemporaryDirectory() as tmp:
        folder = ITEMS / LINKED_DIGEST
        directory = digest.build(folder, Path(tmp), neighbor=True)
        source, blob = digest_source()
        row = recover_object(folder, source["start"], target, directory, source)
        pos = source["source_offset"]
        body = blob[pos:pos + row["end"] - row["start"]]
        records.append(dict(start=row["start"], compiled=row["compiled"], **locate(directory, body, row["compiled"])))
    with tempfile.TemporaryDirectory() as tmp:
        directory = state.build(ITEMS / STATE_BUILDS[0x38D8240], Path(tmp), wide=True)
        for va in (0x38D8240, 0x38D8100):
            row = state.periodic(target, va, directory)
            _, body = state_source(va)
            records.append(dict(start=va, compiled=row["compiled"], **locate(directory, body, row["compiled"])))
    data = json.dumps(dict(target_sha256=uc.SHA256, records=records), default=bytes.hex, indent=2) + "\n"
    if args.stdout:
        print(data, end="")
    else:
        require(data == (HERE / "alignment.json").read_text(), "aligned frame replay")


if __name__ == "__main__":
    main()
