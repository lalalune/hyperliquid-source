"""RE-005 #3912. Extract actual ELF relocations and independently linked probe operands."""
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name("RE-005-node115-trailing-stop-frames")))
from links import c, PRETTY

if not __debug__:
    raise RuntimeError("assertions required")


def resolve(im, start, rows, refs):
    body = im.body(start)
    offsets = c.references(c.decode(body))
    assert offsets == [r["offset"] for r in rows]
    result, copies = [], set()
    for row, ref in zip(rows, refs, strict=True):
        k = row["offset"]
        dst = c.pc(body, start, k)
        record = dict(offset=k, destination=dst)
        if "helper" in ref:
            func = im.relative[dst] if row["kind"] in (9, 41) else dst
            code = im.body(func)
            assert ref["helper"] in row["symbol"]
            record.update(helper=ref["helper"], function=func, length=len(code), sha256=c.digest(code))
        elif "external" in ref:
            assert row["symbol"] == ref["external"] == "memcpy"
            copies.add(dst)
            record.update(external="memcpy")
        elif "literal" in ref:
            text = ref["literal"].encode()
            assert im.read(dst, len(text)) == text
            record.update(literal=text.decode())
        else:
            n, line, col = struct.unpack("<QII", im.read(dst+8, 16))
            path = im.read(im.relative[dst], n)
            assert path.endswith(b"/src/ser.rs")
            record.update(line=line, column=col, path_sha256=c.digest(path))
        result.append(record)
    slot, = copies
    c.memcopy(im, slot)
    return result


def capture(path, refs):
    im, start, symbol, raw, rows = c.epoch.candidate(path, c.NAMES[0])
    linked = im.body(start)
    fields = {r["offset"] + j for r in rows for j in range(4)}
    assert all(i in fields or a == b for i, (a, b) in enumerate(zip(raw, linked, strict=True)))
    frame = im.frames[start]
    return dict(symbol=symbol, frame=frame, cie=im.read(frame["cie"], 24).hex(),
                fde=im.read(frame["fde"], 80).hex(), caller=c.caller(im, start, False),
                object=raw.hex(), linked=linked.hex(), relocations=rows,
                operands=resolve(im, start, rows, refs))


def main(out):
    old, = json.loads((PRETTY/"census.json").read_bytes())["records"]
    refs = old["target_operands"]
    record = {"target_sha256": c.SHA}
    for label in ("rustc", "control", "opening", "closing", "both"):
        subdir = "" if label == "rustc" else label
        a, b = [out / n / subdir for n in ("1", "2")]
        assert not (a/"tagged_arm_rmp").samefile(b/"tagged_arm_rmp")
        data = capture(a, refs)
        assert data == capture(b, refs), label
        record[label] = data
        raw = bytes.fromhex(data["object"])
        print(label, len(raw), c.digest(raw), "two links agree")
    assert record["control"]["object"] == record["rustc"]["object"] == (PRETTY/"bodies.bin").read_bytes().hex()
    dest = HERE/"comparison.json"
    text = json.dumps(record, indent=2, sort_keys=True) + "\n"
    if sys.argv[2:] == ["--write"]:
        dest.write_text(text)
    else:
        assert text == dest.read_text()


if __name__ == "__main__":
    main(Path(sys.argv[1]))
