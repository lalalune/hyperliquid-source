"""RE-005 #3912. Extract two independently linked pairs without running either ELF."""
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
PRETTY = HERE.with_name("RE-005-i3912-pretty-trailing-stop")
ENUM = HERE.with_name("RE-005-node115-m-action-wire-a")
sys.path.insert(0, str(PRETTY))
import census as c

if not __debug__:
    raise RuntimeError("assertions required")


def roles(rows):
    # Rust hashes, LLVM partition suffixes and anonymous-label salts can vary.
    names = []
    for r in rows:
        name = re.sub(r"17h[0-9a-f]{16}E(?=\.llvm\.|$)", "17hE", r["symbol"])
        name = re.sub(r"\.llvm\.[0-9]+$", ".llvm", name)
        names.append(dict(r, symbol=re.sub(r"\.Lanon\.[a-f0-9]{32}\.", ".Lanon.", name)))
    return names


def capture(node, directory, option):
    im, start, name, raw, rows = c.epoch.candidate(directory, c.NAMES[0])
    if option:
        proof = json.loads((ENUM/"comparison.json").read_bytes())
        assert raw == (ENUM/"body.bin").read_bytes()
    else:
        proof, = json.loads((PRETTY/"census.json").read_bytes())["records"]
        assert raw == (PRETTY/"bodies.bin").read_bytes()
    assert roles(rows) == roles(proof["object_relocations"])
    body = im.body(start)
    assert c.arms.compare(raw, body, rows)["relocation_qualified"]
    dst = c.bindings(node, c.VA, rows, True)
    src = c.bindings(im, start, rows, False, dst)
    for a, b in zip(dst, src, strict=True):
        for field in ("literal", "helper", "external"):
            assert a.get(field) == b.get(field)
    frame = im.frames[start]
    assert frame["lsda"] is None
    return dict(frame=frame, cie=im.read(frame["cie"], 24).hex(),
                fde=im.read(frame["fde"], 80).hex(), object_sha256=c.digest(raw),
                linked_sha256=c.digest(body), symbol=name)


def main(build):
    node = c.Image(c.ROOT/"artifacts/node/115/hl-node", c.SHA)
    assert c.caller(node, c.VA, True)["site"] == "0x36b1558"
    results = {"target_sha256": c.SHA}
    for mode in ("option", "price"):
        links = [build/f"{mode}-{i}" for i in (1, 2)]
        assert not (links[0]/"tagged_arm_rmp").samefile(links[1]/"tagged_arm_rmp")
        a, b = [capture(node, directory, mode == "option") for directory in links]
        assert a == b
        results[mode] = a
    print(json.dumps(results, indent=2, sort_keys=True))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
