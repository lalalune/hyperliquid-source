"""RE-010 #3914. Additional negative controls on the actual borrowed writer object."""
from pathlib import Path
import runpy
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parents[1]
probe = runpy.run_path(str(HERE / "verify.py"))
reject = runpy.run_path(str(HERE / "linked-replay/controls.py"))["reject"]


def controls(out):
    compiled = probe["build"](out)
    elf = (out / "release/hl_l1s_maser_bin").read_bytes()
    objects = probe["save_objects"](HERE / "harness", out, elf)
    secs = probe["sections"](elf)
    syms = probe["symbols"](elf, secs)
    pairs = []
    print("ELF", probe["digest"](elf))
    for f, group in zip(probe["FUNCS"], compiled, strict=True):
        items = []
        for link in group["links"]:
            start = link["start"]
            body = probe["read"](elf, secs, start, f["end"] - f["start"])
            items.append((body, link))
            name = link["object"]["symbol"]
            obj = objects[name]
            print(f["name"], hex(start), name, probe["digest"](body))
            print("calls", {hex(o): hex(c["address"]) for o, c in link["calls"].items()})
            print("data", link["data"])
            print("member", probe["digest"](obj), "fields", link["object"]["fields"])
            table, = [s for s in probe["sections"](obj) if s["name"] == ".rela.text." + name]
            for i, row in enumerate(link["object"]["fields"]):
                bad = bytearray(obj)
                pos = table["offset"] + i * 24
                # A type-only change never alters a byte of the linked wrapper.
                struct.pack_into("<I", bad, pos + 8, 41 if row["kind"] == 9 else 9)
                reject("borrowed RELA field", probe["check_object"], bad, name, body, link,
                       elf, probe["rows_of"](f))
            # Re-read the ELF after redirecting one GOT slot or changing any literal.
            for ref in link["data"].values():
                bad = bytearray(elf)
                if "literal" in ref:
                    ro, = [s for s in secs if s["name"] == ".rodata"]
                    bad[ro["offset"] + ref["address"] - ro["address"]] ^= 1
                    why = "literal"
                else:
                    dyn, = [s for s in secs if s["name"] == ".rela.dyn"]
                    entries = struct.iter_unpack("<QQq", probe["table"](elf, secs, ".rela.dyn"))
                    pos, = [dyn["offset"] + 24 * i for i, r in enumerate(entries) if r[0] == ref["address"]]
                    bad[pos + 16] ^= 1
                    why = "probe GOT relocation"
                reject(why, probe["check"], f, body, start, bad, secs, {}, syms)
        pairs.append(items)
    main, extra = pairs
    choose = probe["select_borrowed"]
    probe["require"](choose([main[::-1], extra]) == pairs, "address-order selection")
    reject("ambiguous borrowed instance", choose, [[main[0], main[0]], extra])
    reject("ambiguous borrowed instance", choose, [[main[1], main[1]], extra])
    reject("borrowed instance counts", choose, [main, []])
    print("order independent, selected", hex(main[0][1]["start"]), hex(extra[0][1]["start"]))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        controls(Path(sys.argv[1]) if len(sys.argv) == 2 else Path(tmp))
