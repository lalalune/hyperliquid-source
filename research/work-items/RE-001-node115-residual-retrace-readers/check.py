"""RE-001 #3929. Connect the 404-byte enum readers to both RetraceLimit visitors."""
from pathlib import Path
import json
import runpy
import sys

import capstone

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
ITEMS = Path("research/work-items")
probe = runpy.run_path(str(ITEMS/"RE-001-node115-residual-retrace/check.py"))
common = probe["common"]
bp, sha, lib = probe["bp"], probe["digest"], probe["lib"]
CASES = [(0x2d13840, 0x17b1fc0, 0x17b2093, 0x17c0230), (0x2d13930, 0x17b53f0, 0x17b54c3, 0x17f3ed0)]


def check(folder):
    image = Path("artifacts/node/115/hl-node").read_bytes()
    if not (sha(image) == probe["SHA"]):
        raise AssertionError()
    frames = {r["start"]: r for r in lib["eh_frame_records"](image)[1]}
    rows = (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").read_text().splitlines()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def body(a):
        return image[a-4096:frames[a]["end"]-4096]

    def call(start, site, dest):
        if not ((site, 5, "call", hex(dest)) in md.disasm_lite(body(start), start)):
            raise AssertionError()
        return image[site-4096:site-4091].hex()

    def measure(sub):
        syms = probe["symbols"](folder/sub)
        records, controls = [], {}

        def select(*args):
            return common["select"](syms, "RetraceLimit", *args)

        def support(a, pair):
            code, refs = common["extract"](pair)
            if not (len(code) == len(body(a))):
                raise AssertionError()
            stats = bp.compare(code, body(a), refs)
            if not (stats["relocation_qualified"]):
                raise AssertionError()
            print(hex(a), len(code), stats["equal_non_relocation_bytes"], "/", stats["non_relocation_bytes"])
            controls[a] = dict(symbol=pair[1].name, source_sha256=sha(code), target_sha256=sha(body(a)),
                               relocations=refs, comparison=stats)
            return refs

        for a, tag in [(0x2d12dd0, "11visit_bytes"), (0x2d12ea0, "9visit_str")]:
            support(a, select(tag, "rmp_serde"))
        for site, entry in [(0x195be71, 0x2d12dd0), (0x195befb, 0x2d12dd0), (0x195bf26, 0x2d12ea0)]:
            call(0x195ba50, site, entry)
        for i, (a, parent, site, px) in enumerate(CASES):
            ledger, = [s.split("\t") for s in rows if s.startswith(hex(a)+"\t")]
            if not (not ledger[-1] and int(ledger[1], 16) == frames[a]["end"]):
                raise AssertionError()
            market = ("PerpMarket", "SpotMarket")[i]
            pair = select("10visit_enum", "13VariantAccess", market)
            source, fields = common["extract"](pair)
            if not (len(source) == len(body(a)) == 230):
                raise AssertionError()
            caller = select(market, "deserialize_enum", "rmp_serde")
            links = support(parent, caller)
            if not (any(r["offset"] == site+1-parent and r["symbol"] == pair[1].name for r in links)):
                raise AssertionError()
            for r, dest, role in zip(fields, [0x195ba50, 0x5f4208, px, 0x60e186, 0x17c0c10],
                                     ["any_inner", b"Px", "2Px", b"Decibps", "7Decibps"], strict=True):
                off = r["offset"]
                if not (r["addend"] == -4 and source[off:off+4] == bytes(4)):
                    raise AssertionError()
                label = r["symbol"]
                if isinstance(role, bytes):
                    elf, sym = syms[label]
                    k = sym["st_value"]
                    lit = elf.get_section(sym["st_shndx"]).data()[k:k+sym["st_size"]]
                    if not (r["type"] == 2 and source[off-3:off] == b"\x48\x8d\x15"):
                        raise AssertionError()
                    if not (lit == role == image[dest:dest+len(role)]):
                        raise AssertionError()
                    r["literal"] = role.decode()
                else:
                    if not (r["type"] == 4 and role in label):
                        raise AssertionError()
                    call(a, a+off-1, dest)
                    support(dest, syms[label])
                r["expected"] = dest
            good = lib["qualified"]
            if not (good(a, source, body(a), fields)):
                raise AssertionError()
            for other in (body(a)[:-1], body(a)+b"\0", body(CASES[1-i][0])):
                if not (not good(a, source, other, fields)):
                    raise AssertionError()
            for k in range(len(source)):
                bad = bytearray(body(a))
                bad[k] ^= 1
                if not (not good(a, source, bad, fields)):
                    raise AssertionError()
            records.append(dict(start=a, end=frames[a]["end"], symbol=pair[1].name, fde=frames[a],
                                parent=parent, site=site, call=call(parent, site, a), source_offset=0,
                                source_body_sha256=sha(source), target_body_sha256=sha(body(a)),
                                target_hex=body(a).hex(), relocations=fields,
                                cfi=common["cfi"](pair, image, frames[a]), comparison=bp.compare(source, body(a), fields)))
            if not (records[0]["source_body_sha256"] == sha(source)):
                raise AssertionError()
        return dict(target_sha256=probe["SHA"], records=records, support=controls), source

    print("Linux x86-64 #115", probe["SHA"])
    result = measure("first")
    if not (result == measure("repeat")):
        raise AssertionError()
    for r in result[0]["records"]:
        print(hex(r["start"]), r["comparison"]["raw_equal_bytes"], "raw,",
              r["comparison"]["equal_non_relocation_bytes"], "fixed")
    print("Two builds agree. Rejected changed lengths, sibling displacements and 460 mutations.")
    return result


if __name__ == "__main__":
    if not (__debug__ and sys.argv[2:] in ([], ["--register"], ["--write"])):
        raise AssertionError()
    doc, blob = check(Path(sys.argv[1]))
    files = {HERE/"comparison.json": (json.dumps(doc, indent=2)+"\n").encode(), HERE/"bodies.bin": blob}
    for path, data in files.items():
        if sys.argv[2:]:
            path.write_bytes(data)
        if not (path.read_bytes() == data):
            raise AssertionError()
        print(sha(data), path.name)
    if sys.argv[2:] == ["--register"]:
        if not (HERE.parent == ITEMS):
            raise AssertionError()
        existing = bp.load_registry(Path.cwd())["windows"]
        ev = str(HERE/"comparison.json")
        delta = []
        for i, r in enumerate(doc["records"]):
            a = r["start"]
            key = f"node115-residual-retrace-readers-{a:x}"
            for w in existing:
                if w["target"] == "node115" and a < w["end"] and w["start"] < r["end"]:
                    if not (w["id"] == key):
                        raise AssertionError()
            delta.append(dict(id=key, component="orderbook", target="node115", start=a, end=r["end"],
                              label=f"RetraceLimit MessagePack Pct or Px under 404-byte reader ({a:#x})",
                              target_body_sha256=r["target_body_sha256"],
                              source=dict(path=str(HERE/"bodies.bin"), encoding="binary", offset=0,
                                          length=230, body_sha256=sha(blob)),
                              source_kind="Rust 1.95.0 ThinLTO derived RetraceLimit visitor",
                              boundary_basis="Full FDE and STT_FUNC with matching CFI and caller linkage",
                              evidence=ev, relocations=dict(path=ev, pointer=["records", i, "relocations"])))
        lib["upsert_windows"](delta, shard="research/byte-windows/fp-orderbook.json",
                              evidence={str(f): sha(b) for f, b in files.items()})
