"""Check actual local view callees of the #115 signal probe in one object."""
import importlib.util
from io import BytesIO
import json
from pathlib import Path
import sys
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = Path("research/work-items/RE-004-node115-spot")
sys.path.insert(0, str(BASE) + "-twap-placement")
import census as views
from census import check, ref, sha

packet = Path(str(BASE) + "-signal")
spec = importlib.util.spec_from_file_location("caller", packet / "compare.py")
caller = importlib.util.module_from_spec(spec)
spec.loader.exec_module(caller)


def swapped_calls(obj, idx, target):
    # Exchange only the symbol indices on the two actual R_X86_64_PLT32 records.
    table, = [s for s in obj.iter_sections() if s["sh_type"] == "SHT_RELA" and s["sh_info"] == idx]
    check(table["sh_entsize"] == 24, "ELF64 RELA")
    a, b = [table["sh_offset"] + i * 24 + 12 for i in (3, 4)]
    data = bytearray(obj.stream.getvalue())
    check(data[a:a+4] != data[b:b+4], "distinct symbols")
    data[a:a+4], data[b:b+4] = data[b:b+4], data[a:a+4]
    changed = ELFFile(BytesIO(data))
    body = obj.get_section(idx).data()
    check(changed.get_section(idx).data() == body, "control text changed")
    try:
        caller.calls(changed, idx, caller.decode(target, caller.VA), caller.decode(body, 0))
    except ValueError as err:
        check(str(err) == "object call", "unexpected rejection")
        return dict(indices=[struct.unpack_from("<I", data, i)[0] for i in (a, b)],
                    rejected=str(err))
    raise ValueError("swapped view calls accepted")


def join(directory):
    image = ref.x.load_image(expected=views.DIGEST)
    ref.static_checks(image)
    ref.tables(image)
    frames = {f["start"]: f for f in caller.eh_frame_records(image.blob)[1]}
    text = ELFFile(BytesIO(image.blob)).get_section_by_name(".text")
    sites = caller.incoming(text.data(), text["sh_addr"], frames)[caller.VA]
    old = json.loads((packet / "comparison.json").read_text())
    previous = json.loads((views.BASE / "comparison.json").read_text())
    check(old["node115"] == previous["target"] == views.DIGEST, "digest")
    check(sites == old["xrefs"], "caller xrefs")
    f = frames[caller.VA]
    check(f == old["frame"], "signal frame")
    objects = [ELFFile(BytesIO(path.read_bytes())) for path in sorted(directory.glob("*twap_views*rcgu.o.rcgu.o"))]
    (obj, sym), = [(o, s) for o in objects for s in o.get_section_by_name(".symtab").iter_symbols()
                   if s["st_info"]["type"] == "STT_FUNC" and "6signal17h" in s.name]
    idx = sym["st_shndx"]
    check(sym["st_value"] == 0 and sym["st_size"] == obj.get_section(idx)["sh_size"], "signal bounds")
    target = ref.blob_at(image, caller.VA, f["end"] - caller.VA)
    report = caller.analyze(obj, idx, image.blob, f, target)
    for key in ("source_body", "target_body", "controls", "raw_equal_positions"):
        check(report[key] == old[key], key)
    print(hex(caller.VA), sym["st_size"], report["raw_equal_positions"], "raw positions, unqualified")
    control = swapped_calls(obj, idx, target)
    print("Swapped symbols, unchanged code rejected", control)
    results, bindings = [], {}
    for i, name, va in [(3, "running", ref.RUNNING), (4, "trigger", ref.TRIGGER)]:
        edge = report["calls"][i]
        check(edge["target"] == va and edge["relocation"] == 4 and edge["addend"] == -4, "edge")
        section = obj.get_section_by_name(edge["symbol"])
        check(section is not None and section.name.startswith(".text."), "local function")
        label = section.name[6:]
        symbol, = obj.get_section_by_name(".symtab").get_symbol_by_name(label)
        check(symbol["st_info"]["bind"] == "STB_LOCAL", "local binding")
        row, body, _ = views.resolve(image, objects, frames[va], label, previous[name], 0)
        offset = 1167 if name == "running" else 0
        check((views.HERE / "bodies.bin").read_bytes()[offset:offset+len(body)] == body, "view bytes")
        for r in row["edges"]:
            check(bindings.setdefault(r["symbol"], r["binding"]) == r["binding"], "shared binding")
        print(hex(edge["site"]), "->", hex(va), name, len(body), row["raw_equal_bytes"], "raw, qualified")
        results.append(dict(site=edge["site"], symbol=label, target=va, body_sha256=sha(body),
                            frame=frames[va], edges=row["edges"], unwind=row["unwind"],
                            byte_flips=row["rejected_byte_flips"], moved=row["rejected_binding_changes"]))
    return dict(node115=views.DIGEST, signal_symbol=sym.name, signal_frame=f,
                signal=report, xrefs=sites, swapped=control, views=results, captured_execution=False)


if __name__ == "__main__":
    encoded = (json.dumps(join(Path(sys.argv[1])), indent=2, sort_keys=True) + "\n").encode()
    output = HERE / "comparison.json"
    if sys.argv[2:] == ["--generate"]:
        output.write_bytes(encoded)
    check(output.read_bytes() == encoded, "comparison drift")
    print("comparison.json", sha(encoded))
