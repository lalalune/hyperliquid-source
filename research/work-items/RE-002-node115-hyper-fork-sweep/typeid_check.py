#!/usr/bin/env python3
"""Show that the 16-byte constant on_user_err compares against in #115 is TypeId::of::<h2::error::Error>().

The census bodies are equal outside relocation fields, but the constant-pool entry they load (pcmpeqb) holds a
TypeId hash, which depends on the build identity of the h2 crate. This script finds, in #115, the 14-byte
Error::type_id functions that load the same constant and the dyn Error vtables that hold them, and checks that the
fmt slots of those vtables are windows labelled as h2::error::Error Debug/Display. Static only.
"""
import json, struct, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import census  # noqa: E402

def main():
    data = (census.ROOT / census.TARGET).read_bytes()
    assert census.sha(data) == census.TARGET_SHA256
    secs = {s["name"]: s for s in census.sections(data)}
    text, rd = secs[".text"], secs[".rela.dyn"]
    t_va, t_off = text["address"], text["offset"]
    doc = json.loads((HERE / "census.json").read_text())
    rel = {}
    for pos in range(rd["offset"], rd["offset"] + rd["size"], 24):
        o, i, a = struct.unpack_from("<QQq", data, pos)
        if (i & 0xFFFFFFFF) == 8:
            rel[o] = a
    labels = {}
    for f in sorted((census.ROOT / "research/byte-windows").glob("*.json")):
        d = json.loads(f.read_text())
        for w in (d if isinstance(d, list) else d.get("windows", [])):
            if isinstance(w.get("start"), int):
                labels[w["start"]] = str(w.get("label"))
    _, _, fdes, fde_by_start = census.load_node115_elf(data)
    out = []
    for r in doc["records"]:
        consts = set()
        for x in r["relocations"]:
            if x.get("kind") == 2:
                pos = t_off + (r["start"] - t_va) + x["offset"]
                if data[pos - 4:pos - 1] == bytes.fromhex("660f74") or data[pos - 3:pos - 1] == bytes.fromhex("0f74"):
                    disp = struct.unpack_from("<i", data, pos)[0]
                    consts.add(r["start"] + x["offset"] + disp - x["addend"])
        for c in sorted(consts):
            impls = []
            for s, e in sorted(fde_by_start.items()):
                if e - s != 14:
                    continue
                body = data[t_off + (s - t_va):t_off + (e - t_va)]
                for k in range(len(body) - 4):
                    if s + k + 4 + struct.unpack_from("<i", body, k)[0] == c:
                        impls.append(s)
                        break
            vts = []
            for s in impls:
                for o, a in rel.items():
                    if a == s:
                        fmts = [labels.get(rel.get(o - k * 8), "") for k in (1, 2, 3, 4)]
                        vts.append({"type_id_fn": hex(s), "vtable_slot": hex(o), "h2_error_fmt_slots": sum("h2..error..Error" in l for l in fmts)})
            const = data[secs[".rodata"]["offset"] + c - secs[".rodata"]["address"]:][:16].hex()
            ok = bool(vts) and all(v["h2_error_fmt_slots"] > 0 for v in vts)
            out.append({"window": r["id"], "constant_va": hex(c), "constant": const, "type_id_impls": vts, "is_h2_error_type_id": ok})
    for row in out:
        print(row["window"], row["constant_va"], row["constant"], len(row["type_id_impls"]), "vtables, h2::Error TypeId:", row["is_h2_error_type_id"])
    (HERE / "typeid.json").write_text(json.dumps(out, indent=1) + "\n")
    return 0 if out and all(r["is_h2_error_type_id"] for r in out) else 1

if __name__ == "__main__":
    sys.exit(main())
