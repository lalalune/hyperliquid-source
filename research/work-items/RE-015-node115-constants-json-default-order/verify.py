"""Static #115 constants FDE and JSON default-order replay. No probe execution."""
import argparse
import json
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import digest, load_registry, require
from elf_index import sections
from fde_extents import eh_frame_records

def _strict_object_pairs_269_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HARNESS = HERE.parent / "RE-015-i3909-cgu-reloc-placements/harness"
LO, HI = 0x1772F80, 0x1778AD7
PAIR = {0x1775EE0: "10peek_error", 0x1776C20: "5error"}
VERSIONS = ("1.0.149", "1.0.152")


def build(version, tmp):
    probe = tmp / version
    shutil.copytree(HARNESS, probe)
    for crate in ("app", "global_constants"):
        path = probe / crate / "Cargo.toml"
        path.write_text(path.read_text().replace("=1.0.154", "=" + version))
    shutil.copyfile(HERE / (version + ".lock"), probe / "Cargo.lock")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"],
                   cwd=probe, check=True, env=dict(os.environ, RUSTFLAGS="-Csave-temps",
                                                  CARGO_TARGET_DIR=str(probe / "target")))
    return probe / "target/release/deps"


def placements(row):
    """Reuse previously resolved symbols, never derive addresses from measured bytes."""
    va = row["start"]
    report = json.loads((ROOT / row["evidence"]).read_bytes(), object_pairs_hook=_strict_object_pairs_269_0204)
    require(report["target_sha256"] == SHA, "foreign binding report")
    if va == 0x1778770:
        item = report["io_by_value"][str(va)]
        return item["source_sha256"], {int(k): (None, None, v) for k, v in item["imports"].items()}
    item, = (r for r in report["records"] if r["start"] == va)
    if "placed_fields" in item:
        require(not item["relocations"], "partial placement")
        return item["raw_compiled_sha256"], {
            f["offset"]: (f["kind"], f["addend"], f["destination"]) for f in item["placed_fields"]}
    return item["source_sha256"], {
        off: (kind, add, dest) for (off, kind, add, _), dest
        in zip(item["fields"], item["bindings"], strict=True)}


def link(va, body, fields, plan):
    require(len(fields) == len(plan), "field count")
    result = bytearray(body)
    end = 0
    for off, kind, add in fields:
        require(end <= off <= len(body)-4 and body[off:off+4] == bytes(4), "invalid field")
        end = off + 4
        expected, delta, dest = plan[off]
        require(kind in (2, 4, 9) and (expected, delta) in ((kind, add), (None, None)),
                "wrong relocation")
        struct.pack_into("<i", result, off, dest + add - (va + off))
    return bytes(result)


def check_order(read, relative):
    def call(pc, indirect=False):
        opcode = b"\xff\x15" if indirect else b"\xe8"
        code = read(pc, len(opcode)+4)
        require(code.startswith(opcode), "call opcode")
        dest = pc + len(code) + struct.unpack("<i", code[-4:])[0]
        if indirect:
            require(dest == 0x64E23F8, "default slot")
            return relative[dest]
        return dest

    require(call(0x1775E19) == 0x17771B0 and call(0x1775EAD) == 0x1775EE0, "outer calls")
    require(call(0x1777A21, True) == call(0x1777A3B, True) == 0x1773FD0, "default target")
    # Successful deserialize_struct returns into from_trait's trailing-whitespace loop.
    for pc, code in [(0x1775E1E, "803b007557"), (0x1775E3D, "48be0026000001000000"),
                     (0x1775E5B, "480fa3fe7339"), (0x1777277, "c64424074f"),
                     (0x17772B0, "83ff7d0f8477070000"), (0x1777A1A, "83f95d7532"),
                     (0x1777A30, "0fb644240731ed3c4f7506")]:
        expected = bytes.fromhex(code)
        require(read(pc, len(expected)) == expected, f"guard at {pc:#x}")


def target():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(len(data) == 105896032 and digest(data) == SHA, "wrong target")
    secs = {s["name"]: s for s in sections(data)}
    text = secs[".text"]
    def read(va, length):
        offset = va - text["address"] + text["offset"]
        return data[offset:offset+length]

    rela = secs[".rela.dyn"]
    relative = {va: dest for va, kind, dest in struct.iter_unpack(
        "<QQq", data[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
    check_order(read, relative)
    frames = sorted((r for r in eh_frame_records(data)[1] if r["start"] < HI and LO < r["end"]),
                    key=lambda r: r["start"])
    windows = load_registry(ROOT)["windows"]
    rows = sorted((r for r in windows if r["target"] == "node115" and
                   r["start"] < HI and LO < r["end"]), key=lambda r: r["start"])
    require(len(frames) == len(rows) == 40, "incomplete span")
    result = []
    prev = LO
    for frame, row in zip(frames, rows):
        va, end = row["start"], row["end"]
        require(prev <= va < end <= HI and (va, end) == (frame["start"], frame["end"]), "extent")
        prev = end
        require(not row["relocations"] and row["target_body_sha256"] == row["source"]["body_sha256"]
                == digest(read(va, end-va)), "unlinked registry window")
        if va in PAIR:
            require(row.get("dependency") == "vendored-crates", "lost dependency")
        result.append((frame, read(va, end-va), *placements(row)))
    return result


def linked_unwind(start, profile):
    """Apply pointer relocations without trimming the object or captured CFI."""
    fde = bytearray.fromhex(profile["source_fde"])
    cie = bytearray.fromhex(profile["source_cie"])
    f, c = (int(profile[k], 16) for k in ("fde_va", "cie_va"))
    target = bytes.fromhex(profile["target_fde"])
    struct.pack_into("<Ii", fde, 4, f+4-c, start-f-8)
    if profile["lsda"]:
        struct.pack_into("<i", cie, 19, profile["personality_slot"]-c-19)
        struct.pack_into("<i", fde, 17, int(profile["lsda"], 16)-f-17)
    require(cie.hex() == profile["target_cie"], "CIE")
    tail = len(target) - len(fde)
    require(tail in (0, 4) and fde[4:] + bytes(tail) == target[4:], "CFI or padding")
    require(struct.unpack_from("<I", fde)[0] + 4 == len(fde) and
            struct.unpack_from("<I", target)[0] + 4 == len(target), "FDE length")
    return {"linked_fde_sha256": digest(fde), "target_fde_sha256": digest(target),
            "extra_target_nops": tail, "cie_sha256": digest(cie),
            "lsda_bytes": len(profile.get("lsda_bytes", "")) // 2}


def compare_build(frames, deps, version):
    prior = runpy.run_path(str(HERE.parent / "RE-001-node115-l1map-pairs/rebuild.py"))
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    links = prior["PREV"]["relative_relocations"](image)
    objects = {}
    for path in sorted(deps.glob("app-*.o")):
        if ".global_constants-" not in path.name and ".app." not in path.name:
            continue
        obj = prior["NAME"]["Object"](path.read_bytes())
        for sym in obj.syms:
            if sym[1] == 2 and sym[2] and sym[4] and not sym[3]:
                body = obj.section(sym[2])
                if len(body) == sym[4]:
                    objects.setdefault(digest(body), []).append((path, obj, sym))
    records = []
    used = set()
    for frame, captured, sha, plan in frames:
        va = frame["start"]
        candidates = [(path, obj, sym) for path, obj, sym in objects.get(sha, [])
                      if (path, sym[2]) not in used]
        if va in PAIR:
            candidates = [c for c in candidates if ".global_constants-" in c[0].name and
                          "serde_json2de21Deserializer" in c[2][0] and PAIR[va] in c[2][0]]
        if not candidates:
            records.append({**frame, "match": False})
            continue
        path, obj, sym = min(candidates, key=lambda c: ".global_constants-" not in c[0].name)
        used.add((path, sym[2]))
        symbol = sym[0]
        body = obj.section(sym[2])
        fields = sorted((off, kind, add) for off, kind, add, _ in obj.rels(sym[2]))
        unwind = linked_unwind(va, prior["profile"](image, frame, obj, sym, links))
        linked = link(va, body, fields, plan)
        require(linked == captured, f"link mismatch {va:#x}")
        for off, kind, add in fields:
            shifted = dict(plan)
            shifted[off] = (kind, add, plan[off][2] + 8)
            require(link(va, body, fields, shifted) != captured, "shift undetected")
        record = {**frame, **unwind, "match": True, "source_sha256": sha, "linked_sha256": digest(linked),
                  "before": sum(a == b for a, b in zip(body, captured)), "fields": len(fields)}
        if va in PAIR:
            record.update(symbol=symbol.split(".llvm.")[0], relocations=fields)
        records.append(record)
    misses = [hex(r["start"]) for r in records if not r["match"]]
    require(misses == (["0x1773070", "0x1776dc0", "0x1777080"] if version == VERSIONS[0] else []),
            f"unexpected misses {misses}")
    return records


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    require(version == "rustc 1.95.0 (59807616e 2026-04-14)", "compiler")
    frames = target()
    result = {"target_sha256": SHA, "rustc": version, "memchr": "2.7.6"}
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        for v in VERSIONS:
            records = compare_build(frames, build(v, Path(tmp)), v)
            result[v] = records
            hits = [r for r in records if r["match"]]
            print(v, len(hits), "FDEs", sum(r["end"]-r["start"] for r in hits),
                  "bytes", sum(r["fields"] for r in hits), "shift controls")
    dest = HERE / "records.json"
    encoded = json.dumps(result, indent=2) + "\n"
    if args.write:
        dest.write_text(encoded)
    require(dest.read_text() == encoded, "record drift")


if __name__ == "__main__":
    main()
