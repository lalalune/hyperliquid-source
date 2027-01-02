"""MIT. Rebuild four lock release frames at #115 layout, keeping their index rows blind."""
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
WORK = Path("work/i3906-pair-b")
sys.path.insert(0, str(HERE.parents[2] / "tools"))
from byte_progress import compare, digest, require
from unwind_compare_115 import Object, sections

NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WAVE = HERE.parent / "RE-001-i3906-foundation-relocations-wave2"
OLD = HERE.parent / "RE-001-node115-foundation-lock-release"
LEDGER = HERE.parent / "RE-002-node115-unwind-comparison"
# start -> preceding indexed PC. No selected .eh_frame or header address as input.
PREV = {0x156f3b0: 0x156f3a0, 0x26e2610: 0x26e1f40,
        0x4787f20: 0x4787e90, 0x4ecd950: 0x4ecd280}


def load(path):
    return json.loads(Path(path).read_bytes())


def built(label):
    out = Path((WORK / (label + ".path")).read_text().strip())
    hits = []
    for file in out.glob("main.driver.*.rcgu.o"):
        obj = Object(file.read_bytes())
        for names, sec, off, size in obj.functions():
            if any("lock_id..Pop$LT$F$GT$" in name and "4drop17h" in name for name in names):
                require(off == 0 and size == len(obj.section(sec)) == 515, "Pop STT_FUNC")
                hits.append((obj, sec, names))
    hit, = hits
    return hit


def direct_control():
    # Same source, ordinary single-CGU object instead of the ThinLTO driver.
    out = WORK / "direct.o"
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--crate-type=lib", "--emit=obj",
                    "-C", "opt-level=3", "-C", "codegen-units=1", "-C", "overflow-checks=yes",
                    "-C", "relocation-model=pic", str(HERE.relative_to(Path.cwd())/"driver.rs"),
                    "-o", out], check=True)
    obj = Object(out.read_bytes())
    (sec, off, n), = [(s, o, n) for names, s, o, n in obj.functions()
                      if any("lock_id..Pop$LT$F$GT$" in name and "4drop17h" in name for name in names)]
    require(obj.frame(sec, off)["range"] == n == len(obj.section(sec)) == 507, "negative build extent")
    eh, pos, end, _, _ = obj._sites[sec, off]
    return obj.section(eh)[pos:end], digest(obj.section(sec))


def compiler():
    obj, sec, names = built("a")
    other, s, aliases = built("b")
    require((sec, names, obj.data) == (s, aliases, other.data), "nonrepeating build")
    frame = obj.frame(sec, 0)
    eh, at, end, (cie, _), base = obj._sites[sec, 0]
    raw = obj.section(eh)[at:end]
    rel = {p-at: v for p, v in obj.relocations(eh).items() if at <= p < end}
    require(set(rel) == {8} and rel[8][0::2] == (2, 0) and obj.place(rel[8]) == (sec, 0)
            and raw[8:12] == bytes(4) and len(raw) == 48 and frame["range"] == 515
            and frame["lsda"] is frame["personality"] is None and cie[8:17] == b"\1zR\0\1x\x10\1\x1b",
            "expected one R_X86_64_PC32 and zR")
    fields, data = [], {}
    for p, (kind, sym, add) in sorted(obj.relocations(sec).items()):
        field = dict(offset=p, kind=kind, addend=add)
        if kind == 22:
            field["relaxation"] = "gottpoff-ie-le"
        fields.append(field)
        _, typ, idx, pos, n = obj.syms[sym]
        if idx and obj.section_name(idx).startswith(".rodata"):
            if typ == 3 and pos == n == 0:
                n = len(obj.section(idx))  # Whole non-mergeable input section.
            else:
                require(typ == 1 and n > 0, "sized template symbol")
            require((kind, add) == (2, -4) and not obj.relocations(idx)
                    and pos + n <= len(obj.section(idx)), "static data reference")
            data[p] = (idx, pos, obj.section(idx)[pos:pos+n])
    require({k: len(v[2]) for k, v in data.items()} == {266: 19, 333: 11, 476: 67}, "data extents")
    body = obj.section(sec)
    meta = dict(object_sha256=digest(obj.data), symbol=names, text_sha256=digest(body),
                relocations=fields, cie_offset=base, cie=cie.hex(), fde_offset=at,
                fde=raw.hex(), fde_rela_at_8=rel[8], text_section=sec)
    return meta, body, cie, raw, data


def baseline():
    shard = "research/byte-windows/fp-foundation.json"
    require(shard in load("research/byte-windows.json")["shards"], "inactive shard")
    rows = [w for w in load(shard)["windows"] if w["start"] in PREV]
    require(len(rows) == 4 and {w["start"] for w in rows} == PREV.keys(), "registry starts")
    with (LEDGER / "open.tsv").open() as src:
        row, = [line.split() for line in src if line.startswith(WAVE.name + "\t")]
        require(row[1] == "not-built" and PREV.keys() <= {int(v, 16) for v in row[5:]}, "open row")
    with (LEDGER / "results.tsv").open() as src:
        next(src)
        require(all(int(line.split()[0], 16) not in PREV for line in src), "bulk result exists")
    return rows


def signed(buf, at):
    return struct.unpack_from("<i", buf, at)[0]


def exact(expected, actual):
    require(expected == actual, "unmasked bytes differ")
    for bit in range(8 * len(expected)):
        bad = bytearray(expected)
        bad[bit // 8] ^= 1 << (bit % 8)
        require(bad != actual, "accepted single-bit mutation")
    return len(expected) * 8


def place(raw, pc, va, base, hdr):
    require(len(raw) >= 12, 'place raw header')
    # Recompute the CIE back-reference and the input PC32 relocation only.
    linked = raw[:4] + struct.pack("<Ii", va + 4 - base, pc - (va + 8)) + raw[12:]
    return linked, struct.pack("<ii", pc - hdr, va - hdr)


def witness(old, pc, text):
    row = min((r for r in old["callers"] if hex(pc) in r["calls"].values()), key=lambda r: r["size"])
    start = int(row["address"], 16)
    stop = start + row["size"]
    require(digest(text(start, row["size"])) == row["target_sha256"], "parent body")
    dis = subprocess.check_output(["objdump", "-d", "-Mintel", "--start-address="+hex(start),
                                   "--stop-address="+hex(stop), NODE], text=True)
    calls = {}
    for site, dst in row["calls"].items():
        p = int(site, 16)
        op = text(p, 5)
        require(dst == hex(pc) and op[0] == 232 and p+5+signed(op, 1) == pc and
                any(line.strip().startswith(site[2:]+":") and "call" in line for line in dis.splitlines()),
                "decoded incoming call")
        calls[site] = op.hex()
    return dict(parent=hex(start), end=hex(stop), calls=calls)


def run():
    node = NODE.read_bytes()
    require(digest(node) == SHA, "wrong node")
    sec = {s["name"]: s for s in sections(node)}

    def read(name, va, n):
        s = sec[name]
        delta = va - s["address"]
        require(0 <= delta and delta + n <= s["size"], name)
        a = s["offset"] + delta
        return node[a:a+n]

    rows = baseline()
    old = load(OLD / "records.json")
    wave = load(WAVE / "comparison.json")
    require(old["target_sha256"] == wave["target"]["sha256"] == SHA, "prior inputs")
    meta, body, cie, raw, data = compiler()
    negative, neg_sha = direct_control()
    meta["direct_control"] = dict(text_sha256=neg_sha, fde=negative.hex(), extent=507)
    require(body[:10].hex() == "4156534881ecb8000000"
            and body[0x1eb:0x1f6].hex() == "4881c4b80000005b415ec3", "stack transitions")
    h = sec[".eh_frame_hdr"]["address"]
    base = sec[".eh_frame"]["address"]
    hdr = read(".eh_frame_hdr", h, sec[".eh_frame_hdr"]["size"])
    require(hdr[:4] == bytes.fromhex("011b033b") and h+4+signed(hdr, 4) == base
            and len(hdr) == 12 + 8*signed(hdr, 8) and read(".eh_frame", base, len(cie)) == cie,
            "header and shared CIE")
    # Only index the predecessor. The selected row is skipped during prediction.
    def neighbor(i):
        start, va = (h+x for x in struct.unpack_from("<ii", hdr, i))
        require(va+8+signed(node, va+8) == start, "neighbor PC")
        return start, va, va+4+signed(node, va)

    require(all(sec[k]["address"] == sec[k]["offset"] for k in (".eh_frame", ".eh_frame_hdr", ".rodata")),
            "read-only segment layout")
    text = lambda a, n: read(".text", a, n)
    result, objects, regions = {}, {}, []
    for w in rows:
        pc = w["start"]
        target = text(pc, len(body))
        src = w["source"]
        ref = w["relocations"]
        rec = wave["records"][ref["pointer"][1]]
        prior, = [r for r in old["records"] if r["start"] == pc]
        placed = (WAVE / "placed.bin").read_bytes()[src["offset"]:src["offset"]+src["length"]]
        require(w["component"] == "foundation" and not w.get("dependency") and w["target"] == "node115"
                and w["end"] == pc+515 and not w.get("unwind") and rec["id"] == w["id"]
                and Path(ref["path"]).resolve() == WAVE/"comparison.json"
                and Path(src["path"]).resolve() == WAVE/"placed.bin"
                and digest(placed) == src["body_sha256"] == rec["source_body_sha256"]
                and digest(target) == w["target_body_sha256"] == prior["target_body_sha256"]
                and digest(body) == rec["prior_source_body_sha256"] == prior["source_body_sha256"]
                and meta["relocations"] == prior["relocations"], "compiler/registry chain")
        check = compare(body, target, meta["relocations"])
        after = compare(placed, target, rec["relocations"])
        require(check == prior["comparison"] and check["relocation_qualified"] and after["relocation_qualified"]
                and len(rec["relocations"]) == 7, "code comparison")
        # Locate the preceding PC by its encoded bytes on an index boundary.
        needle = struct.pack("<i", PREV[pc] - h)
        prev = hdr.index(needle, 12)
        require((prev-12) % 8 == 0 and hdr.find(needle, prev+1) == -1, "unique predecessor")
        before, prev_va, va = neighbor(prev)
        following, next_va, _ = neighbor(prev+16)
        require(before < pc and pc+515 <= following and va+len(raw) == next_va, "physical FDE gap")
        linked, entry = place(raw, pc, va, base, h)
        fde = read(".eh_frame", va, len(linked))
        slot = h+prev+8
        index = read(".eh_frame_hdr", slot, 8)
        flips = exact(linked, fde) + exact(entry, index)
        require(place(raw, pc+1, va, base, h)[0] != fde and place(raw, pc, va, base+4, h)[0] != fde
                and place(raw, pc, va+4, base, h)[1] != index, "redirected frame")
        wrong, _ = place(negative, pc, va, base, h)
        diffs = [i for i, (a,b) in enumerate(zip(wrong, fde, strict=True)) if a != b]
        require(diffs == [12, 13, 32], "direct build must differ in range and CFA advance")
        regions += [(va, va+len(raw)), (slot, slot+8)]
        refs = {}
        for p, (idx, off, blob) in data.items():
            dest = pc+p+4+signed(target, p)
            require(dest == next(b["destination"] for b in prior["bindings"] if b["offset"] == p)
                    and target[p-3:p] == body[p-3:p] in (b"\x48\x8d\x05", b"\x48\x8d\x3d"), "LEA")
            actual = read(".rodata", dest, len(blob))
            require(blob == actual and read(".rodata", dest+1, len(blob)) != blob, "object shift")
            objects[hex(dest)] = dict(section=idx, offset=off, compiler=blob.hex(), node=actual.hex())
            refs[hex(pc+p-3)] = dict(lea=target[p-3:p+4].hex(), target=hex(dest))
        result[hex(pc)] = dict(end=hex(pc+515), registry=w["id"], caller=witness(old, pc, text),
            raw_equal=check["raw_equal_bytes"], outside_fields=check["equal_non_relocation_bytes"],
            wave_raw_equal=after["raw_equal_bytes"], remaining=[r["offset"] for r in rec["relocations"]],
            refs=refs, previous_fde=hex(prev_va), next_fde=hex(next_va), fde_va=hex(va), index_va=hex(slot),
            input_equal=sum(x == y for x,y in zip(raw, fde)), placed=linked.hex(), node=fde.hex(),
            direct_control_differences=diffs,
            predicted_index=entry.hex(), node_index=index.hex(), bit_flips_rejected=flips)
    require(len(objects) == 6, "distinct rodata")
    regions += [(int(a, 16), int(a, 16)+len(r["node"])//2) for a,r in objects.items()]
    registry = load("research/data-windows.json")
    for packet in [registry, *registry["shards"]]:
        for r in (load(packet) if isinstance(packet, str) else packet)["data_windows"]:
            lo = r["address"]
            require(all(lo >= y or lo+r["size"] <= x for x,y in regions), "already registered data")
    totals = dict(fdes=len(result), compiler_fde_equal=sum(r["input_equal"] for r in result.values()),
                  linked_fde_equal=len(result)*len(raw), index_equal=len(result)*8,
                  rejected_bit_flips=sum(r["bit_flips_rejected"] for r in result.values()),
                  rejected_redirects=3*len(result), rejected_direct_frames=len(result),
                  rejected_data_shifts=len(result)*len(data), corroborated_rodata_bytes=sum(len(r["node"])//2 for r in objects.values()))
    report = dict(target_sha256=SHA, compiler=meta, header=hex(h), cie_va=hex(base),
                  windows=result, rodata=objects, totals=totals)
    (WORK / "records.json").write_text(json.dumps(report, indent=2)+"\n")
    print("ThinLTO x2", meta["object_sha256"], "direct control", neg_sha)
    for pc, r in result.items():
        print(pc, "frame", r["fde_va"], "index", r["index_va"], "direct mismatches", r["direct_control_differences"])
    print("PASS", totals)


if __name__ == "__main__":
    run()
