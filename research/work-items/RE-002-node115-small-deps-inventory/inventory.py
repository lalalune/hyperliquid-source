#!/usr/bin/env python3
"""Function inventory of three small dependencies of node 115: compiler-builtins, socket2 and zstd (zstd-sys).

verify   recompute the inventory from the captured binary and the registry shards and check inventory.json
build    write inventory.json

compiler-builtins: every unwind-table function whose start lies in the compiler_builtins block of .text
(after the four jemalloc link thunks, before the CRT tail) plus the FDE-less __popcountdi2 body.
socket2: functions that reference a socket2 panic Location, and the two keepalive helpers of
RE-002-node115-socket2-version-callers. Each row says which registered window covers it.
zstd: every unwind-table function whose start lies in the zstd-sys block of .text (after the snappy tail, before
lz4) plus the two FDE-less HUF assembly bodies; every byte of the block outside windows must be padding.
"""
import bisect, hashlib, importlib.util, json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import unwind_index  # noqa: E402

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CB_BLOCK = (0x63efd60, 0x63f09d0)
POPCOUNT = (0x63f0960, 0x63f09c2)
ZSTD_BLOCK = (0x620dd50, 0x62e5072)
ZSTD_ASM = ((0x62e4700, 0x62e4b7d), (0x62e4b7d, 0x62e5072))
PAD = set(b"\x90\xcc\x66\x0f\x1f\x2e\x84\x00\x40\x44\x80")
OUT = HERE / "inventory.json"
NATIVE_BLOCK = (0x5d0ed60, 0x63efd60)
KECCAK = (0x633a000, ROOT / "research/work-items/RE-002-node115-keccak-native-link/linked-text.bin")


def native(data, secs, entries, ws):
    """Every unwind-table start and every window in the native-library block before compiler-builtins."""
    a, b = NATIVE_BLOCK
    text = [x for x in secs if x["name"] == ".text"][0]
    at = lambda va, n: data[va - text["address"] + text["offset"]:va - text["address"] + text["offset"] + n]
    fde = sorted(e["start"] for e in entries if a <= e["start"] < b)
    inb = sorted(w for w in ws if a <= w[0] < b)
    starts = {w[0] for w in inb}
    assert inb[-1][1] <= b
    gaps, prev = [], a
    for w in inb:
        assert w[0] >= prev, "overlap"
        if w[0] > prev:
            gaps.append((prev, w[0]))
        prev = w[1]
    keccak = KECCAK[1].read_bytes()
    nonpad = []
    for g0, g1 in gaps:
        raw = at(g0, g1 - g0)
        if set(raw) <= PAD:
            continue
        k0, k1 = KECCAK[0], KECCAK[0] + len(keccak)
        lo, hi = max(g0, k0), min(g1, k1)
        explained = lo < hi and raw[lo - g0:hi - g0] == keccak[lo - k0:hi - k0] and set(raw[:lo - g0] + raw[hi - g0:]) <= PAD
        nonpad.append(dict(start=hex(g0), end=hex(g1), bytes=g1 - g0,
                           explained_by="RE-002-node115-keccak-native-link linked-text.bin %#x..%#x" % (lo, hi) if explained else None))
    deps = {}
    for w in inb:
        deps[w[3]] = deps.get(w[3], 0) + 1
    libs = {}
    for w in inb:
        k = LABEL_CRATE.get(w[6], w[6])
        n, nb = libs.get(k, (0, 0))
        libs[k] = (n + 1, nb + w[1] - w[0])
    libs = {k: dict(windows=v[0], bytes=v[1]) for k, v in sorted(libs.items(), key=lambda kv: -kv[1][1])}
    comps = {}
    for w in inb:
        comps[w[4]] = comps.get(w[4], 0) + 1
    refs = {}
    for k in libs:
        rows = [dict(start=hex(w[0]), end=hex(w[1])) for w in inb if LABEL_CRATE.get(w[6], w[6]) == k]
        refs[k] = data_refs(data, secs, rows)
    sent = json.loads(SENTINELS.read_text())["sentinels"]
    for v in refs.values():
        v["sentinels"] = {t: sent[t] for t in v["file_backed_uncovered"] if t in sent}
        v["file_backed_uncovered"] = [t for t in v["file_backed_uncovered"] if t not in sent]
    outside = [dict(id=w[2], start=hex(w[0]), bytes=w[1] - w[0]) for w in ws
               if w[3] == "native-libraries" and not a <= w[0] < b]
    return dict(block=[hex(a), hex(b)], fde_starts=len(fde), fde_starts_without_window_start=[hex(x) for x in fde if x not in starts],
                windows=len(inb), bytes=sum(w[1] - w[0] for w in inb), fde_less_windows=[dict(id=w[2], start=hex(w[0]), bytes=w[1] - w[0]) for w in inb if w[0] not in set(fde)],
                dependencies=deps, components=comps, label_crates=libs, padding_gaps=len(gaps) - len(nonpad),
                padding_bytes=sum(g1 - g0 for g0, g1 in gaps) - sum(r["bytes"] for r in nonpad),
                non_padding_gaps=nonpad, native_windows_outside_block=outside, data_refs_by_label_crate=refs)


LABEL_CRATE = {"BLST": "blst", "libbzip2": "bzip2-sys", "Zstandard": "zstd-sys"}
DATA_OPEN = ("librocksdb-sys", "tikv-jemalloc-sys")
SENTINELS = ROOT / "research/work-items/RE-002-node115-bzip2-data/records.json"
FILE_DATA = (".rodata", ".data.rel.ro", ".data", ".tdata")


def data_windows():
    out = []
    files = [ROOT / "research/data-windows.json"] + sorted((ROOT / "research/data-windows").glob("*.json"))
    for f in files:
        for w in json.loads(f.read_text()).get("data_windows", []):
            out.append((w["address"], w["address"] + w["size"], w["id"]))
    return sorted(out)


def data_refs(data, secs, rows):
    """RIP-relative operands of the given function rows that land in file-backed data sections, and their data-window coverage."""
    import re
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    text = [x for x in secs if x["name"] == ".text"][0]
    sec = [(x["name"], x["address"], x["address"] + x["size"]) for x in secs if x["name"] in FILE_DATA + (".bss", ".tbss", ".got", ".got.plt", ".text")]
    rip = re.compile(r"\[rip ([+-]) (0x[0-9a-f]+)\]")
    targets = dict()
    for r in rows:
        a, b = int(r["start"], 16), int(r["end"], 16)
        code = data[a - text["address"] + text["offset"]:b - text["address"] + text["offset"]]
        for addr, size, mnem, ops in md.disasm_lite(code, a):
            m = rip.search(ops)
            if m:
                d = int(m.group(2), 16)
                t = addr + size + (d if m.group(1) == "+" else -d)
                name = [n for n, lo, hi in sec if lo <= t < hi]
                targets.setdefault(t, name[0] if name else "other")
    dws = data_windows()
    starts = [w[0] for w in dws]
    out = dict()
    uncovered = []
    for t, name in sorted(targets.items()):
        o = out.setdefault(name, dict(targets=0, covered=0))
        o["targets"] = o["targets"] + 1
        if name not in FILE_DATA:
            continue
        i = bisect.bisect_right(starts, t) - 1
        hit = any(dws[j][0] <= t < dws[j][1] for j in range(max(0, i - 64), i + 1))
        o["covered"] = o["covered"] + int(hit)
        if not hit:
            uncovered.append(hex(t))
    return dict(by_section=dict(sorted(out.items())), file_backed_uncovered=uncovered)


def windows():
    out = []
    for f in sorted((ROOT / "research/byte-windows").glob("*.json")):
        d = json.loads(f.read_text())
        ws = d.get("windows", []) if isinstance(d, dict) else d
        for w in ws:
            if w.get("target") == "node115" and isinstance(w.get("start"), int):
                out.append((w["start"], w["end"], w["id"], w.get("dependency"), w.get("component"), f.name,
                            str(w.get("label") or "").split(" ")[0]))
    return sorted(out)


def cover(ws, s, e):
    return [w for w in ws if w[0] < e and s < w[1]]


def row(ws, s, e, kind):
    c = cover(ws, s, e)
    exact = [w for w in c if w[0] == s and w[1] == e]
    return dict(start=hex(s), end=hex(e), bytes=e - s, kind=kind,
                windows=[dict(id=w[2], dependency=w[3], component=w[4], shard=w[5]) for w in c],
                exact=bool(exact))


def compute():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert hashlib.sha256(data).hexdigest() == TARGET
    secs, entries = unwind_index(data)
    ws = windows()
    starts = sorted(e["start"] for e in entries)
    rows = []
    for e in sorted(entries, key=lambda e: e["start"]):
        s = e["start"]
        if CB_BLOCK[0] <= s < CB_BLOCK[1]:
            c = [w for w in ws if w[0] == s]
            end = c[0][1] if c else e["next_index_upper_bound"]
            rows.append(row(ws, s, end, "fde"))
    rows.append(row(ws, POPCOUNT[0], POPCOUNT[1], "fde-less body"))
    rows.sort(key=lambda r: int(r["start"], 16))
    before = [w for w in ws if w[1] <= CB_BLOCK[0]][-1]
    after = [w for w in ws if w[0] >= CB_BLOCK[1]][0]
    tagged_elsewhere = [w[2] for w in ws if w[3] == "compiler-builtins" and not (CB_BLOCK[0] <= w[0] < CB_BLOCK[1])]
    spec = importlib.util.spec_from_file_location("s2", ROOT / "research/work-items/RE-002-node115-socket2-version-callers/names.py")
    s2 = importlib.util.module_from_spec(spec); spec.loader.exec_module(s2)
    d2, ent2, text, rel = s2.load()
    locs = s2.locations(d2, rel)
    body = d2[text["offset"]:text["offset"] + text["size"]]
    refs = {}
    import struct
    for m in s2.LEA.finditer(body):
        i = m.start(); va = text["address"] + i
        tgt = va + 7 + struct.unpack_from("<i", body, i + 3)[0]
        if tgt in locs and locs[tgt][0].startswith("socket2-"):
            f = starts[bisect.bisect_right(starts, va) - 1]
            refs.setdefault(f, set()).add("%s:%d" % (locs[tgt][1].split("z_vendor/")[-1], locs[tgt][2]))
    s2rows = [row(ws, h, h + 227, "keepalive helper") for h in s2.HELPERS]
    loc_fns = [dict(start=hex(f), locations=sorted(v)) for f, v in sorted(refs.items())]
    zrows = []
    for e in sorted(entries, key=lambda e: e["start"]):
        s = e["start"]
        if ZSTD_BLOCK[0] <= s < ZSTD_BLOCK[1]:
            c = [w for w in ws if w[0] == s]
            zrows.append(row(ws, s, c[0][1] if c else e["next_index_upper_bound"], "fde"))
    for a, b in ZSTD_ASM:
        assert not any(a <= e["start"] < b for e in entries)
        zrows.append(row(ws, a, b, "fde-less asm body"))
    zrows.sort(key=lambda r: int(r["start"], 16))
    text_sec = [x for x in secs if x["name"] == ".text"][0]
    inb = sorted(w for w in ws if w[0] < ZSTD_BLOCK[1] and ZSTD_BLOCK[0] < w[1])
    gaps, prev = [], ZSTD_BLOCK[0]
    for w in inb:
        if w[0] > prev:
            gaps.append((prev, w[0]))
        prev = max(prev, w[1])
    nonpad = []
    for a, b in gaps:
        o = a - text_sec["address"] + text_sec["offset"]
        if not set(data[o:o + b - a]) <= PAD:
            nonpad.append(hex(a))
    zb = [w for w in ws if w[1] <= ZSTD_BLOCK[0]][-1]
    za = [w for w in ws if w[0] >= ZSTD_BLOCK[1]][0]
    return dict(target_sha256=TARGET,
                compiler_builtins=dict(block=[hex(x) for x in CB_BLOCK], functions=rows,
                                       count=len(rows), bytes=sum(r["bytes"] for r in rows),
                                       registered=sum(1 for r in rows if r["exact"] and all(w["dependency"] == "compiler-builtins" for w in r["windows"])),
                                       neighbour_before=dict(id=before[2], dependency=before[3], end=hex(before[1])),
                                       neighbour_after=dict(id=after[2], dependency=after[3], start=hex(after[0])),
                                       tagged_outside_block=tagged_elsewhere),
                socket2=dict(helpers=s2rows, count=len(s2rows), bytes=sum(r["bytes"] for r in s2rows),
                             registered=sum(1 for r in s2rows if r["exact"] and all(w["dependency"] == "socket2" for w in r["windows"])),
                             functions_referencing_socket2_locations=loc_fns),
                zstd=dict(block=[hex(x) for x in ZSTD_BLOCK], functions=zrows, count=len(zrows),
                          bytes=sum(r["bytes"] for r in zrows),
                          registered=sum(1 for r in zrows if r["exact"] and all(w["dependency"] == "native-libraries" for w in r["windows"])),
                          windows_in_block=len(inb), padding_gaps=len(gaps), padding_bytes=sum(b - a for a, b in gaps),
                          non_padding_gaps=nonpad,
                          neighbour_before=dict(id=zb[2], dependency=zb[3], end=hex(zb[1])),
                          neighbour_after=dict(id=za[2], dependency=za[3], start=hex(za[0])),
                          data_refs=data_refs(data, secs, zrows)),
                native_block=native(data, secs, entries, ws))


def verify():
    inv = compute()
    stored = json.loads(OUT.read_text())
    sr, cr = stored["native_block"].pop("data_refs_by_label_crate"), inv["native_block"].pop("data_refs_by_label_crate")
    assert stored == inv, "inventory.json is stale"
    assert set(sr) == set(cr)
    for k in cr:
        if k in DATA_OPEN:
            assert set(cr[k]["file_backed_uncovered"]) <= set(sr[k]["file_backed_uncovered"]), k
        else:
            assert cr[k] == sr[k], k
    inv["native_block"]["data_refs_by_label_crate"] = cr
    cb, s2 = inv["compiler_builtins"], inv["socket2"]
    assert cb["registered"] == cb["count"] and not cb["tagged_outside_block"]
    assert cb["neighbour_before"]["dependency"] != "compiler-builtins" and cb["neighbour_after"]["dependency"] != "compiler-builtins"
    assert s2["registered"] == s2["count"] == 2
    z = inv["zstd"]
    assert z["registered"] == z["count"] == z["windows_in_block"] and not z["non_padding_gaps"]
    assert not z["data_refs"]["file_backed_uncovered"]
    n = inv["native_block"]
    assert not n["fde_starts_without_window_start"] and set(n["dependencies"]) == {"native-libraries"}
    assert all(r["explained_by"] for r in n["non_padding_gaps"])
    for k, v in n["data_refs_by_label_crate"].items():
        assert k in DATA_OPEN or not v["file_backed_uncovered"], k
    return inv


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "verify"
    if cmd == "build":
        OUT.write_text(json.dumps(compute(), indent=1) + "\n")
    inv = verify()
    cb, s2 = inv["compiler_builtins"], inv["socket2"]
    print("compiler-builtins: %d functions, %d B, %d registered exact; before %s (%s), after %s (%s); tagged outside block: %d" % (
        cb["count"], cb["bytes"], cb["registered"], cb["neighbour_before"]["id"], cb["neighbour_before"]["dependency"],
        cb["neighbour_after"]["id"], cb["neighbour_after"]["dependency"], len(cb["tagged_outside_block"])))
    for r in cb["functions"]:
        print(" ", r["start"], r["end"], r["bytes"], r["kind"], ",".join(w["id"] for w in r["windows"]))
    print("socket2: %d helpers, %d B, %d registered exact" % (s2["count"], s2["bytes"], s2["registered"]))
    for f in s2["functions_referencing_socket2_locations"]:
        print("  location-ref", f["start"], ";".join(f["locations"]))
    z = inv["zstd"]
    print("zstd: %d functions (%d fde-less asm), %d B, %d registered exact; %d windows in block; %d padding gaps (%d B), non-padding gaps: %d; before %s (%s), after %s (%s)" % (
        z["count"], sum(1 for r in z["functions"] if r["kind"] != "fde"), z["bytes"], z["registered"], z["windows_in_block"],
        z["padding_gaps"], z["padding_bytes"], len(z["non_padding_gaps"]), z["neighbour_before"]["id"], z["neighbour_before"]["dependency"],
        z["neighbour_after"]["id"], z["neighbour_after"]["dependency"]))
    for r in z["functions"]:
        print(" ", r["start"], r["end"], r["bytes"], r["kind"], ",".join(w["id"] for w in r["windows"]))
    print("zstd data refs (rip-relative, by target section):", ", ".join("%s %d targets %d in data windows" % (k, v["targets"], v["covered"]) for k, v in z["data_refs"]["by_section"].items()), "; file-backed uncovered:", len(z["data_refs"]["file_backed_uncovered"]))
    n = inv["native_block"]
    print("native block %s..%s: %d fde starts, %d without a window starting there; %d windows, %d B, dependencies %s, components %s" % (
        n["block"][0], n["block"][1], n["fde_starts"], len(n["fde_starts_without_window_start"]), n["windows"], n["bytes"],
        n["dependencies"], n["components"]))
    print("  by label crate:", "; ".join("%s %d w %d B" % (k, v["windows"], v["bytes"]) for k, v in n["label_crates"].items()))
    print("  %d padding gaps (%d B); fde-less windows %d: %s" % (n["padding_gaps"], n["padding_bytes"], len(n["fde_less_windows"]),
        " ".join("%s(%s,%d)" % (r["id"], r["start"], r["bytes"]) for r in n["fde_less_windows"])))
    for r in n["non_padding_gaps"]:
        print("  non-padding gap", r["start"], r["end"], r["bytes"], "explained by", r["explained_by"])
    for k, v in n["data_refs_by_label_crate"].items():
        print("  data refs %s:" % k, ", ".join("%s %d/%d" % (s, x["covered"], x["targets"]) for s, x in v["by_section"].items() if s in FILE_DATA),
              "; file-backed uncovered %d%s; named sentinels %s" % (len(v["file_backed_uncovered"]), " (open)" if k in DATA_OPEN else "", " ".join(v["sentinels"]) or "none"))
    print("  native-libraries windows outside the block:", " ".join("%s(%s,%d)" % (r["id"], r["start"], r["bytes"]) for r in n["native_windows_outside_block"]))
    print("OK")


if __name__ == "__main__":
    main()
