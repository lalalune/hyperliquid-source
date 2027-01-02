#!/usr/bin/env python3
"""RE-015 node 115: audited `constants` function-window set and denominator (issue 3909).

Static only; the node is read as data and never executed.

  audit.py            recompute from the binary and the committed inputs, compare byte for byte with records.json
  audit.py --write    recompute with the live registry, rewrite windows.json and records.json

Inputs
- windows.json: the registry windows whose component is `constants` (pinned at --write time).
- ../RE-001-node115-constants-scope-census/census.json: binary-derived anchor census (own anchors and STATIC_CONFIG).
- ../RE-015-node115-constants-gate-closure/records.json: 40-FDE CGU inventory.
- ../RE-015-node115-chain-awsname-decoders/records.json: the decoders above the Chain and AwsName field visitors.
- research/catalogue/byte-coverage.json: generated per-window comparison (raw-equal flag), cross-checked, not edited.
  A window it does not list under constants yet is compared here.
"""
import bisect
import collections
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

def _strict_object_pairs_267_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

TARGET = "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CGU = (0x1772F80, 0x1778AD7)
CHAIN_FMT = (0x1778C60, 0x1778CCA)
# CGU extents registered under another component (serde_json Deserializer::peek_error / ::error, dependency lane).
FOUNDATION_LANE = {(0x1775EE0, 0x1775F46), (0x1776C20, 0x1776C67)}
# Extents that reference a constants anchor but belong to the calling component.
DISPOSED = {
    0x2E11B00: "caller-owned: validator-pair disconnect monitor that inlines the aws_name.rs:213:29 assert",
    0x2C7EE90: "STATIC_CONFIG consumer: node_config.json watcher constructor",
    0x2C7F100: "STATIC_CONFIG consumer: file_mod_time_tracker firewall_ips watcher constructor",
    0x5A6DD30: "consumer: loads AwsName::fmt from a GOT slot as a Display pointer",
    0x3BC9B20: "consumer: action-wire SendMultiSig struct hash that inlines the Chain name lookup, no window since RE-005-node115-wire-low-wave1-withdrawal",
    # base/* functions (foundation); owner evidence in RE-001-node115-constants-window-owners
    0x15474D0: "base crate (foundation): f64 factor selected by the configured AwsName, emitted among base/src functions",
    0x154AA00: "base crate (foundation): api_secrets replica-bucket lookup, called from node/src/aux.rs",
    0x1568D80: "base crate (foundation): LazyLock initializer between base/src/api_secrets.rs and base/src/build_mode.rs",
}
OWNERS = ROOT / "research/work-items/RE-001-node115-constants-window-owners/owners.py"
# Text that only a reader of a constants type can reference. "variant index 0 <= i < 79" is the
# out-of-range text of the derived integer reader of the 79-variant AwsName.
ANCHOR_TEXTS = ("variant index 0 <= i < 79", "enum Chain", "struct StaticConfig")
CHAIN_NAMES = ["Local", "Sandbox", "Testnet", "Mainnet"]
DECODERS = ROOT / "research/work-items/RE-015-node115-chain-awsname-decoders/records.json"
# rmp-serde Deserializer::deserialize_enum instances above the MessagePack visitors: library generics, vendored-crates lane.
LIBRARY_ABOVE = {0x149EA20, 0x17B6A40, 0x2F35C20, 0x478C610}
FORCE = (0x6411220, 0x6411250)  # Once closure vtable + Location of the inlined LazyLock force
RANGES = {  # constants-private data and code (incoming-reference census)
    "rodata_cgu": (0x481928, 0x482150),
    "relro_cgu": (0x64111D8, 0x6411450),
    "aws_table_b": (0x6410CE8, 0x64111D8),
    "aws_table_a": (0x63F8788, 0x63F8788 + 79 * 16),
    "f64_table": (0x4671D0, 0x4671D0 + 79 * 8),
    "cgu_got": (0x64E23E0, 0x64E2418),
    "cgu_code": CGU,
}
STATIC_CONFIG = (0x64F06C0, 0x64F06C8)
STATIC_CONFIG_GOT = (0x64E0918, 0x64E0920)
SKIP_TWIN_BELOW = 24


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Img:
    def __init__(self):
        self.data = (ROOT / TARGET).read_bytes()
        if sha(self.data) != SHA256:
            sys.exit("node 115 digest mismatch")
        self.secs = sections(self.data)
        self.text = next(s for s in self.secs if s["name"] == ".text")
        self.fdes = sorted({(f["start"], f["end"]) for f in fde_extents(self.data)[1]})
        self.fde_set = set(self.fdes)
        self.starts = [f[0] for f in self.fdes]
        self.md = Cs(CS_ARCH_X86, CS_MODE_64)
        self.md.detail = True

    def off(self, va):
        return va - self.text["address"] + self.text["offset"]

    def body(self, s, e):
        return self.data[self.off(s):self.off(e)]

    def insns(self, s, e):
        return list(self.md.disasm(self.body(s, e), s))


def in_range(v, r):
    return r[0] <= v < r[1]


def refs_of(img, s, e):
    """Capstone-confirmed RIP-relative operands and direct call/jmp targets of one FDE."""
    rip, branch = [], []
    for ins in img.insns(s, e):
        for op in ins.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                rip.append((ins.address, ins.address + ins.size + op.mem.disp))
        if ins.mnemonic in ("call", "jmp") or ins.mnemonic.startswith("j"):
            if ins.operands and ins.operands[0].type == X86_OP_IMM:
                branch.append((ins.address, ins.operands[0].imm, ins.mnemonic))
    return rip, branch


def classify_refs(rip):
    own = collections.Counter()
    force = static_cfg = 0
    for _, t in rip:
        if in_range(t, FORCE):
            force += 1
        elif in_range(t, STATIC_CONFIG) or in_range(t, STATIC_CONFIG_GOT):
            static_cfg += 1
        else:
            for name, r in RANGES.items():
                if in_range(t, r):
                    own[name] += 1
    return dict(sorted(own.items())), force, static_cfg


def mask_fields(img, s, e):
    """Byte offset -> destination of every RIP-relative disp32 and rel32 branch field of one FDE."""
    fs = {}
    for ins in img.insns(s, e):
        if ins.disp_size == 4:
            for op in ins.operands:
                if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                    fs[ins.address - s + ins.disp_offset] = ins.address + ins.size + op.mem.disp
        if ins.imm_size == 4 and (ins.mnemonic in ("call", "jmp") or ins.mnemonic.startswith("j")):
            fs[ins.address - s + ins.imm_offset] = ins.operands[0].imm
    return fs


def pointee_is(n, cell, name):
    p = n.rel.get(cell)
    o = n.off(p) if p else None
    return o is not None and n.d[o:o + len(name)] == name.encode()


def text_anchor_rows(img):
    """Binary-derived: every FDE that references an anchor text (directly or through a relocated
    pointer cell) or a relocated name pool or name-pointer array of Chain or AwsName."""
    spec = importlib.util.spec_from_file_location("re001_constants_window_owners", OWNERS)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    n = mod.Node()
    aws = [n.string(RANGES["aws_table_a"][0] + 16 * i) for i in range(79)]
    rows = []
    for text in ANCHOR_TEXTS:
        raw, at = text.encode(), -1
        while (at := n.d.find(raw, at + 1)) >= 0:
            va = next((x["address"] + at - x["offset"] for x in n.secs
                       if x["name"] not in (".bss", ".tbss") and x["offset"] <= at < x["offset"] + x["size"]), None)
            if va is not None:
                rows.append({"text": text, "va": hex(va), "referenced_by": [hex(a) for a in n.referrers(va)]})
    for slot in sorted(n.rel):
        first = n.string(slot)
        for label, names in (("Chain", CHAIN_NAMES), ("AwsName", aws)):
            if first == names[0] and [n.string(slot + 16 * i) for i in range(len(names))] == names:
                rows.append({"pool": label, "va": hex(slot), "referenced_by": [hex(a) for a in n.referrers(slot)]})
        for label, names in (("Chain", CHAIN_NAMES), ("AwsName", aws)):
            if all(pointee_is(n, slot + 8 * i, x) for i, x in enumerate(names)):
                rows.append({"pointer_array": label, "va": hex(slot), "referenced_by": [hex(a) for a in n.referrers(slot)]})
    return rows


def registry_windows():
    sys.path.insert(0, str(ROOT / "tools"))
    import byte_progress
    return [w for w in byte_progress.load_registry(ROOT)["windows"] if w.get("target") == "node115"]


def live_pins(img):
    reg = registry_windows()
    cons = sorted((w for w in reg if w["component"] == "constants"), key=lambda w: (w["start"], w["id"]))
    cov = coverage_index()
    rows = []
    for w in cons:
        c = cov.get(w["id"]) or compared(img, w)
        rows.append({"id": w["id"], "start": w["start"], "end": w["end"], "dependency": w.get("dependency"),
                     "target_body_sha256": w["target_body_sha256"], "raw_equal": c["raw_equal"],
                     "relocation_qualified": c["relocation_qualified"]})
    by = collections.defaultdict(list)
    for w in reg:
        by[(w["start"], w["end"])].append(w)
    comps = {}
    for (s, e), ws in by.items():
        comps[f"{s:#x}"] = sorted({w["component"] for w in ws})
    return rows, comps


def compared(img, w):
    from byte_progress import compare
    src, ref = w["source"], w.get("relocations")
    rows = json.loads((ROOT / ref["path"]).read_text(), object_pairs_hook=_strict_object_pairs_267_0104) if ref else []
    for key in ref["pointer"] if ref else ():
        rows = rows[key]
    at, size = src.get("offset", 0), w["end"] - w["start"]
    return compare((ROOT / src["path"]).read_bytes()[at:at + size], img.body(w["start"], w["end"]), rows)


class Seen(dict):
    """Component snapshot that records which extents the audit consulted."""
    def __init__(self, d):
        super().__init__(d)
        self.used = {}

    def get(self, k, default=None):
        v = super().get(k, default)
        self.used[k] = v
        return v


_COV = None


def coverage_index():
    global _COV
    if _COV is None:
        d = json.loads((ROOT / "research/catalogue/byte-coverage.json").read_text(), object_pairs_hook=_strict_object_pairs_267_0104)
        _COV = {w["id"]: w for w in d["windows"] if w.get("component") == "constants"}
    return _COV


def compute(img, pins, comps, text_rows=None):
    D = [(w["start"], w["end"]) for w in pins]
    dset = set(D)
    out = {"target": {"path": TARGET, "sha256": SHA256}}
    # 1. every pinned window is a complete .eh_frame FDE whose body hash matches the registry record.
    not_fde = [hex(s) for s, e in D if (s, e) not in img.fde_set]
    bad_hash = [w["id"] for w in pins if sha(img.body(w["start"], w["end"])) != w["target_body_sha256"]]
    dup = [hex(s) for (s, e), n in collections.Counter(D).items() if n > 1]
    ext = sorted(dset)
    overlap = [hex(b[0]) for a, b in zip(ext, ext[1:]) if b[0] < a[1]]
    first_party = [w for w in pins if not w["dependency"]]
    dependency = [w for w in pins if w["dependency"]]
    raw = [w for w in pins if w["raw_equal"]]
    norm = [w for w in pins if not w["raw_equal"]]
    fp_raw = [w for w in first_party if w["raw_equal"]]
    fp_norm = [w for w in first_party if not w["raw_equal"]]
    dep_raw = [w for w in dependency if w["raw_equal"]]
    out["window_set"] = {
        "windows": len(pins), "bytes": sum(e - s for s, e in D),
        "distinct_extents": len(dset), "not_complete_fde": not_fde, "body_hash_mismatch": bad_hash,
        "duplicate_extents": dup, "overlaps": overlap,
        "first_party": len(first_party), "first_party_bytes": sum(w["end"] - w["start"] for w in first_party),
        "first_party_raw_equal": len(fp_raw), "first_party_normalized_only": len(fp_norm),
        "dependency_lane": len(dependency), "dependency_lane_bytes": sum(w["end"] - w["start"] for w in dependency),
        "dependency_lane_raw_equal": len(dep_raw),
        "dependency_lanes": dict(sorted(collections.Counter(w["dependency"] for w in dependency).items())),
        "raw_equal": len(raw), "normalized_only": len(norm),
        "normalized_only_ids": [f"{w['start']:#x}" for w in norm],
        "all_relocation_qualified": all(w["relocation_qualified"] for w in pins),
    }
    # 2. CGU completeness: the 40 node FDEs of the CGU span plus Chain::fmt.
    cgu_fdes = [f for f in img.fdes if CGU[0] <= f[0] < CGU[1]]
    gate = json.loads((ROOT / "research/work-items/RE-015-node115-constants-gate-closure/records.json").read_text(), object_pairs_hook=_strict_object_pairs_267_0104)
    inv = {(int(f["start"], 16), int(f["end"], 16)) for f in gate["cgu_inventory"]} | {CHAIN_FMT}
    cgu_all = set(cgu_fdes) | {CHAIN_FMT}
    out["cgu"] = {
        "node_fdes_in_span": len(cgu_fdes), "inventory_plus_chain_fmt": len(inv),
        "inventory_equals_node_fdes": inv == cgu_all,
        "in_window_set": len(cgu_all & dset),
        "foundation_lane": sorted(hex(s) for s, e in cgu_all & FOUNDATION_LANE),
        "unaccounted": sorted(hex(s) for s, e in cgu_all - dset - FOUNDATION_LANE),
        "foundation_lane_components": {hex(s): comps.get(hex(s)) for s, e in sorted(FOUNDATION_LANE)},
    }
    # 3. own-anchor census (binary-derived, pinned) against the window set and the disposals.
    cen = json.loads((ROOT / "research/work-items/RE-001-node115-constants-scope-census/census.json").read_text(), object_pairs_hook=_strict_object_pairs_267_0104)
    own_rows = [r for r in cen["rows"] if any(not a.startswith("static-config") for a in r["anchors"])]
    own_ext = {(int(r["start"], 16), int(r["end"], 16)) for r in own_rows}
    disposed_ext = {s: next((r for r in cen["rows"] if int(r["start"], 16) == s), None) for s in DISPOSED}
    out["own_anchor_census"] = {
        "own_anchor_fdes": len(own_ext),
        "in_window_set": len(own_ext & dset),
        "disposed": sorted(hex(s) for s, e in own_ext - dset),
        "unaccounted": sorted(hex(s) for s, e in own_ext - dset if s not in DISPOSED),
    }
    # 3b. text and name-pool anchors, recomputed from the binary.
    text_rows = text_anchor_rows(img) if text_rows is None else text_rows
    starts = {s for s, e in dset}
    hit = {int(a, 16) for r in text_rows for a in r["referenced_by"]}
    elsewhere = collections.defaultdict(list)
    for a in sorted(hit - starts - set(DISPOSED)):
        for c in comps.get(hex(a)) or []:
            elsewhere[c].append(hex(a))
    out["text_anchor_census"] = {
        "anchors": text_rows, "fdes": len(hit), "in_window_set": len(hit & starts),
        "registered_consumers": elsewhere,
        "unaccounted": sorted(hex(a) for a in hit - starts if a not in DISPOSED and not comps.get(hex(a))),
    }
    # 3c. decoders that reach a Chain or AwsName field visitor through the library's enum adapters. They hold no name themselves.
    found = json.loads(DECODERS.read_text(), object_pairs_hook=_strict_object_pairs_267_0104)
    above = {int(d["start"], 16) for d in found["decoders"] if d["type"]} | {int(a, 16) for a in found["closure"]["others_above"]}
    out["decoder_census"] = {
        "decoders": len(above), "in_window_set": len(above & starts), "library_generics": sorted(map(hex, above & LIBRARY_ABOVE)),
        "unaccounted": sorted(map(hex, above - starts - LIBRARY_ABOVE)),
    }
    # 4. dispositions: constants references inside each excluded extent, by capstone.
    disp = []
    for s, why in sorted(DISPOSED.items()):
        fde = next(f for f in img.fdes if f[0] == s)
        rip, branch = refs_of(img, *fde)
        own, force, scfg = classify_refs(rip)
        dstarts = {a for a, b in dset}
        calls_in = sorted({hex(t) for _, t, m in branch if m == "call" and (t in dstarts or in_range(t, CGU))})
        loc_sites = sorted(hex(a) for a, t in rip if 0x6411208 <= t < 0x6411220)
        disp.append({"start": hex(s), "end": hex(fde[1]), "bytes": fde[1] - fde[0], "reason": why,
                     "own_anchor_operands": own, "static_config_force_operands": force,
                     "static_config_operands": scfg, "aws_name_rs_213_29_sites": loc_sites,
                     "direct_calls_into_window_set": calls_in, "registered_components": comps.get(hex(s), [])})
    out["dispositions"] = disp
    # 5. masked twins of every window of >= 24 B over all node FDEs of the same size.
    bysize = collections.defaultdict(list)
    for f in img.fdes:
        bysize[f[1] - f[0]].append(f)
    twin_rows = []
    outside = collections.Counter()
    unreg = []
    for w in pins:
        s, e = w["start"], w["end"]
        n = e - s
        if n < SKIP_TWIN_BELOW:
            continue
        body = img.body(s, e)
        mask = bytearray(b"\x01" * n)
        wf = mask_fields(img, s, e)
        for p in wf:
            for k in range(4):
                if p + k < n:
                    mask[p + k] = 0
        for a, b in bysize[n]:
            if (a, b) == (s, e):
                continue
            other = img.body(a, b)
            if all(body[i] == other[i] for i in range(n) if mask[i]):
                if (a, b) in dset:
                    outside["in_window_set"] += 1
                else:
                    cs = comps.get(hex(a), [])
                    if not cs:
                        tf = mask_fields(img, a, b)
                        # destinations outside the extent itself; in-extent branches are compared as bytes
                        diff = sorted(hex(p) for p in wf if tf.get(p) is None
                                      or ((wf[p] < s or wf[p] >= e) and wf[p] != tf[p]))
                        unreg.append({"window": hex(s), "twin": hex(a), "bytes": n,
                                      "fields": len(wf), "fields_with_different_destination": len(diff),
                                      "same_destination_twin": not diff})
                    for c in cs or ["(unregistered)"]:
                        outside[c] += 1
    out["masked_twins"] = {
        "windows_scanned": sum(1 for s, e in D if e - s >= SKIP_TWIN_BELOW),
        "twin_pairs_by_registered_component": dict(sorted(outside.items())),
        "unregistered_twin_pairs": unreg,
        "unregistered_same_destination_twins": [u for u in unreg if u["same_destination_twin"]],
    }
    return out


def main():
    img = Img()
    if "--write" in sys.argv:
        pins, comps = live_pins(img)
        comps = Seen(comps)
        compute(img, pins, comps)
        (HERE / "windows.json").write_text(json.dumps({"note": "registry windows with component constants, pinned at --write time; component_snapshot holds only the extents the audit consulted",
                                                         "windows": pins, "component_snapshot": dict(sorted(comps.used.items()))}, indent=0) + "\n")
    store = json.loads((HERE / "windows.json").read_text(), object_pairs_hook=_strict_object_pairs_267_0104)
    out = compute(img, store["windows"], store["component_snapshot"])
    blob = (json.dumps(out, indent=1) + "\n").encode()
    if "--write" in sys.argv:
        (HERE / "records.json").write_bytes(blob)
    elif (HERE / "records.json").read_bytes() != blob:
        sys.exit("records.json mismatch")
    print(json.dumps({k: out[k] for k in ("window_set", "cgu", "own_anchor_census", "text_anchor_census", "decoder_census", "masked_twins")}))


if __name__ == "__main__":
    main()
