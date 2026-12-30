"""RE-015 / #3909: byte identity of the node #115 global_constants CGU data blocks.

Blocks (node #115 virtual addresses, half-open):
  rodata_cgu  .rodata       0x481928..0x482150   jump tables + string literals of the CGU
  relro_cgu   .data.rel.ro  0x64111d8..0x6411450 panic Locations, Once/dyn vtables
  aws_table   .data.rel.ro  0x6410ce8..0x64111d8 79-entry AwsName (&str) table

Every byte of each block is classified against the harness build:
  raw                identical byte at the same block offset;
  jump_table         4-byte relative cell whose destination maps through a
                     relocation-qualified code pair;
  reloc_pair         R_X86_64_RELATIVE slot whose target maps through a code/data pair;
  reloc_equivalent_body R_X86_64_RELATIVE slot to a CGU function whose node FDE and our
                     FDE have the same size and compare equal outside relocation fields
                     (identical-body twins, e.g. the two Once closure shims);
  reloc_string_equal R_X86_64_RELATIVE slot to a str whose (raw-equal) length and
                     full contents are identical.
Anything else is a mismatch. The harness block is located by the anchor pairs
that the relocation-qualified code windows produce (no search by content).

Static comparison only: the captured node binary is read, never executed.
"""
from __future__ import annotations

import argparse, bisect, glob, hashlib, importlib.util, json, os, shutil, struct, subprocess
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
BASE = ROOT / "research/work-items/RE-015-node115-constants-serde-json-residual-pair/verify.py"
_spec = importlib.util.spec_from_file_location("re015_cgu_base", BASE)
V = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(V)
V.NODE = NODE

EXTRA = [0x5C56920, 0x1778C60, 0x5CA5610, 0x5CA7EA0]
CODE_SPANS = [(0x1772F80, 0x1778CCA)]
BLOCKS = [("rodata_cgu", 0x481928, 0x482150), ("relro_cgu", 0x64111D8, 0x6411450),
          ("aws_table", 0x6410CE8, 0x64111D8)]
SERDE_JSON = "serde_json-1.0.152"
VENDOR = "/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
GOOD = ("raw", "jump_table", "reloc_pair", "reloc_equivalent_body", "reloc_string_equal")


def _strict_object_pairs_216_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def i32(img, va):
    return struct.unpack("<i", img.read(va, 4))[0]


def u64(img, va):
    return struct.unpack("<Q", img.read(va, 8))[0]


def in_code(a):
    return any(lo <= a < hi for lo, hi in CODE_SPANS)


def classify(node, ours, rec):
    dmap = rec["dmap"]
    wins = [(int(r["our_va"], 16), int(r["node_va"], 16), r["size"]) for r in rec["records"] if r.get("our_va")]

    def tr(a):
        if a in dmap:
            return dmap[a]
        for s, n, z in wins:
            if s <= a < s + z:
                return n + a - s
        return None

    nrl, orl = node.relative(), ours.relative()
    out = dict()
    for name, s, e in BLOCKS:
        anchors = sorted((nd, d) for d, nd in dmap.items() if s <= nd < e)
        keys = [a for a, _ in anchors]
        cls, bad, slots, ours_bytes = Counter(), [], [], bytearray()
        k = 0
        while k < e - s:
            va = s + k
            i = bisect.bisect_right(keys, va) - 1
            if i < 0:
                cls["unanchored"] += 1
                bad.append([hex(va), "unanchored"])
                ours_bytes += b"\0"
                k += 1
                continue
            tb, ob = anchors[i]
            ova = va + ob - tb
            if name.startswith("rodata") and (va - tb) % 4 == 0 and in_code(tb + i32(node, va)) and in_code(tb + i32(node, tb)):
                co = i32(ours, ova)
                ok = tr(ob + co) == tb + i32(node, va)
                cls["jump_table" if ok else "jump_table_bad"] += 4
                slots.append(dict(node_va=hex(va), kind="jump_table", table=hex(tb),
                                  node_target=hex(tb + i32(node, va)), our_target=hex(ob + co), ok=ok))
                if not ok:
                    bad.append([hex(va), "jump_table"])
                ours_bytes += ours.read(ova, 4)
                k += 4
                continue
            if va in nrl or ova in orl:
                a, b = nrl.get(va), orl.get(ova)
                kind, n = None, 0
                if a is not None and b is not None and tr(b) == a:
                    kind = "reloc_pair"
                elif a is not None and b in ours.fdes and a in node.fdes and \
                        ours.fdes[b] - b == node.fdes[a] - a and in_code(a) and \
                        V.compare(node.read(a, node.fdes[a] - a), a, ours.read(b, ours.fdes[b] - b), b) is not None:
                    kind = "reloc_equivalent_body"
                elif a is not None and b is not None and va + 8 not in nrl:
                    n = u64(node, va + 8)
                    if 0 < n < 4096 and n == u64(ours, ova + 8) and node.read(a, n) == ours.read(b, n):
                        kind = "reloc_string_equal"
                slot = dict(node_va=hex(va), kind=kind or "reloc_bad",
                            node_target=hex(a) if a is not None else None,
                            our_target=hex(b) if b is not None else None)
                if kind == "reloc_string_equal":
                    slot["len"] = n
                    slot["sha256"] = hashlib.sha256(node.read(a, n)).hexdigest()
                slots.append(slot)
                cls[kind or "reloc_bad"] += 8
                if not kind:
                    bad.append([hex(va), "reloc"])
                ours_bytes += ours.read(ova, 8)
                k += 8
                continue
            x, y = node.read(va, 1), ours.read(ova, 1)
            cls["raw" if x == y else "diff"] += 1
            if x != y:
                bad.append([hex(va), "diff"])
            ours_bytes += y
            k += 1
        out[name] = dict(node_start=hex(s), node_end=hex(e), size=e - s, anchors=len(anchors),
                         classes=dict(sorted(cls.items())), mismatches=bad,
                         ours_sha256=hashlib.sha256(bytes(ours_bytes)).hexdigest(), slots=slots,
                         _bytes=bytes(ours_bytes))
    return out


def analyse(app: Path):
    V.EXTRA = EXTRA
    rec, _ = V.analyse(app)
    node, ours = V.Img(NODE), V.Img(app)
    dmap = dict()
    for r in rec["records"]:
        if r.get("status") != "relocation_qualified":
            continue
        a, n, z = int(r["our_va"], 16), int(r["node_va"], 16), r["size"]
        dmap[a] = n
        for _, d, nd in V.compare(node.read(n, z), n, ours.read(a, z), a)["pairs"]:
            assert dmap.get(d, nd) == nd, hex(d)
            dmap[d] = nd
    rec["dmap"] = dmap
    blocks = classify(node, ours, rec)
    blob = b"".join(b.pop("_bytes") for b in blocks.values())
    s = rec["summary"]
    summary = dict(
        cgu_fdes_relocation_qualified="%d/%d" % (s["cgu_fdes_relocation_qualified"], s["cgu_fdes"]),
        cgu_bytes_relocation_qualified="%d/%d" % (s["cgu_bytes_relocation_qualified"], s["cgu_bytes"]),
        extra_windows=s["extra_windows"], code_one_to_one=s["one_to_one"],
        location_records=s["location_records"],
        location_records_node_path_differs=s["location_records_node_path_differs"],
        data_bytes=sum(b["size"] for b in blocks.values()),
        data_bytes_accounted=sum(v for b in blocks.values() for c, v in b["classes"].items() if c in GOOD),
        data_mismatches=sum(len(b["mismatches"]) for b in blocks.values()),
    )
    return dict(schema_version=1, issue=3909, target_sha256=V.NODE_SHA, app_sha256=ours.sha,
                summary=summary, blocks=blocks), blob


def check_committed(rec=None, blob=None) -> dict:
    """Offline: re-derive every node-side fact from the node binary and the committed harness bytes."""
    rec = rec or json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_216_2234)
    blob = blob if blob is not None else (HERE / "ours-data.bin").read_bytes()
    node = V.Img(NODE)
    assert node.sha == V.NODE_SHA, "node #115 digest mismatch"
    nrl = node.relative()
    off, checked = 0, Counter()
    for name, s, e in BLOCKS:
        b = rec["blocks"][name]
        ours = blob[off: off + e - s]
        assert len(ours) == e - s and hashlib.sha256(ours).hexdigest() == b["ours_sha256"], name
        assert not b["mismatches"], name
        slot_at = dict((int(x["node_va"], 16), x) for x in b["slots"])
        k = 0
        while k < e - s:
            va = s + k
            x = slot_at.get(va)
            if x is None:
                assert va not in nrl, (name, hex(va), "unrecorded relocation")
                assert node.read(va, 1) == ours[k:k + 1], (name, hex(va))
                checked["raw"] += 1
                k += 1
                continue
            if x["kind"] == "jump_table":
                assert x["ok"] and int(x["table"], 16) + i32(node, va) == int(x["node_target"], 16), (name, hex(va))
                assert in_code(int(x["node_target"], 16)), (name, hex(va))
                checked["jump_table"] += 4
                k += 4
                continue
            assert x["kind"] in GOOD[2:], (name, hex(va), x["kind"])
            assert nrl.get(va) == int(x["node_target"], 16), (name, hex(va))
            if x["kind"] == "reloc_equivalent_body":
                assert nrl[va] in node.fdes and in_code(nrl[va]), (name, hex(va))
            if x["kind"] == "reloc_string_equal":
                n = u64(node, va + 8)
                assert n == x["len"] and hashlib.sha256(node.read(nrl[va], n)).hexdigest() == x["sha256"], (name, hex(va))
            checked[x["kind"]] += 8
            k += 8
        off += e - s
        assert sum(checked.values()) == off, name
    assert off == len(blob)
    res = dict(bytes_rechecked=off)
    res.update(sorted(checked.items()))
    res.update(rec["summary"])
    return res


def build(src: Path, out: Path) -> Path:
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(src, out)
    reg = sorted(glob.glob(os.path.expanduser("~/.cargo/registry/src/*/" + SERDE_JSON)))
    if len(reg) != 1:
        raise SystemExit("need exactly one crates.io %s source dir, found %r" % (SERDE_JSON, reg))
    env = dict(os.environ, CARGO_TARGET_DIR=str(out / "target"),
               RUSTFLAGS="--remap-path-prefix=%s=%s" % (reg[0], VENDOR))
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline", "-q"], cwd=out, env=env, check=True)
    return out / "target/release/app"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true", help="rebuild harness/ with cargo +1.95.0 and re-derive records")
    ap.add_argument("--app", type=Path, help="analyse an already built harness binary")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--summary-only", action="store_true")
    a = ap.parse_args()
    if a.rebuild or a.app:
        app = a.app or build(HERE / "harness", ROOT / "work/re015-cgu-data-identity")
        rec, blob = analyse(app)
        js = json.dumps(rec, indent=1) + "\n"
        if a.write:
            (HERE / "records.json").write_text(js)
            (HERE / "ours-data.bin").write_bytes(blob)
        elif not a.summary_only:
            assert (HERE / "records.json").read_text() == js, "records.json differs from rebuild"
            assert (HERE / "ours-data.bin").read_bytes() == blob, "ours-data.bin differs from rebuild"
        summ = dict(rec["summary"])
        summ.update((k, v["classes"]) for k, v in rec["blocks"].items())
        print(json.dumps(summ, indent=1))
        return
    print(json.dumps(check_committed(), indent=1))


if __name__ == "__main__":
    main()
