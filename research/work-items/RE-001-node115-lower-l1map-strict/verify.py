"""Offline lower-half FDE survey. Run from the repository root after make fde-index."""
from collections import defaultdict
import csv
import capstone as cs
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path("tools").resolve()))
from byte_progress import compare, load_registry

EXPECTED_OFFLINE_LOG_EXACT = ['start end stride offset raw tail got old_tail reference decision', '0x22f9950 0x22f9977 16 1271 32 0x246fde0 0x64df4a0 - - hold', '0x22f9980 0x22f99a7 16 1271 32 0x246fde0 0x64df4a0 - - hold', '0x22fa500 0x22fa52b 12 925 36 0x2476790 0x64df4a0 - - hold', '0x22faa40 0x22faa6b 20 1613 36 0x24726c0 0x64df4a0 - - hold', '0x22fb4f0 0x22fb517 56 4633 32 0x2470760 0x64df4a0 - - hold', '0x22fcce0 0x22fcd0b 24 1969 36 0x2470e10 0x64df4a0 - - hold', '0x22fd5c0 0x22fd5eb 72 5951 36 0x2477960 0x64df4a0 - - hold', '0x23002f0 0x2300317 56 4633 32 0x2470760 0x64df4a0 - - hold', '0x2300c20 0x2300c47 16 1271 32 0x246fde0 0x64df4a0 - - hold', '0x2301720 0x2301747 56 4633 32 0x2470760 0x64df4a0 - - hold', '0x2301f80 0x2301fab 40 3357 36 0x246e590 0x64df4a0 - - hold', '0x2303d10 0x2303d37 32 2687 32 0x2473980 0x64df4a0 - - hold', '0x230cff0 0x230d01b 24 1969 36 0x2470e10 0x64df4a0 - - hold', '0x230e5c0 0x230e5e7 32 2687 32 0x2474870 0x64df4a0 - - hold', '0x230e6b0 0x230e6d7 32 2687 32 0x2474d20 0x64df4a0 - - hold', '0x2311d30 0x2311d5b 48 4005 36 0x2471a30 0x64df4a0 - - hold', '0x3001360 0x300138b 21 1656 36 0x3931e80 0x64df4a0 0x247a370 0x3cf04b0 register', '0x3001390 0x30013b7 32 2648 32 0x3937960 0x64df4a0 0x2474d20 0x3ced890 register', '0x3008b60 0x3008b87 32 2648 32 0x392cc20 0x64df4a0 0x2474d20 0x3cf03e0 register', '0x34a3c60 0x34a3c8b 21 1656 36 0x3931e80 0x64df4a0 0x247a370 0x3cf04b0 register', '0x36cf7f0 0x36cf817 32 2648 32 0x392cc20 0x64df4a0 0x2474d20 0x3cf03e0 register', '0x36cf980 0x36cf9ab 21 1656 36 0x3931e80 0x64df4a0 0x247a370 0x3cf04b0 register', '0x38ec7b0 0x38ec7db 21 1656 36 0x3931e80 0x64df4a0 0x247a370 0x3cf04b0 register', '0x3b5f0b0 0x3b5f0db 21 1656 35 0x3931e80 0x64df4a0 0x247a370 0x3cf04b0 register', '0x3b5f460 0x3b5f48b 21 1656 36 0x3931e80 0x64df4a0 0x247a370 0x3cf04b0 register', '0x3b5f550 0x3b5f577 32 2648 31 0x392cc20 0x64df4a0 0x2474d20 0x3cf03e0 register']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')



def pinned(path, digest):
    data = Path(path).read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"unexpected input: {path}")
    return data


elf = pinned("artifacts/node/115/hl-node", "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
index = pinned("work/index/node-115-fde.tsv", "bb2dc2ed0f9871d854460d4ea04b8b9c8a7512b91e5b5dd5ee319f20ef566447")
base = Path("research/work-items/RE-001-node115-upper-l1map-drop-variants")
blob = pinned(base / "bodies.bin", "76fcfe4d0c0cadce57ec56d20da73f152f902c6deb3359c5bf0bc68141acca64")
bodies = json.loads(pinned(base / "bodies.json", "db8559941a427b318fc399087e7fd1b17cccb9d86581a78d6a8a17060cc2f08a"))["bodies"]
ranges = sorted({(int(r["start_va"], 16), int(r["end_va"], 16))
                 for r in csv.DictReader(index.decode().splitlines(), delimiter="\t")
                 if r["section"] == ".text"})
starts = {s for s, e in ranges}
reg = load_registry(Path.cwd())
registry = reg["windows"]
labels = {w["id"]: w["label"] for w in registry}
windows = sorted((int(w["start"]), int(w["end"]), w["id"])
                 for w in registry if w["target"] == "node115")
owners = {s: name for s, e, name in windows}
patterns = defaultdict(list)
for b in bodies:
    src = blob[b["offset"]:b["offset"] + b["length"]]
    rel = b["relocations"]
    if min(r["offset"] for r in rel) < 8 or {r["kind"] for r in rel} != {4, 9}:
        raise ValueError("unexpected relocation layout")
    patterns[len(src), src[:8]].append((src, b))


def resolve(start, data, b):
    return {r["kind"]: start + r["offset"] + struct.unpack_from("<i", data, r["offset"])[0] - r["addend"]
            for r in b["relocations"]}


def match(start, end):
    data = elf[start - 0x1000:end - 0x1000]
    hits = []
    for src, b in patterns[len(data), data[:8]]:
        result = compare(src, data, b["relocations"])
        if result["relocation_qualified"]:
            bad = bytes([data[0] ^ 1]) + data[1:]
            if compare(src, bad, b["relocations"])["relocation_qualified"]:
                raise ValueError("negative control accepted")
            hits.append((b, resolve(start, data, b), result["raw_equal_bytes"]))
    return hits


(canonical,) = match(0x2777090, 0x2777090 + 39)
got = canonical[1][9]
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
here = Path("research/work-items/RE-001-node115-lower-l1map-strict")
shard = Path("research/byte-windows/foundation-lower-l1map-strict.json")
prefix = "node115-strict-lower-l1map-"
candidates = [int(v, 16) for v in (here / "starts.txt").read_text().split()]
retired = json.loads((base.parent / "RE-001-node115-foundation-fde-twins" /
                      "rule-h-component-before.json").read_text())["retired"]
prior = {int(r["start"], 16): r for r in retired}
extents = dict(ranges)
by_id = {w["id"]: w for w in registry}
def digest(data):
    return hashlib.sha256(data).hexdigest()


def checked(start):
    end = extents[start]
    data = elf[start - 0x1000:end - 0x1000]
    (hit,) = match(start, end)
    b, dest, raw = hit
    if dest[9] != got or dest[4] not in starts or "btree" not in labels[owners[dest[4]]].lower():
        raise ValueError(f"unresolved destination at {start:#x}")
    ins = list(decoder.disasm(data, start))
    jumps = [i for i in ins if i.mnemonic == "jmp"]
    direct, = [i for i in jumps if i.operands[0].type == cs.CS_OP_IMM]
    indirect, = [i for i in jumps if i.operands[0].type == cs.CS_OP_MEM]
    mem = indirect.operands[0].mem
    fields = {4: direct.address - start + direct.imm_offset,
              9: indirect.address - start + indirect.disp_offset}
    if (sum(i.size for i in ins) != len(data) or len(jumps) != 2
            or direct.operands[0].imm != dest[4] or mem.base != cs.x86.X86_REG_RIP
            or indirect.address + indirect.size + mem.disp != got
            or direct.imm_size != 4 or indirect.disp_size != 4
            or fields != {r["kind"]: r["offset"] for r in b["relocations"]}):
        raise ValueError(f"unexpected jump encoding at {start:#x}")
    for off in fields.values():
        bad = bytearray(data)
        bad[off] ^= 1
        if resolve(start, bad, b) == dest:
            raise ValueError("operand mutation went undetected")
    return b, dest, raw, data


# Only use the original upper-half compiler packet. Match source AND both addresses.
references = defaultdict(list)
for w in registry:
    if not w["id"].startswith("node115-upper-l1mapdrop-"):
        continue
    s = w["start"]
    b, dest, _, data = checked(s)
    src = w["source"]
    if (w["end"] != extents[s] or digest(data) != w["target_body_sha256"]
            or src["path"] != str(base / "bodies.bin") or src["offset"] != b["offset"]
            or src["length"] != len(data) or src["body_sha256"] != b["body_sha256"]):
        raise ValueError(w["id"])
    references[b["offset"], dest[4], dest[9]].append(s)

records, selected = [], []
print("start end stride offset raw tail got old_tail reference decision")
for s in candidates:
    e = extents[s]
    b, dest, raw, data = checked(s)
    wid = prefix + format(s, "x")
    if any(a < e and s < z and name != wid for a, z, name in windows):
        raise ValueError(f"registry overlap at {s:#x}")
    refs = references[b["offset"], dest[4], dest[9]]
    old = "-"
    if s in prior:
        old_va = int(prior[s]["canonical"].split("-")[-1], 16)
        old_data = elf[old_va - 0x1000:extents[old_va] - 0x1000]
        old = hex(resolve(old_va, old_data, b)[4])
        if old != prior[s]["differing_sites"][0].split("/")[-1] or int(old, 16) == dest[4]:
            raise ValueError("prior mismatch no longer reproduced")
    print(hex(s), hex(e), b["row_size"], b["offset"], raw, hex(dest[4]), hex(got),
          old, hex(min(refs)) if refs else "-", "register" if refs else "hold")
    if not refs:
        continue
    ref = by_id[owners[min(refs)]]
    rel = [{k: r[k] for k in ("offset", "kind", "width", "addend")} for r in b["relocations"]]
    evidence = str(here / "records.json")
    selected.append(dict(ref, id=wid, start=s, end=e, target_body_sha256=digest(data),
                         label=f"Same-destination copy of {ref['id']}: " + ref["label"],
                         evidence=evidence, relocations={"path": evidence,
                         "pointer": ["records", len(records), "relocations"]}))
    records.append(dict(id=wid, start=s, end=e, reference=ref["id"], tail=hex(dest[4]),
                        got=hex(got), source_offset=b["offset"], source_body_sha256=b["body_sha256"],
                        target_body_sha256=digest(data), raw_equal_bytes=raw, relocations=rel))

doc = dict(target_sha256=digest(elf), captured_binary_executed=False, records=records)
out = dict(schema_version=1, windows=selected)
if len(set(candidates)) != 26 or len(records) != 10:
    raise ValueError("unexpected cohort")
if sys.argv[1:] == ["--emit"]:
    (here / "records.json").write_text(json.dumps(doc, indent=2) + "\n")
    shard.write_text(json.dumps(out, separators=(",", ":")) + "\n")
else:
    if json.loads((here / "records.json").read_text()) != doc or json.loads(shard.read_text()) != out:
        raise ValueError("stale records or shard")
    if any(by_id.get(w["id"]) != w for w in selected):
        raise ValueError("shard missing from registry")
