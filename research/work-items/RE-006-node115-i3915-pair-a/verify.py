"""Static node #115 order admission. Run from the checkout root with python3 -B."""
import bisect
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
os.chdir(ROOT)
OLD = HERE.parent / "RE-007-node115-hip3-order-check"
sys.path.insert(0, str(OLD))
from verify import functions, sections  # sibling packet's object and ELF readers
from fde_extents import parse_cie

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x5aed4a0
WORK = ROOT / "work/i3915-pair-a"
WORK.mkdir(parents=True, exist_ok=True)
os.environ.update(TMPDIR=str(WORK), CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="1")
sha = lambda b: hashlib.sha256(b).hexdigest()
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def require(ok, why):
    if not ok:
        raise ValueError(why)


def compare(a, b):
    require(len(a) == len(b), "extent")
    return [i for i, (x, y) in enumerate(zip(a, b)) if x != y]


def one(values):
    value, = values
    return value


def registry(component, va):
    path = Path(f"research/byte-windows/fp-{component}.json")
    row = one(r for r in json.loads(path.read_bytes())["windows"] if r["start"] == va)
    require(row["component"] == component and row["target"] == "node115", "registry")
    return row


def build(index):
    obj = WORK / f"admission-{index}.o"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--crate-type=lib", "--emit=obj",
                    "-Ccodegen-units=1", "-Copt-level=3", "-Coverflow-checks=yes",
                    str(HERE.relative_to(ROOT) / "admission.rs"), "-o", obj], check=True)
    return obj.read_bytes()


def word(offset):
    return struct.unpack_from("<i", elf, offset)[0]


def fde(pc):
    # #115 .eh_frame_hdr uses data-relative signed pairs. Decode the FDE itself.
    _, _, h, off, _, _, _ = secs[".eh_frame_hdr"]
    require(elf[off:off+4] == bytes.fromhex("011b033b"), "header encodings")
    key = lambda i: h + word(off + 12 + 8*i)
    i = bisect.bisect_right(range(word(off + 8)), pc, key=key) - 1
    va = h + word(off + 16 + 8*i)
    _, _, base, pos, size, _, _ = secs[".eh_frame"]
    f = pos + va - base
    c = f + 4 - word(f + 4)
    require(pos <= c < f and 13 <= word(f) <= pos + size - f - 4, "FDE bounds")
    cie = parse_cie(elf, c, c + 8, c + 4 + word(c), base, pos)
    lo = va + 8 + word(f + 8)
    hi = lo + word(f + 12)
    require(lo == key(i) and text_va <= lo <= pc < hi <= text_va + text_size, "FDE range")
    return dict(start=lo, end=hi, fde=va, cie=cie["va"], file_offset=text_off+lo-text_va)


def body(row):
    at = row["file_offset"]
    return elf[at:at + row["end"] - row["start"]]


def xref(pc):
    row = fde(pc)
    code = body(row)
    ins = list(cs.disasm_lite(code, row["start"]))
    require(sum(x[1] for x in ins) == len(code), "incomplete decode")
    j = one(i for i, x in enumerate(ins) if x[0] == pc)
    require(ins[j][2:] == ("call", hex(START)) and ins[j+1][2] == "cmp"
            and ins[j+1][3].endswith(", 0x1a2"), "caller")
    at = pc - row["start"]
    return dict(**row, sha256=sha(code), call_and_test=ins[j:j+2],
                raw=code[at:at+ins[j][1]+ins[j+1][1]].hex())


def find_risk():
    # Search by rustc output only. No pointer from the order window is an input.
    packet = OLD.parent / "RE-007-node115-position-queries"
    spec = json.loads((packet / "records.json").read_bytes())
    require(spec["target_sha256"] == SHA, "risk digest")
    r = one(x for x in spec["records"] if x["function"] == "check_cross")
    src = bytes.fromhex((packet / "source.hex").read_text())[r["source_offset"]:][:r["bytes"]]
    require(sha(src) == r["source_body_sha256"] and len(src) == 452, "risk source")
    mask = {p for x in r["relocations"] for p in range(x["offset"], x["offset"] + x["width"])}
    prefix = src[:min(mask)]
    stop = text_off + text_size
    offset = elf.find(prefix, text_off, stop)
    require(offset >= 0 and elf.find(prefix, offset+1, stop) < 0, "ambiguous risk prefix")
    row = fde(text_va + offset - text_off)
    code = body(row)
    require(row["file_offset"] == offset and len(mask) == 48 and
            not set(compare(src, code)) - mask, "risk code")
    reg = registry("risk", row["start"])
    require(reg["source"]["body_sha256"] == sha(src) and reg["end"] == row["end"]
            and reg["target_body_sha256"] == sha(code), "risk registration")
    return dict(**row, unique_prefix=len(prefix), nonreloc_equal=len(src)-len(mask),
                source_sha256=sha(src), target_sha256=sha(code), mask=r["relocations"])


def slots(risk):
    _, _, _, off, size, _, _ = secs[".rela.dyn"]
    got, limit = secs[".got"][2], secs[".got"][4]
    out = {"check_cross": [], "memcmp": []}
    for p in range(off, off+size, 24):
        slot, info, add = struct.unpack_from("<QQq", elf, p)
        if not got <= slot <= got + limit - 8:
            continue
        if info == 8 and add == risk:
            name = "check_cross"
        elif info & 0xffffffff == 6 and add == 0:
            sym = secs[".dynsym"][3] + (info >> 32)*24
            at = secs[".dynstr"][3] + word(sym)
            if elf[at:at+7] != b"memcmp\0":
                continue
            name = "memcmp"
        else:
            continue
        out[name].append(dict(slot=slot, file_offset=p, info=info, addend=add,
                              raw=elf[p:p+24].hex()))
    return {name: one(hits) for name, hits in out.items()}


def place(src, rels, dest):
    b = bytearray(src)
    for r in rels:
        at = r["offset"]
        require(b[at:at+4] == bytes(4), "nonzero relocation")
        struct.pack_into("<i", b, at, dest[r["symbol"]]["slot"] + r["addend"] - (START + at))
    return bytes(b)


def decode(code):
    ins = list(cs.disasm_lite(code, START))
    starts = {a for a, _, _, _ in ins}
    require(sum(x[1] for x in ins) == len(code) and
            all(int(arg, 16) in starts for _, _, op, arg in ins if op.startswith("j")), "CFG")
    calls = [x for x in ins if x[2] == "call"]
    require([x[0] for x in calls] == [0x5aed59a, 0x5aed621] and calls[1][3] == "r13", "calls")
    require(code[250:252] == bytes.fromhex("ff15") and code[315:318] == bytes.fromhex("4c8b2d")
            and 0x5aed5db in starts, "slot instructions")
    return dict(instructions=len(ins), calls=calls, asset=[x for x in ins if 470 <= x[0]-START < 496])


def cutoff(code):
    # Only accept unsigned cmp r12, positive imm32 followed by short ja or jae.
    require(code[470:473] == bytes.fromhex("4981fc") and code[477] in (0x77, 0x73)
            and code[478] == 4, "predicate form")
    imm = struct.unpack_from("<i", code, 473)[0]
    require(0 < imm < 2**31, "positive sign-extended threshold")
    return imm + (code[477] == 0x77)


with open("artifacts/node/115/hl-node", "rb") as node:
    elf = node.read()
require(sha(elf) == SHA, "target digest")
secs = {s[0]: s for s in sections(elf)}
text_va, text_off, text_size = secs[".text"][2:5]
obj = build(1)
require(obj == build(2), "two builds differ")
src, rels = functions(obj)["admit"]
require([(r["symbol"], r["offset"], r["width"], r["type"], r["addend"]) for r in rels]
        == [("check_cross", 252, 4, 9, -4), ("memcmp", 318, 4, 9, -4)], "object RELA")
risk = find_risk()
dest = slots(risk["start"])
linked = place(src, rels, dest)
row = fde(START)
target = body(row)
reg = registry("orderbook", START)
prior = (OLD / "bodies.bin").read_bytes()
require(row["start"] == START and reg["end"] == row["end"] == 0x5aed6ca
        and sha(target) == reg["target_body_sha256"]
        and sha(prior) == reg["source"]["body_sha256"] and prior == src, "baseline")
diff = compare(linked, target)
require(diff == [473, 477] and target[470:479].hex() == "4981fc0f2700007704"
        and linked[470:479].hex() == "4981fc102700007304", "unexpected residual")
require(cutoff(target) == cutoff(linked) == 10_000, "different unsigned partitions")
controls = {"wrong_cutoffs": []}
for i in diff:
    hybrid = bytearray(linked)
    hybrid[i] = target[i]
    require(cutoff(hybrid) != cutoff(target), "one change should break boundary")
    controls["wrong_cutoffs"].append(cutoff(hybrid))
for name in dest:
    wrong = {**dest, name: dict(dest[name], slot=dest[name]["slot"]+8)}
    changed = compare(place(src, rels, wrong), target)
    require(set(changed) > set(diff), "accepted shifted GOT")
    controls[name + "_plus_8"] = changed


def residual(candidate):
    return [(j, candidate[j], target[j]) for j in compare(candidate, target)]


expected = [(473, 0x10, 0x0f), (477, 0x73, 0x77)]
require(residual(linked) == expected, "residual bytes")
for i in range(len(src)):
    bad = bytearray(linked)
    bad[i] ^= 1
    require(residual(bad) != expected, "mutation")
controls["one_bit_rejected"] = len(src)
record = dict(target=SHA, window=row, source_sha256=sha((HERE / "admission.rs").read_bytes()),
              object_sha256=sha(obj), builds=2, risk=risk, dynamic=dest, relocations=rels,
              target_decode=decode(target), placed_decode=decode(linked), cutoff=cutoff(linked),
              callers=[xref(a) for a in (0x517bb28, 0x57cb0ea, 0x5a21fbe)],
              unlinked_hex=src.hex(), placed_hex=linked.hex(), target_hex=target.hex(),
              target_sha256=sha(target), placed_sha256=sha(linked), prior_sha256=sha(prior),
              raw_diff=compare(src, target), placed_diff=diff, before=len(src)-len(compare(src,target)),
              after=len(src)-len(diff), windows=1, raw_equal=0, normalized_only=0,
              unmatched=1, controls=controls)
encoded = (json.dumps(record, indent=2, sort_keys=True) + "\n").encode()
if sys.argv[1:] == ["--write"]:
    (HERE / "records.json").write_bytes(encoded)
else:
    require(not sys.argv[1:] and encoded == (HERE / "records.json").read_bytes(), "records differ")
print(HERE.name, SHA)
print("PASS two builds", sha(obj), "three caller tests, unique risk match", hex(risk["start"]))
print("GOT", {k: hex(v["slot"]) for k,v in dest.items()}, controls)
print("1 unmatched FDE", len(src), "bytes, raw", record["before"], "placed", record["after"], "diff", diff)
