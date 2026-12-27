"""Reconcile mapped candidates, binary ownership and the vaults closure on node #115."""
import argparse
import csv
import json
from pathlib import Path
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from x86_115 import load_image

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PREFIX = "RE-001-node115-vaults-"
MAPPED = PREFIX + "mapped-inventory"
EXCHANGE = "RE-010-node115-exchange-mapped-inventory"
BOOK = "RE-006-node115-orderbook-mapped-inventory"
EXTERNAL = {
    0x5594f60: (EXCHANGE, [(0x5595fdd, 349, 74), (0x5596fd4, 314, 67)]),
    0x5598040: (BOOK, [(0x5598343, 19, 47), (0x5598367, 34, 33)]),
    0x55988f0: (EXCHANGE, [(0x5599932, 349, 74), (0x559a963, 314, 67)]),
    0x559ac10: (EXCHANGE, [(0x559c077, 154, 63)]),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def rows(packet, file="inventory.tsv"):
    with (HERE.parent / packet / file).open() as stream:
        reader = csv.DictReader(stream, delimiter="\t", quoting=csv.QUOTE_NONE)
        require(reader.fieldnames and len(set(reader.fieldnames)) == len(reader.fieldnames), "duplicate column")
        out = list(reader)
        require(all(None not in r and None not in r.values() for r in out), "row width")
        return out


def keyed(items, column):
    result = {int(r[column], 16): r for r in items}
    require(len(result) == len(items), "duplicate start")
    return result


def extents(packet):
    result = {}
    for r in rows(packet):
        va = int(r["start_va"], 16)
        require(va not in result, "duplicate start")
        result[va] = int(r["end_va"], 16)
    return result


def verify_locations(image, old, patch=None):
    relative = image.relative()
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    elsewhere = {name: extents(name) for name in (EXCHANGE, BOOK)}
    result = []
    for va, (packet, witnesses) in EXTERNAL.items():
        _, end = image.exact_fde(va)
        require(old[va] == end == elsewhere[packet][va], hex(va))
        off = image.offset(va)
        code = image.blob[off:off + end - va]
        if patch is not None and va <= patch < end:
            code = bytearray(code)
            code[patch - va] ^= 1
        ins = {i.address: i for i in md.disasm(code, va)}
        require(sum(i.size for i in ins.values()) == len(code), "short decode")
        for pc, line, col in witnesses:
            i = ins[pc]
            require(i.mnemonic == "lea", hex(pc))
            op, = [o for o in i.operands if o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP]
            slot = i.address + i.size + op.mem.disp
            expected = "l1/src/exchange/impl_vault.rs"
            if packet == BOOK:
                expected = "l1/src/books.rs" if line == 19 else "l1/src/dex_registry/perp_dex.rs"
            require(image.location(slot, relative) == (expected, line, col), hex(pc))
            result.append([hex(va), hex(pc), hex(slot), expected, line, col])
        if packet == BOOK:
            for pc, dest in ((0x55981e1, 0x58fc770), (0x559821b, 0x593a7a0)):
                i = ins[pc]
                require(i.mnemonic == "call" and i.operands[0].imm == dest, hex(pc))
                image.exact_fde(dest)
                result.append([hex(va), hex(pc), "call", hex(dest)])
    return result


def reconcile(image):
    old = extents(MAPPED)
    binary = rows(PREFIX + "binary-inventory")
    counted = keyed([r for r in binary if r["decision"] == "vaults" or
                     (r["decision"] == "undecided" and r["owner_on_main"] == "vaults")], "start")
    audit = keyed(rows("RE-001-node115-agy-vaults-identity-closure", "pinned_functions.tsv"), "start")
    require(counted.keys() == audit.keys() and len(counted) == 269, "audit scope")
    require(sum(r["strength"] == "weak" for r in counted.values()) == 2, "weak decisions")
    result = ["start_va\tend_va\tsize\tclass\trule\tin_old_map\twindow_id"]
    for va, r in sorted(counted.items()):
        _, end = image.exact_fde(va)
        require(end == int(r["end"], 16) == int(audit[va]["end"], 16), hex(va))
        require(end - va == int(r["bytes"]) == int(audit[va]["bytes"]), "size")
        result.append(f"{va:#x}\t{end:#x}\t{end-va}\t{r['strength']}\t{r['rule']}\t{int(va in old)}\t{audit[va]['id']}")
    other = keyed(rows(HERE.name, "registered-elsewhere.tsv"), "start")
    require(len(other) == 139 and not (other.keys() & counted.keys()), "other windows")
    require(old.keys() - counted.keys() == other.keys() | EXTERNAL.keys(), "unaccounted map entry")
    for va, end in old.items():
        require(image.exact_fde(va) == (va, end), hex(va))
        if va in other:
            require(int(other[va]["end"], 16) == end and other[va]["component"] != "vaults", "registration")
    # Vault distribution from an action works on the Exchange state (R4,
    # RE-001-i3925-vaults-handler-owners), so it is no longer a lead here.
    decided = keyed(binary, "start")
    distribution = {0x2bddac0: 2403, 0x54a53c0: 3123, 0x54a6000: 3123}
    decisions = keyed(rows("RE-010-node115-action-dispatch-binary-inventory"), "start")
    for va, size in distribution.items():
        require(va not in counted and va not in old, "distribution already counted")
        require(image.exact_fde(va) == (va, va+size), "distribution bounds")
        require(decisions[va]["decision"] == "not dispatch", "contradictory dispatch ownership")
        require(decided[va]["decision"] == "other:exchange", "distribution owner")
    result[1:] = sorted(result[1:], key=lambda line: int(line.split()[0], 16))
    doc = dict(target_sha256=SHA, replaces_scope_of=[MAPPED], mapped=len(old),
               retained=len(old.keys() & counted.keys()), registered_elsewhere=len(other),
               other_unmatched_bytes=sum(old[k] - k for k in EXTERNAL),
               witnesses=verify_locations(image, old), audited=len(counted), counted=len(counted),
               unaudited_bytes=0,
               bytes=sum(int(r["bytes"]) for r in counted.values()))
    return "\n".join(result) + "\n", json.dumps(doc, indent=2) + "\n"


def check_other_windows():
    from byte_progress import load_registry
    windows = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"]
    live = {w["id"]: w for w in windows}
    require(len(live) == len(windows), "duplicate window id")
    registered = rows(HERE.name, "registered-elsewhere.tsv")
    require(len(registered) == 139 and len({r["id"] for r in registered}) == 139, "registered census")
    for r in registered:
        w = live[r["id"]]
        require((w["start"], w["end"], w["component"]) ==
                (int(r["start"], 16), int(r["end"], 16), r["component"]), r["id"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--live", action="store_true", help="also check the 139 registrations at submission")
    args = parser.parse_args()
    if args.live:
        check_other_windows()
    image = load_image(expected=SHA)
    outputs = reconcile(image)
    for name, body in zip(("inventory.tsv", "records.json"), outputs):
        path = HERE / name
        if args.write:
            path.write_text(body)
        require(path.read_text() == body, name)
    old = extents(MAPPED)
    doc = json.loads(outputs[1])
    require((doc["counted"], doc["bytes"]) == (269, 401083), "scope")
    for witness in doc["witnesses"]:
        pc = int(witness[1], 16)
        try:
            verify_locations(image, old, pc + (1 if witness[2] == "call" else 3))
        except (ValueError, KeyError):
            continue
        raise ValueError(f"accepted modified displacement at {pc:#x}")
    print(SHA)
    print("238 mapped = 95 retained + 139 registered elsewhere + 4 external callers")
    print("269 audited FDEs, 401083 bytes, 2 weak assignments retained")
    print("3 unmatched distribution callers, 8649 bytes, belong to exchange and are not counted")
    print("7 source locations and 2 order placement calls verified, 9 mutations rejected")
    if args.live:
        print("139 external registered extents and owners checked against the registry")
