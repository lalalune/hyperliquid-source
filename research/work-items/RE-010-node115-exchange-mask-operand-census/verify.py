#!/usr/bin/env python3
"""RE-010 #3919: masked relocation fields of the exchange windows against the #115 decode, and their bound destinations.

The catalogue (tools/byte_progress.compare) accepts any recorded four-byte field of an allowed relocation kind as a
mask; it does not decode the target. This census does. For each exchange window with a relocation list, it decodes
the #115 bytes [start, end) with capstone and requires each recorded field to be one of:

* the rel32 of a call, jmp or jcc whose destination lies outside the window (not an in-function branch);
* the disp32 of a rip-relative memory operand (checked against the decoded displacement);
* the disp32 of an %fs memory operand, for kind 23 (TPOFF32);
* the imm32 of `mov reg, imm32`, for kind 22 with the named relaxation gottpoff-ie-le.

It then reads every destination the window's evidence binds to a field and checks it against the decoded
destination D of that field. The sources are the relocation rows (`target`, `destination`, `address`, `expected`,
`resolved`, `target_fn`, a hex `callee`; `slot_value`, `relative_addend` and a [type, addend, symbol] `slot` for
the GOT slot's contents) and the record that holds the relocation list (its pointer's parent, which is the whole
document for a one-key pointer such as ["relocations"]): `bindings`, `referents`, `destinations`, `placed`,
`placements` and `differing_fields`. The record must belong to the window: a `start` or `end` it gives must equal
the window's. A destination bound to a field must equal D, or the RELATIVE addend of the GOT slot D. The copy side
of a `referents` or `differing_fields` row must equal D. A `slot_value` must be the slot's RELATIVE addend or the
dynamic symbol index of its GLOB_DAT import. An import name must be the .dynsym name of that import.
A binding row without an offset is placed by its `operand` bytes, which must occur in a field; a row with neither
binds every field that reaches its destination, and each such destination must be reached. Any other value is a
failure.

census.tsv holds one row per window: fields by form, binding claims checked, and rel32/rip fields with and without
a bound destination. queue.tsv lists the windows with unbound fields, largest first: the queue for destination
checks. --write regenerates both from the current registry. Without it the windows the table names are re-derived:
a window that has since left the registry or changed its extent or field count is reported and skipped, a window
whose bindings changed is reported with its new counts, and any other difference fails. queue.tsv must be the
projection of census.tsv. Corruption controls move one field onto bytes of each rejected form and move bound
destinations. The captured binary is not executed.
"""
import argparse
import copy
import json
import pathlib
import string
import struct
import sys

from capstone import CS_ARCH_X86, CS_GRP_CALL, CS_GRP_JUMP, CS_MODE_64, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_FS, X86_REG_RIP

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import byte_progress  # noqa: E402
from x86_115 import SHA256, load_image  # noqa: E402

TABLE = HERE / "census.tsv"
QUEUE = HERE / "queue.tsv"
COMPONENT = "exchange"
HEADER = "id\tstart\tbytes\tfields\trel32\trip\tfs\ttls\tclaims\tunmasked\tbound\tunbound"
QUEUE_HEADER = "id\tstart\tbytes\tdestination_fields\tbound\tunbound"
GLOB_DAT = 6
RELATIVE = 8
ADDRESS_KEYS = ("target", "address", "destination", "dest", "node", "slot", "callee")
IMPORT_KEYS = ("slot_import", "import")
# Relocation-row keys that give the #115 address a field reaches (or, for a GOT field, the slot's contents), and
# keys that give a GOT slot's RELATIVE addend. `linked`, `base` and `linked_fn` are addresses in the rebuilt
# object, not in #115, and are not read.
ROW_ADDRESS_KEYS = ("target", "destination", "address", "expected", "resolved", "target_fn")
ROW_SLOT_KEYS = ("slot_value", "relative_addend")


class Failure(Exception):
    pass


def address(value, bare=False):
    """An address given as an int or a hex string ("0x..."; bare hex digits only where a format uses them)."""
    if type(value) is int:
        return value
    if isinstance(value, str):
        text = value[2:] if value[:2].lower() == "0x" else (value if bare else "")
        if text and all(c in string.hexdigits for c in text):
            return int(text, 16)
    return None


class Census:
    def __init__(self):
        self.image = load_image()
        self.cs = Cs(CS_ARCH_X86, CS_MODE_64)
        self.cs.detail = True
        self.cache = {}
        text = self.image.named[".text"]
        self.text = (text["address"], text["address"] + text["size"])
        self.relative = self.image.relative()
        names = self.dynamic_names()
        self.imports = {slot: (index, names[index]) for slot, kind, _, index in self.image.relocations()
                        if kind == GLOB_DAT}

    def dynamic_names(self):
        blob, dynsym, dynstr = self.image.blob, self.image.named[".dynsym"], self.image.named[".dynstr"]
        names = []
        for at in range(dynsym["offset"], dynsym["offset"] + dynsym["size"], 24):
            start = dynstr["offset"] + struct.unpack_from("<I", blob, at)[0]
            names.append(bytes(blob[start:blob.index(b"\0", start)]).decode())
        return names

    def resolve(self, path, pointer):
        if path not in self.cache:
            self.cache[path] = json.loads((ROOT / path).read_text())
        node = self.cache[path]
        for key in pointer:
            node = node[key]
        return node

    def record(self, path, pointer):
        node = self.resolve(path, pointer)
        return [node] if isinstance(node, dict) else node

    def rows_of(self, w):
        return self.record(w["relocations"]["path"], w["relocations"]["pointer"])

    def owner_of(self, w):
        """The record holding the window's relocation list: its pointer's parent, which is the whole document for a
        one-key pointer such as ["relocations"]. {} when that parent is not a record (a list of relocation lists)."""
        pointer = w["relocations"]["pointer"]
        if not pointer:
            return {}
        node = self.resolve(w["relocations"]["path"], pointer[:-1])
        return node if isinstance(node, dict) else {}

    def operands(self, start, end):
        """Relocatable operand fields of [start, end): offset -> (form, destination or None, bytes from the field
        to the end of its instruction)."""
        base = self.image.offset(start)
        code = bytes(self.image.blob[base:base + end - start])
        out, covered = {}, start
        for insn in self.cs.disasm(code, start):
            if insn.address != covered:
                break
            covered = insn.address + insn.size
            at = insn.address - start
            branch = insn.group(CS_GRP_JUMP) or insn.group(CS_GRP_CALL)
            for op in insn.operands:
                if branch and op.type == X86_OP_IMM and insn.imm_size == 4:
                    out[at + insn.imm_offset] = ("rel32" if not start <= op.imm < end else "internal", op.imm,
                                                 insn.size - insn.imm_offset)
                elif op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                    # capstone reports no disp_offset for some SSE forms; the disp32 then ends the instruction
                    # before any immediate, and must read back as the decoded displacement.
                    field = insn.disp_offset if insn.disp_size == 4 else insn.size - 4 - insn.imm_size
                    value = int.from_bytes(code[at + field:at + field + 4], "little", signed=True)
                    if value != op.mem.disp:
                        raise Failure("rip displacement not located at %#x" % insn.address)
                    out[at + field] = ("rip", insn.address + insn.size + op.mem.disp, insn.size - field)
                elif op.type == X86_OP_MEM and op.mem.segment == X86_REG_FS and insn.disp_size == 4:
                    out[at + insn.disp_offset] = ("fs", None, None)
            if (insn.mnemonic == "mov" and insn.imm_size == 4 and len(insn.operands) == 2
                    and insn.operands[1].type == X86_OP_IMM):
                out.setdefault(at + insn.imm_offset, ("imm32", None, None))
            elif (insn.mnemonic == "add" and insn.imm_size == 4 and len(insn.operands) == 2
                    and insn.operands[0].type == X86_OP_REG and insn.operands[1].type == X86_OP_IMM):
                out.setdefault(at + insn.imm_offset, ("imm32", None, None))
            elif (insn.mnemonic == "lea" and insn.disp_size == 4 and len(insn.operands) == 2
                    and insn.operands[1].type == X86_OP_MEM and insn.operands[1].mem.index == 0
                    and insn.operands[1].mem.base == insn.operands[0].reg != X86_REG_RIP):
                # the add -> lea form of gottpoff-ie-le: lea disp32(%reg), %reg
                out.setdefault(at + insn.disp_offset, ("lea32", None, None))
        return out, covered, code

    def claims(self, w, rows, owner, code, fields):
        """Destination claims (offset or None, value, mode, source) the window's evidence makes, and the kinds of
        rows not used (a nested callee's destinations, unkeyed destination sets)."""
        out, unused = [], []

        def keyed(offset, row, source):
            for key in ADDRESS_KEYS:
                if key in row:
                    value = address(row[key], bare=source == "destinations")
                    if value is not None:
                        out.append((offset, value, "address", "%s.%s" % (source, key)))
                    elif key in ("node", "slot") and isinstance(row[key], str):
                        out.append((offset, row[key], "import", "%s.%s" % (source, key)))
            if "slot_value" in row:
                value = row["slot_value"]
                if isinstance(value, str) and value.startswith("sym:"):
                    out.append((offset, value[4:], "import", source + ".slot_value"))
                elif address(value) is not None:
                    out.append((offset, address(value), "slot", source + ".slot_value"))
                else:
                    raise Failure("%s: %s slot_value %r is neither an address nor sym:NAME" % (w["id"], source, value))
            for key in IMPORT_KEYS:
                if key in row:
                    out.append((offset, row[key], "import", "%s.%s" % (source, key)))

        for row in rows:
            for key in ROW_ADDRESS_KEYS:
                if key in row and address(row[key]) is not None:
                    out.append((row["offset"], address(row[key]), "address", "relocations." + key))
            if isinstance(row.get("callee"), str) and address(row["callee"]) is not None:
                out.append((row["offset"], address(row["callee"]), "address", "relocations.callee"))
            for key in ROW_SLOT_KEYS:
                if key not in row:
                    continue
                value = row[key]
                if isinstance(value, str) and value.startswith("sym:"):
                    out.append((row["offset"], value[4:], "import", "relocations." + key))
                elif address(value) is not None:
                    out.append((row["offset"], address(value), "slot", "relocations." + key))
                else:
                    raise Failure("%s: relocation +%s %s %r is neither an address nor sym:NAME"
                                  % (w["id"], row["offset"], key, value))
            slot = row.get("slot")
            if isinstance(slot, list):
                # [dynamic relocation type, addend, symbol] of the GOT slot the field reaches
                if len(slot) == 3 and slot[0] == RELATIVE and type(slot[1]) is int:
                    out.append((row["offset"], slot[1], "slot", "relocations.slot"))
                elif len(slot) == 3 and slot[0] == GLOB_DAT and isinstance(slot[2], str) and slot[2]:
                    out.append((row["offset"], slot[2], "import", "relocations.slot"))
                else:
                    raise Failure("%s: relocation +%s slot %r is not a RELATIVE or GLOB_DAT triple"
                                  % (w["id"], row["offset"], slot))
        bindings = owner.get("bindings", [])
        for row in bindings if isinstance(bindings, list) else []:
            if isinstance(row, dict) and type(row.get("offset")) is int:
                keyed(row["offset"], row, "bindings")
            elif isinstance(row, dict) and isinstance(row.get("operand"), str):
                places = [o for o in fields if code[o:o + 4].hex() == row["operand"].lower()]
                if not places:
                    raise Failure("%s: binding operand %s is not the bytes of any field" % (w["id"], row["operand"]))
                if len(places) == 1:
                    keyed(places[0], row, "bindings")
                else:
                    for key in ADDRESS_KEYS:
                        if address(row.get(key)) is not None:
                            out.append((tuple(places), address(row[key]), "set", "bindings.operand." + key))
            elif isinstance(row, dict):
                if isinstance(row.get("destinations"), list) and address(row.get("address")) != w["start"]:
                    unused.append("nested")  # the destinations of a callee at row["address"], not of this window
                    continue
                if isinstance(row.get("destinations"), list):
                    values = [(address(v), "bindings.self.destinations") for v in row["destinations"]]
                else:
                    values = [(address(row[k]), "bindings.unkeyed." + k) for k in ADDRESS_KEYS if k in row]
                for value, source in values:
                    if value is None:
                        raise Failure("%s: unkeyed binding %s has a non-address value" % (w["id"], row))
                    out.append((None, value, "set", source))
            elif isinstance(row, list) and len(row) in (2, 3) and type(row[0]) is int and address(row[-1]) is not None:
                out.append((row[0], address(row[-1]), "address", "bindings.list"))
            elif type(row) is int:
                out.append((None, row, "set", "bindings.int"))
            else:
                raise Failure("%s: unrecognized binding row %r" % (w["id"], row))
        for row in owner.get("referents", []):
            if not (isinstance(row, list) and len(row) == 4 and type(row[0]) is int and type(row[3]) is int):
                raise Failure("%s: unrecognized referent %r" % (w["id"], row))
            out.append((row[0], row[3], "exact", "referents"))
        for row in owner.get("differing_fields", []):
            if not (isinstance(row, list) and len(row) == 3 and type(row[0]) is int and type(row[2]) is int):
                raise Failure("%s: unrecognized differing field %r" % (w["id"], row))
            out.append((row[0], row[2], "exact", "differing_fields"))
        for row in owner.get("placed", []):
            if isinstance(row, dict) and type(row.get("offset")) is int and address(row.get("destination")) is not None:
                out.append((row["offset"], address(row["destination"]), "address", "placed"))
            else:
                raise Failure("%s: unrecognized placed row %r" % (w["id"], row))
        placements = owner.get("placements")
        for row in placements if isinstance(placements, list) else []:
            if not (isinstance(row, dict) and type(row.get("offset")) is int
                    and address(row.get("destination_va")) is not None):
                raise Failure("%s: unrecognized placements row %r" % (w["id"], row))
            out.append((row["offset"], address(row["destination_va"]), "address", "placements"))
        # `swaps` (RE-009-abci-begin-results) lists the wrong callees its controls swap in, not destinations.
        # `destinations` is keyed in some packets (offset rows, or address -> {"fields": [...]}) and an unkeyed set
        # in others, where it can list a peer copy's destinations (RE-002 deps-wave-serde); only keyed rows are used.
        destinations = owner.get("destinations")
        if isinstance(destinations, dict):
            for key, value in destinations.items():
                if address(key) is not None and isinstance(value, dict) and isinstance(value.get("fields"), list):
                    out.extend((offset, address(key), "address", "destinations") for offset in value["fields"])
                else:
                    unused.append("unkeyed destinations")
        elif isinstance(destinations, list):
            for row in destinations:
                if isinstance(row, list) and len(row) == 4 and type(row[0]) is int and address(row[3]) is not None:
                    out.append((row[0], address(row[3]), "address", "destinations"))
                elif isinstance(row, dict) and type(row.get("offset")) is int:
                    keyed(row["offset"], row, "destinations")
                elif address(row) is not None:
                    unused.append("unkeyed destinations")
                else:
                    raise Failure("%s: unrecognized destinations row %r" % (w["id"], row))
        return out, unused

    def holds(self, mode, destination, value, symbol=None):
        """symbol: the symbol address the field's recorded addend implies (destination - addend - tail), which a
        binding may name instead of the byte it reaches (a literal read at symbol + 2 has addend -2, not -4)."""
        if mode == "exact":
            return value == destination
        if mode in ("address", "set"):
            return value in (destination, symbol) or self.relative.get(destination) == value
        if mode == "slot":
            return self.relative.get(destination) == value or self.imports.get(destination, (None,))[0] == value
        if mode == "import":
            return destination in self.imports and self.imports[destination][1] == value.split("@")[0]
        raise Failure("unknown claim mode %s" % mode)

    def window(self, w, rows, owner):
        """One census row for window w; raises Failure on a field of a rejected form or a wrong bound destination."""
        start, end = w["start"], w["end"]
        if not self.text[0] <= start < end <= self.text[1]:
            raise Failure("%s lies outside .text" % w["id"])
        for key in ("start", "end"):
            if key in owner and address(owner[key]) != w[key]:
                raise Failure("%s: its relocation record gives %s %s" % (w["id"], key, owner[key]))
        found, covered, code = self.operands(start, end)
        counts = dict(rel32=0, rip=0, fs=0, tls=0)
        fields, symbols, offsets = {}, {}, {}
        self.tls = []
        for row in rows:
            offset, kind = row["offset"], row.get("kind", row.get("type"))
            form, destination, tail = found.get(offset, ("none", None, None))
            if destination is not None and type(row.get("addend")) is int:
                symbols[offset] = destination - row["addend"] - tail
            if offset >= covered - start:
                form = "beyond the decode"
            if form == "fs" and kind != 23:
                form = "fs without TPOFF32"
            if form in ("imm32", "lea32"):
                if kind == 22 and row.get("relaxation") == "gottpoff-ie-le":
                    value = int.from_bytes(code[offset:offset + 4], "little", signed=True)
                    self.tls.append("%#x +%d %s %s%#x" % (start, offset, form, "-" if value < 0 else "", abs(value)))
                form = "tls" if kind == 22 and row.get("relaxation") == "gottpoff-ie-le" else "plain " + form
            if form not in counts or row.get("width", 4) != 4:
                raise Failure("%s +%d (kind %s): field is %s" % (w["id"], offset, kind, form))
            counts[form] += 1
            fields[offset] = destination
            if form in ("fs", "tls"):
                # a thread-pointer offset: bound by its own signed value, not by an address
                offsets[offset] = int.from_bytes(code[offset:offset + 4], "little", signed=True)
        bound, unmasked = set(), 0
        claims, self.unused = self.claims(w, rows, owner, code, fields)
        for offset, value, mode, source in claims:
            places = offset if isinstance(offset, tuple) else (tuple(fields) if offset is None else (offset,))
            if type(offset) is int and offset not in fields:
                # A bound operand the window does not mask (filled from #115, so raw-equal): checked, not counted.
                operand = found.get(offset, ("none", None))
                if operand[0] not in ("rel32", "rip", "internal"):
                    raise Failure("%s: %s binds +%d, which is neither a masked field nor a decoded operand"
                                  % (w["id"], source, offset))
                if not self.holds(mode, operand[1], value):
                    raise Failure("%s: %s gives %s for unmasked +%d, the bytes reach %#x"
                                  % (w["id"], source, value if not type(value) is int else "%#x" % value, offset,
                                     operand[1]))
                unmasked += 1
                continue
            if type(offset) is int and fields[offset] is None:
                if mode in ("address", "exact") and offsets.get(offset) == value:
                    continue
                raise Failure("%s: %s gives %s for +%d, a field without a decoded destination (thread-pointer offset "
                              "%s)" % (w["id"], source, value, offset, offsets.get(offset)))
            hits = [o for o in places if fields[o] is not None and self.holds(mode, fields[o], value, symbols.get(o))]
            if not hits:
                reach = ", ".join("%#x" % fields[o] for o in places[:4] if fields[o] is not None)
                raise Failure("%s: %s gives %s for %s, the bytes reach %s"
                              % (w["id"], source, "%#x" % value if type(value) is int else value,
                                 "+%d" % offset if type(offset) is int else "a field", reach or "nothing"))
            bound.update(hits)
        reach = [o for o, d in fields.items() if d is not None]
        return "%s\t%#x\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d" % (
            w["id"], start, end - start, len(rows), counts["rel32"], counts["rip"], counts["fs"], counts["tls"],
            len(claims) - unmasked, unmasked, len(bound), len(reach) - len(bound))


def eligible(w):
    return (w.get("target") == "node115" and w.get("relocations") and w.get("mode") != "extent-mismatch"
            and w.get("kind") != "data")


def queue_of(lines):
    """Windows with unbound rel32/rip fields, largest first."""
    cells = [line.split("\t") for line in lines]
    cells = [c for c in cells if int(c[11])]
    cells.sort(key=lambda c: (-int(c[2]), c[0]))
    return [QUEUE_HEADER] + ["\t".join((c[0], c[1], c[2], str(int(c[4]) + int(c[5])), c[10], c[11])) for c in cells]


def mask_controls(census, windows):
    """Move one field of a real window onto each rejected form; each must fail."""
    out = []
    for w in windows:
        found, _, _ = census.operands(w["start"], w["end"])
        rows, owner = census.rows_of(w), census.owner_of(w)
        taken = {row["offset"] for row in rows}
        forms = {}
        for offset, (form, _, _) in sorted(found.items()):
            if offset not in taken:
                forms.setdefault(form, offset)
        base = next((row for row in rows if found.get(row["offset"], ("",))[0] in ("rel32", "rip")), None)
        if base is None:
            continue
        cases = [("shifted by one byte", base["offset"] + 1)]
        cases += [("on an in-function rel32", forms["internal"])] if "internal" in forms else []
        cases += [("on a plain imm32", forms["imm32"])] if "imm32" in forms else []
        if len(cases) < 3:
            continue
        for name, offset in cases:
            moved = [dict(row, offset=offset) if row is base else row for row in rows]
            try:
                census.window(w, moved, {})
            except Failure as error:
                out.append("control %s (%s +%d -> +%d): rejected: %s" % (name, w["id"], base["offset"], offset,
                                                                        error))
                continue
            raise Failure("control %s on %s was not detected" % (name, w["id"]))
        wrong = [dict(row, target="%#x" % (w["start"] + 1)) if row is base else row for row in rows]
        try:
            census.window(w, wrong, owner)
        except Failure as error:
            out.append("control recorded target moved (%s +%d): rejected: %s" % (w["id"], base["offset"], error))
            return out
        raise Failure("control recorded target on %s was not detected" % w["id"])
    raise Failure("no window offers all control forms")


def binding_controls(census, windows):
    """Move one bound destination of each source kind by one byte (or name another window); each must fail."""
    out = []
    cases = (
        ("bindings address", "bindings", lambda r, w: isinstance(r, dict) and type(r.get("offset")) is int
         and address(r.get("address")) is not None, lambda r: dict(r, address="%#x" % (address(r["address"]) + 1))),
        ("bindings slot_value", "bindings", lambda r, w: isinstance(r, dict) and type(r.get("offset")) is int
         and type(address(r.get("slot_value"))) is int,
         lambda r: dict(r, slot_value="%#x" % (address(r["slot_value"]) + 1))),
        ("bindings import name", "bindings", lambda r, w: isinstance(r, dict) and type(r.get("offset")) is int
         and str(r.get("slot_value", "")).startswith("sym:"), lambda r: dict(r, slot_value="sym:no_such_import")),
        ("referents copy side", "referents", lambda r, w: True, lambda r: r[:3] + [r[3] + 1]),
        ("differing_fields copy side", "differing_fields", lambda r, w: True, lambda r: r[:2] + [r[2] + 1]),
        ("placed destination", "placed", lambda r, w: True,
         lambda r: dict(r, destination=address(r["destination"]) + 1)),
        ("unkeyed self destinations", "bindings", lambda r, w: isinstance(r, dict) and "offset" not in r
         and isinstance(r.get("destinations"), list) and address(r.get("address")) == w["start"],
         lambda r: dict(r, destinations=r["destinations"] + [1])),
        ("bindings [offset, ..., address] row", "bindings", lambda r, w: isinstance(r, list) and len(r) in (2, 3)
         and type(r[0]) is int and address(r[-1]) is not None, lambda r: r[:-1] + [address(r[-1]) + 1]),
        ("placements destination_va", "placements", lambda r, w: True,
         lambda r: dict(r, destination_va="%#x" % (address(r["destination_va"]) + 1))),
    )

    def moved(w, name, key, pick, change):
        """The window's record with its first `key` row that `pick` accepts changed; None if there is none."""
        owner = census.owner_of(w)
        rows = owner.get(key) if isinstance(owner.get(key), list) else []
        at = next((i for i, r in enumerate(rows) if pick(r, w)), None)
        if at is None:
            return None
        changed = dict(owner)
        changed[key] = rows[:at] + [change(copy.deepcopy(rows[at]))] + rows[at + 1:]
        try:
            census.window(w, census.rows_of(w), changed)
        except Failure as error:
            return "control %s moved (%s): rejected: %s" % (name, w["id"], error)
        raise Failure("control %s on %s was not detected" % (name, w["id"]))

    for name, key, pick, change in cases:
        line = next((line for line in (moved(w, name, key, pick, change) for w in windows) if line), None)
        if line is None:
            raise Failure("no window offers a %s control" % name)
        out.append(line)
    # A record that is the whole document (a one-key pointer such as ["relocations"]) is read like any other.
    flat = [w for w in windows if len(w["relocations"]["pointer"]) == 1 and census.owner_of(w).get("bindings")]
    if not flat:
        raise Failure("no window cites a document-level record with bindings")
    for w in flat:
        line = None
        for name, key, pick, change in cases:
            line = moved(w, "document-level " + name, key, pick, change) if key == "bindings" else None
            if line:
                break
        if line is None:
            raise Failure("no bindings control applies to the document-level record of %s" % w["id"])
        out.append(line)
    w = next(w for w in windows if "start" in census.owner_of(w))
    try:
        census.window(w, census.rows_of(w), dict(census.owner_of(w), start=w["start"] + 16))
    except Failure as error:
        out.append("control record of another window (%s): rejected: %s" % (w["id"], error))
        return out
    raise Failure("control record of another window on %s was not detected" % w["id"])


def row_controls(census, windows):
    """Move one relocation-row destination of each key below by one byte (a GLOB_DAT slot to another import name);
    each must fail."""
    out = []
    cases = [(key, lambda r, k=key: address(r.get(k)) is not None, lambda r, k=key: dict(r, **{k: address(r[k]) + 1}))
             for key in ROW_ADDRESS_KEYS[3:] + ROW_SLOT_KEYS]
    cases += [
        ("slot RELATIVE addend", lambda r: isinstance(r.get("slot"), list) and r["slot"][0] == RELATIVE,
         lambda r: dict(r, slot=[RELATIVE, r["slot"][1] + 1, r["slot"][2]])),
        ("slot GLOB_DAT symbol", lambda r: isinstance(r.get("slot"), list) and r["slot"][0] == GLOB_DAT,
         lambda r: dict(r, slot=[GLOB_DAT, r["slot"][1], "no_such_import"])),
    ]
    for name, pick, change in cases:
        for w in windows:
            rows = census.rows_of(w)
            at = next((i for i, r in enumerate(rows) if pick(r)), None)
            if at is None:
                continue
            try:
                census.window(w, rows[:at] + [change(rows[at])] + rows[at + 1:], census.owner_of(w))
            except Failure as error:
                out.append("control relocations.%s moved (%s +%d): rejected: %s"
                           % (name, w["id"], rows[at]["offset"], error))
                break
            raise Failure("control relocations.%s on %s was not detected" % (name, w["id"]))
        else:
            raise Failure("no window offers a relocations.%s control" % name)
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    census = Census()
    registry = byte_progress.load_registry(str(ROOT))
    by_id = {w["id"]: w for w in registry["windows"]}
    if args.write:
        ids = [w["id"] for w in registry["windows"] if w.get("component") == COMPONENT and eligible(w)]
        expected = None
    else:
        lines = TABLE.read_text().splitlines()
        if lines[0] != HEADER:
            raise Failure("census.tsv header changed")
        expected = {line.split("\t")[0]: line for line in lines[1:]}
        if QUEUE.read_text().splitlines() != queue_of(lines[1:]):
            raise Failure("queue.tsv is not the projection of census.tsv")
        ids = list(expected)
    rows, skipped, changed, unused, tls = [], [], [], {}, []
    for wid in ids:
        w = by_id.get(wid)
        if w is None or not eligible(w):
            skipped.append("%s: no longer an eligible registry window" % wid)
            continue
        row = census.window(w, census.rows_of(w), census.owner_of(w))
        for kind in census.unused:
            unused.setdefault(kind, set()).add(wid)
        tls += census.tls
        if expected is not None and row != expected[wid]:
            old, new = expected[wid].split("\t"), row.split("\t")
            if old[1:4] != new[1:4]:
                skipped.append("%s: extent or relocation list changed since the census" % wid)
                continue
            if old[4:8] != new[4:8]:
                raise Failure("%s: derived row %r differs from census.tsv %r" % (wid, row, expected[wid]))
            changed.append("%s: bindings changed since the census: claims/bound/unbound %s, now %s"
                           % (wid, "/".join(old[8:]), "/".join(new[8:])))
        rows.append(row)
    if args.write:
        TABLE.write_text(HEADER + "\n" + "\n".join(rows) + "\n")
        QUEUE.write_text("\n".join(queue_of(rows)) + "\n")
    print("target %s" % SHA256)
    cells = [line.split("\t") for line in rows]
    total = lambda i: sum(int(c[i]) for c in cells)  # noqa: E731
    print("windows %d (%d B), fields %d: rel32 leaving the window %d, rip-relative disp32 %d, %%fs disp32 %d, "
          "gottpoff-ie-le imm32 %d" % (len(cells), total(2), total(3), total(4), total(5), total(6), total(7)))
    print("gottpoff-ie-le fields (window, offset, form, thread-pointer offset): %s" % "; ".join(sorted(tls)))
    reach = total(4) + total(5)
    print("bound destinations: %d claims on masked fields and %d on unmasked operands equal the decode; %d of %d "
          "rel32/rip fields bound, %d unbound" % (total(8), total(9), total(10), reach, total(11)))
    none = [c for c in cells if int(c[11]) and not int(c[10])]
    some = [c for c in cells if int(c[11]) and int(c[10])]
    empty = [c for c in cells if not int(c[4]) + int(c[5])]
    print("windows with every rel32/rip field bound %d (%d B); without rel32/rip fields %d; with some unbound %d "
          "(%d B); with none bound %d (%d B)"
          % (len(cells) - len(none) - len(some) - len(empty),
             total(2) - sum(int(c[2]) for c in none + some + empty), len(empty), len(some),
             sum(int(c[2]) for c in some), len(none), sum(int(c[2]) for c in none)))
    packets = {}
    for c in none + some:
        packet = by_id[c[0]]["relocations"]["path"].split("/")[2]
        windows_, size = packets.get(packet, (0, 0))
        packets[packet] = (windows_ + 1, size + int(c[2]))
    print("queue.tsv by relocation evidence packet, largest 5: %s" % "; ".join(
        "%s %d windows %d B" % (name, n, size)
        for name, (n, size) in sorted(packets.items(), key=lambda item: (-item[1][1], item[0]))[:5]))
    for kind, ids_ in sorted(unused.items()):
        print("not used (%s): %d windows, %s" % (kind, len(ids_), ", ".join(sorted(ids_))))
    for line in skipped + changed:
        print("skipped %s" % line if line in skipped else "noted %s" % line)
    in_table = [by_id[c[0]] for c in cells]
    for line in mask_controls(census, in_table) + binding_controls(census, in_table) + row_controls(census, in_table):
        print(line)
    print("census.tsv and queue.tsv %s" % ("written" if args.write else "match"))


if __name__ == "__main__":
    try:
        main()
    except Failure as error:
        print("FAIL:", error)
        sys.exit(1)
