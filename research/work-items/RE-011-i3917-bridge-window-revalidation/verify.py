#!/usr/bin/env python3
"""RE-011 #3917: independent re-derivation of recently registered bridge identity windows from node #115 bytes.

Static only: the pinned ELF is read as bytes and never executed. For every registry window whose evidence is one of
PACKETS, this script does not trust the packet's own comparison. It recomputes from #115 bytes and the committed probe
bytes:
  1. the window is an exact .eh_frame FDE, and both body digests equal the registry's
  2. every byte that differs lies inside a declared relocation field
  3. each field's destination, decoded with capstone from the target instruction that holds it (branch immediate,
     or next instruction plus RIP displacement), equals the record's target_va; decoded the same way from the
     committed probe bytes, it equals the record's probe_va. Record addends are not used.
  4. a call or jump destination is an FDE start (or a .plt entry); a GOT load's slot has the .rela.dyn relocation the
     record names (RELATIVE addend or GLOB_DAT symbol); a data reference lands in a data section
  5. whether each code destination is itself a registered window (reported, not required)
Two corruption controls must fail: a flipped non-relocation byte in the probe body, and a shifted target_va.

    python3 research/work-items/RE-011-i3917-bridge-window-revalidation/verify.py [--write]
"""

import argparse
import hashlib
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402
from byte_progress import load_registry  # noqa: E402

# Every packet whose registered bridge windows record both destinations of each relocation field (target_va and
# probe_va, with the probe start in the function record), as of origin/main 0d3bec25ac; event-ring adds one
# foundation (rust-alloc) window.
PACKETS = ("RE-010-i3917-bridge-outstanding-counts", "RE-010-i3917-bridge-finalized-count",
           "RE-010-i3917-bridge-event-ring", "RE-010-i3917-bridge-voter-vectors", "RE-010-i3917-bridge-event-vacancy")
RECORDS = HERE / "records.json"
PC_RELATIVE = {2: "PC32", 4: "PLT32"}
GOT = {9: "GOTPCREL", 41: "GOTPCRELX", 42: "REX_GOTPCRELX"}
DATA_SECTIONS = (".rodata", ".data.rel.ro", ".data", ".bss", ".tdata", ".tbss", ".eh_frame", ".gcc_except_table")


class Failure(Exception):
    pass


def sha(data):
    return hashlib.sha256(data).hexdigest()


def section_of(image, va):
    for name, info in image.named.items():
        if name and info.get("address") and info["address"] <= va < info["address"] + info["size"]:
            return name
    return None


def symbol_name(image, index):
    dynsym, dynstr = image.named[".dynsym"], image.named[".dynstr"]
    start = dynstr["offset"] + struct.unpack_from("<I", image.blob, dynsym["offset"] + 24 * index)[0]
    return bytes(image.blob[start:image.blob.index(b"\0", start)]).decode()


def field_destinations(code, base):
    """Decode `code` at `base` with capstone: {offset of a 4-byte rel32 or RIP displacement: absolute destination}.

    The destination comes from the instruction itself (branch immediate, or next instruction + RIP displacement),
    never from a relocation record's addend."""
    import capstone
    from capstone import x86_const as c
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    found, end = {}, base
    for insn in md.disasm(code, base):
        end = insn.address + insn.size
        for op in insn.operands:
            if op.type == c.X86_OP_MEM and op.mem.base == c.X86_REG_RIP and insn.disp_size == 4:
                found[insn.address - base + insn.disp_offset] = insn.address + insn.size + op.mem.disp
            elif (op.type == c.X86_OP_IMM and insn.imm_size == 4 and
                  (insn.group(capstone.CS_GRP_JUMP) or insn.group(capstone.CS_GRP_CALL))):
                found[insn.address - base + insn.imm_offset] = op.imm & (2 ** 64 - 1)
    if end != base + len(code):
        raise Failure("%#x: linear decode stopped at %#x" % (base, end))
    return found


def pointer(path, keys):
    node = json.loads((ROOT / path).read_text())
    for key in keys:
        node = node[key]
    return node


def check_window(image, slots, starts, window, source, record_fn):
    """Return the per-window summary, or raise Failure with the first divergence."""
    start, end = window["start"], window["end"]
    if image.exact_fde(start) != (start, end):
        raise Failure("%#x: not an exact FDE (%s)" % (start, image.exact_fde(start)))
    target = bytes(image.blob[image.offset(start):image.offset(start) + end - start])
    if sha(target) != window["target_body_sha256"]:
        raise Failure("%#x: target digest" % start)
    if sha(source) != window["source"]["body_sha256"] or len(source) != len(target):
        raise Failure("%#x: source digest or length" % start)
    relocations = pointer(window["relocations"]["path"], window["relocations"]["pointer"])
    fields = set()
    probe_start = record_fn.get("probe_start", record_fn.get("probe"))
    if isinstance(probe_start, dict):  # voter-vectors and event-vacancy keep the probe FDE record
        probe_start = probe_start["start"]
    target_fields = field_destinations(target, start)
    probe_fields = field_destinations(source, probe_start)
    kinds, callees = {}, []
    for reloc in relocations:
        offset, width, kind = reloc["offset"], reloc["width"], reloc["type"]
        if width != 4 or not 0 <= offset <= len(target) - 4:
            raise Failure("%#x+%#x: field width/extent" % (start, offset))
        fields.update(range(offset, offset + 4))
        dest = target_fields.get(offset)
        if dest != reloc["target_va"]:
            raise Failure("%#x+%#x: target destination %s, record %#x" % (
                start, offset, "none" if dest is None else "%#x" % dest, reloc["target_va"]))
        probe_dest = probe_fields.get(offset)
        if probe_dest != reloc["probe_va"]:
            raise Failure("%#x+%#x: probe destination %s, record %#x" % (
                start, offset, "none" if probe_dest is None else "%#x" % probe_dest, reloc["probe_va"]))
        if kind in PC_RELATIVE:
            section = section_of(image, dest)
            if section == ".text":
                if dest not in starts:
                    raise Failure("%#x+%#x: code destination %#x is not an FDE start" % (start, offset, dest))
                callees.append(dest)
                verdict = "fde"
            elif section == ".plt":
                verdict = "plt"
            elif section in DATA_SECTIONS:
                verdict = "data:" + section
                if "location" in reloc or "node_location" in reloc:
                    where = "%s:%d:%d" % image.location(dest, RELATIVE)
                    recorded = reloc.get("location", reloc.get("node_location"))
                    if not isinstance(recorded, str):
                        recorded = "%s:%d:%d" % tuple(recorded)
                    if recorded.startswith("/rustc/"):  # x86_115 drops the /rustc/<commit>/ prefix
                        recorded = recorded.split("/", 3)[3]
                    if where != recorded:
                        raise Failure("%#x+%#x: Location %#x is %s, record %s" % (
                            start, offset, dest, where, reloc["location"]))
                    verdict = "location"
            else:
                raise Failure("%#x+%#x: destination %#x in %s" % (start, offset, dest, section))
        elif kind in GOT:
            slot = slots.get(dest)
            if slot is None:
                raise Failure("%#x+%#x: GOT slot %#x has no .rela.dyn entry" % (start, offset, dest))
            rkind, raddend, rsym = slot
            # The packets name the slot's value target_got, node_got_value or (event-vacancy, an int) function.
            want = reloc.get("target_got", reloc.get("node_got_value", reloc.get("function")))
            if rkind == 8:
                ok = (want == raddend if isinstance(want, int) else
                      isinstance(want, str) and want.startswith("0x") and int(want, 16) == raddend)
                verdict = "got:RELATIVE"
                if raddend in starts:
                    callees.append(raddend)
            elif rkind == 6:
                ok = want == symbol_name(image, rsym)
                verdict = "got:GLOB_DAT"
            else:
                ok, verdict = False, "got:%d" % rkind
            if not ok:
                raise Failure("%#x+%#x: slot %#x relocation %s does not match %r" % (start, offset, dest, slot, want))
        else:
            raise Failure("%#x+%#x: relocation type %d" % (start, offset, kind))
        kinds[verdict] = kinds.get(verdict, 0) + 1
    differing = [index for index in range(len(target)) if target[index] != source[index]]
    outside = [index for index in differing if index not in fields]
    if outside:
        raise Failure("%#x: %d differing bytes outside relocation fields, first +%#x" % (start, len(outside), outside[0]))
    registered = {w["start"]: w["id"] for w in WINDOWS}
    return dict(
        id=window["id"], component=window.get("component"), start="%#x" % start, end="%#x" % end, size=end - start,
        relocation_fields=len(relocations), field_bytes=len(fields), differing_bytes=len(differing),
        non_relocation_bytes_equal=len(target) - len(fields), destinations=kinds,
        callees_registered=sum(1 for callee in callees if callee in registered),
        callees_unregistered=sorted("%#x" % callee for callee in set(callees) if callee not in registered))


WINDOWS = []
RELATIVE = {}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = x.load_image()
    slots = {slot: (kind, addend, symbol) for slot, kind, addend, symbol in image.relocations()}
    starts = set(image.starts)
    RELATIVE.update(image.relative())
    registry = load_registry(ROOT)
    WINDOWS.extend(registry["windows"])
    chosen = [w for w in WINDOWS if isinstance(w.get("relocations"), dict)
              and any("/%s/" % packet in w["relocations"]["path"] for packet in PACKETS)]
    if not chosen:
        raise Failure("no registered window cites the packets")
    results, controls = [], []
    for window in sorted(chosen, key=lambda w: w["start"]):
        src = window["source"]
        blob = (ROOT / src["path"]).read_bytes()
        source = blob[src.get("offset", 0):src.get("offset", 0) + src.get("length", window["end"] - window["start"])]
        keys = window["relocations"]["pointer"]
        record_fn = pointer(window["relocations"]["path"], keys[:-1])
        results.append(check_window(image, slots, starts, window, source, record_fn))
        # Control 1: flip the first byte outside every relocation field in the probe body.
        fields = set()
        for reloc in pointer(window["relocations"]["path"], keys):
            fields.update(range(reloc["offset"], reloc["offset"] + 4))
        index = next(i for i in range(len(source)) if i not in fields)
        flipped = bytearray(source)
        flipped[index] ^= 0x01
        patched = dict(window, source=dict(src, body_sha256=sha(bytes(flipped))))
        try:
            check_window(image, slots, starts, patched, bytes(flipped), record_fn)
            raise Failure("%#x: flipped byte +%#x was accepted" % (window["start"], index))
        except Failure as error:
            if "accepted" in str(error):
                raise
            controls.append(dict(window="%#x" % window["start"], control="flip +%#x" % index, rejected=str(error)))
        # Control 2: the first relocation's recorded target moved by 0x10.
        relocations = pointer(window["relocations"]["path"], keys)
        moved = [dict(relocations[0], target_va=relocations[0]["target_va"] + 0x10)] + relocations[1:]
        original = pointer
        globals()["pointer"] = lambda path, ks: moved if ks == keys else original(path, ks)
        try:
            check_window(image, slots, starts, window, source, record_fn)
            raise Failure("%#x: moved target_va was accepted" % window["start"])
        except Failure as error:
            if "accepted" in str(error):
                raise
            controls.append(dict(window="%#x" % window["start"], control="target_va +0x10", rejected=str(error)))
        finally:
            globals()["pointer"] = original
    record = dict(target=x.SHA256, packets=list(PACKETS), windows=results, controls=controls,
                  totals=dict(windows=len(results), bytes=sum(r["size"] for r in results),
                              relocation_fields=sum(r["relocation_fields"] for r in results),
                              differing_bytes=sum(r["differing_bytes"] for r in results)))
    text = json.dumps(record, indent=1, sort_keys=True) + "\n"
    if args.write:
        RECORDS.write_text(text)
    elif not RECORDS.exists() or RECORDS.read_text() != text:
        raise Failure("records.json differs from the derived record")
    print("target %s" % x.SHA256)
    for r in results:
        print("%s %s %-9s %4d B: %2d fields, %3d differing bytes all in fields, %4d other bytes equal; %s; "
              "callees registered %d, unregistered %s" % (
                  r["start"], r["id"], r["component"], r["size"], r["relocation_fields"], r["differing_bytes"],
                  r["non_relocation_bytes_equal"], r["destinations"], r["callees_registered"],
                  ",".join(r["callees_unregistered"]) or "-"))
    for c in controls:
        print("control %s %s: rejected (%s)" % (c["window"], c["control"], c["rejected"]))
    print("records.json %s" % ("written" if args.write else "matches"))
    print("PASS")


if __name__ == "__main__":
    try:
        main()
    except Failure as error:
        print("FAIL:", error)
        sys.exit(1)
