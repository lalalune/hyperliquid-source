"""Predict FDEs from separate FDEs bracketing each withheld PC in its CIE group."""
from bisect import bisect_left
from struct import pack, pack_into

import unwind_compare_115 as u
from byte_progress import compare
from capture import check, sha
from export import START
from predict import only


def predict_frames(elf, src):
    # The object compiler records include the full CFA augmentation, blanking
    # only the LSDA pointer and the personality reference in the common entry.
    check(set(START.values()).isdisjoint(elf.fdes), "all five frames withheld")
    pers = only((addr for addr, name in elf.slots.items() if name == "rust_eh_personality"),
                "Rust personality relocation")
    pcs = sorted(elf.fdes)
    plans = {}
    for name, start in START.items():
        obj = src["functions"][name]["unwind"]
        slot = pers if obj["personality"] == "rust_eh_personality" else None
        cie = only((p for p, desc in elf.cies.items() if desc["personality_slot"] == slot), "CIE")
        info = elf.cies[cie]
        common = bytearray.fromhex(obj["cie"])
        blank, k = u.blank_personality(common, info["augmentation"])
        check(blank == common and info["fde_encoding"] == 27, "compiler CIE")
        if k is not None:
            pack_into("<i", common, k, pers-(cie+k))
        check(common == elf._record_bytes(cie), "linked common record")
        j = bisect_left(pcs, start)
        before = next(pcs[k] for k in range(j-1, -1, -1) if elf.fdes[pcs[k]]["cie"] == cie)
        after = next(pcs[k] for k in range(j, len(pcs)) if elf.fdes[pcs[k]]["cie"] == cie)
        left, right = elf.frame(before), elf.frame(after)
        fde = left["fde"] + len(elf._record_bytes(left["fde"]))
        cfa = bytearray.fromhex(obj["cfa"])
        check(fde+16+len(cfa) == right["fde"], "unique adjacent gap in same CIE group")
        if obj["lsda"] is None:
            check(not cfa[0] and info["lsda_encoding"] is None, "no LSDA")
            choices = [None]
        else:
            check(cfa[:5] == b"\4"+bytes(4) and info["lsda_encoding"] == 27 and not obj["types"],
                  "signed LSDA field with no type relocations")
            lo = (left["lsda_va"] + len(left["lsda"])+3) & -4
            hi = right["lsda_va"]
            size = (len(bytes.fromhex(obj["lsda"]))+3) & -4
            check(hi > lo and (hi-lo) % size == 0, "aligned LSDA interval")
            # This is a testable partition hypothesis. Keep every position,
            # including the two alternatives to the observed receipt table.
            choices = list(range(lo, hi, size))
        records = []
        for addr in choices:
            code = cfa.copy()
            if addr is not None:
                pack_into("<i", code, 1, addr-(fde+17))
            linked = pack("<IIiI", len(code)+12, fde+4-cie, start-(fde+8), obj["range"]) + code
            records.append(dict(lsda=addr and hex(addr), predicted_fde=linked.hex(), sha256=sha(linked)))
        plans[name] = dict(before=hex(before), after=hex(after), cie=hex(cie), fde=hex(fde),
                           common_sha256=sha(common), choices=records)
    return plans


def compare_frames(elf, start, obj, graph):
    row = elf.frame(start)
    actual = elf._record_bytes(row["fde"])
    check(hex(row["fde"]) == graph["fde"] and hex(row["cie_va"]) == graph["cie"], "frame addresses")
    scored = []
    for option in graph["choices"]:
        addr = option["lsda"]
        if addr:
            # Check the hypothesized partition and every copy after unblinding.
            p = elf._offset(".gcc_except_table", int(addr, 16))
            expected = bytes.fromhex(obj["lsda"])
            check(elf.data[p:p+len(expected)] == expected, "LSDA contents at candidate address")
        result = compare(bytes.fromhex(option["predicted_fde"]), actual, [])
        check(set(result["raw_difference_offsets"]) <= set(range(17, 21)), "only the LSDA operand may vary")
        scored.append(dict(lsda=addr, fde_comparison=result))
    exact = only((item for item in scored if item["fde_comparison"]["raw_equal"]), "linked FDE")
    check(exact["lsda"] == (row["lsda_va"] and hex(row["lsda_va"])), "observed LSDA pointer")
    return dict(unique_before_comparison=len(scored) == 1, scores=scored, call_sites=row["sites"])
