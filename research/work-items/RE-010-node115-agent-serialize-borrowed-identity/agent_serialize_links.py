"""RE-010 #3914. Compare linked probes and replay the pinned pre-linker-drift reports."""
from copy import deepcopy
import json
import re
import struct

from byte_progress import compare, digest, require
require = (lambda ok, message, _r=require: _r(bool(ok), message))  # noqa: E731; byte_progress.require takes an exact bool since bad2042874


# Exact paths of the direct callees in the two probes. Even a legacy Rust name
# containing the same method name in another crate is a different destination.
PATHS = {
    "13write_map_len": "3rmp6encode13write_map_len",
    "15write_array_len": "3rmp6encode15write_array_len",
    "9write_str": "3rmp6encode3str9write_str",
    "24serialize_newtype_struct": (
        "102_$LT$$RF$mut$u20$rmp_serde..encode..Serializer$LT$W$C$C$GT$$u20$as$u20$"
        "serde_core..ser..Serializer$GT$24serialize_newtype_struct"
    ),
    "21do_reserve_and_handle": "5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle",
}


# st_size from the two locked probe ELFs, keyed by the corresponding #115
# destination. These are probe discriminators, not target helper extents.
PROBE_SIZES = {
    "0x3d4f6d0": 308, "0x3d50270": 308, "0x41c6110": 446, "0x41a0380": 621,
    "0x3d4f9a0": 291, "0x3d50540": 291, "0x419a5c0": 448, "0x41c6610": 650, "0x43bd910": 142,
}


def named_call(syms, dest, part):
    require(dest in syms, "probe call missing function")
    symbol, size = syms[dest]
    require(re.fullmatch("_ZN" + re.escape(PATHS[part]) + r"17h[0-9a-f]{16}E", symbol),
            "probe call path " + part)
    return dict(address=dest, symbol=symbol, size=size)


def checked_data(rows, link, current, prior, target, start, destinations):
    """Check moved non-call operands against the independently decoded ELF, not a mask alone."""
    refs = [r for r in rows if r["type"] != 4]
    require(set(link["data"]) == {r["offset"] for r in refs}, "probe data inventory")
    shifts = set()
    for r in refs:
        off = r["offset"]
        data = link["data"][off]
        require(r["width"] == 4 and r["addend"] == -4, "data relocation")
        disp = struct.unpack_from("<i", current, off)[0]
        require(link["start"] + off + 4 + disp == data["address"], "difference outside direct calls")
        require(start + off + 4 + struct.unpack_from("<i", target, off)[0] == int(r["target_va"], 16),
                "target data displacement")
        require(destinations.setdefault(r["target_va"], data) == data, "inconsistent probe data")
        if r["type"] == 2:
            require(current[off - 3:off - 1] == b"\x48\x8d" and "literal" in data, "literal instruction")
            shifts.add(disp - struct.unpack_from("<i", prior, off)[0])
        else:
            require(r["type"] == 41 and current[off - 2:off] == b"\xff\x15" and "symbol" in data,
                    "GOT instruction")
    # A moved literal block must retain the exact spacing of the stored keys and Time.
    require(len(shifts) == 1, "probe literal spacing")
    return refs


def replay(here, report, fresh, targets, links):
    """Reconstruct the exact stored report from stored bodies and today's target."""
    root = here.parents[2]
    pins = json.loads((root / "research/byte-windows.json").read_bytes())["evidence_sha256"]

    def pinned(name):
        path = here / name
        value = path.read_bytes()
        require(digest(value) == pins[str(path.relative_to(root))], "registry digest " + name)
        return value

    old = pinned("body.bin")
    records = pinned("records.json")
    historical = deepcopy(report)
    trace = []
    destinations = {}
    cursor = 0
    for window, target, link in zip(historical.get("windows", [historical]), targets, links, strict=True):
        fde = window["fde"]
        require(fde["end"] - fde["start"] == len(target) and window.get("body_offset", 0) == cursor,
                "FDE length or body offset")
        rows = window["relocations"]
        prior = old[cursor:cursor + len(target)]
        current = fresh[cursor:cursor + len(target)]
        cursor += len(target)
        require(digest(target) == window["target_body_sha256"], "target body digest")
        require(digest(current) == window["source_body_sha256"], "fresh body digest")
        now = compare(current, target, rows)
        before = compare(prior, target, rows)
        require(now == window["comparison"] and now["relocation_qualified"] and before["relocation_qualified"],
                "source to target comparison")

        # Direct calls use the existing symbol and monomorphization checks. Data
        # can move only with matching resolved references and a compiler witness.
        calls = [r for r in rows if r["type"] == 4]
        require(set(link["calls"]) == {r["offset"] for r in calls}, "direct call inventory")
        refs = checked_data(rows, link, current, prior, target, fde["start"], destinations) if "data" in link else []
        delta = compare(current, prior, calls + refs)
        require(delta["relocation_qualified"], "difference outside direct calls")
        for r in calls:
            off = r["offset"]
            require(r["width"] == 4 and r["addend"] == -4 and current[off - 1] == 0xe8, "direct rel32")
            require(link["start"] + off + 4 + struct.unpack_from("<i", current, off)[0]
                    == link["calls"][off]["address"], "probe displacement")
            # Both recorded borrowed windows refer to the same four probe
            # helpers. A second same-path monomorphization is not interchangeable.
            call = link["calls"][off]
            if refs or current[off:off + 4] != prior[off:off + 4]:
                require(call["size"] == PROBE_SIZES[r["target_va"]], "probe helper size")
            require(destinations.setdefault(r["target_va"], call) == call, "inconsistent probe callee")
            require(fde["start"] + off + 4 + struct.unpack_from("<i", target, off)[0]
                    == int(r["target_va"], 16), "target displacement")

        trace.append(dict(start=hex(fde["start"]), source_body_sha256=digest(current), comparison=now,
                          changed_source_bytes=delta["raw_difference_offsets"], linked=link))
        window["source_body_sha256"] = digest(prior)
        for key in ("raw_equal_bytes", "raw_difference_offsets"):
            window["comparison"][key] = before[key]
        require(window["comparison"] == before, "qualified comparison changed")
    for link in links:
        if "data" in link:
            require("object" in link, "missing post-LTO object")
            obj = link["object"]
            require(obj["comparison"]["relocation_qualified"], "object comparison")
    require(cursor == len(old) == len(fresh), "body inventory")
    require((json.dumps(historical, indent=2) + "\n").encode() == records, "historical records.json drift")
    print(json.dumps(dict(fresh_replay=trace)))
