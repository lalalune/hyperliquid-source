"""Review the #11390 std/Compiler Builtins leads against a frozen generated catalogue."""
import bisect
from collections import Counter
import csv
import gzip
import json
import mmap
from pathlib import Path
import struct
import sys

from replay import SHA, sha, ELFFile, Cs, CS_ARCH_X86, CS_MODE_64

FROZEN = "6f9bde5c78524c3cd3b364d36f8a5bc11c31fc299b3ee4524912f233b2f6b4db"
LIBS = {"rust-std", "compiler-builtins"}
LEADS = {0x5613a70, 0x56141f0, 0x63f09d0, 0x63f09f0, 0x54a9c70, 0x2950340}
# Independent observations for the nearest-start set. They do not confer ownership.
REASON = {
    0x14c4020: "Allocation and 0x156ea10 calls, outer owner unresolved",
    0x153fe90: "core pattern location plus 0x150bd10, enclosing string operation unresolved",
    0x154d270: "Five-byte tail jump to 0x154f000 HTTP idle tuple drop, wrapper type open",
    0x155f8d0: "run-client and --api-url references suggest node-runtime CLI",
    0x155fa10: "Transfers 48 bytes to 0x15d6fd0 with stack state byte at +0x3c8, future identity open",
    0x1584bf0: "DuplicateAppenderName and InvalidLoggerName suggest log4rs error formatting",
    0x161b4d0: "Two bs58 decode locations, vendored candidate",
    0x2343d20: "Spot metadata location and 0x238fbd0, foundation/assets caller",
    0x2427cf0: "Allocator and unwind references only among direct named anchors, type open",
    0x29afef0: "OnceCell and hex encoder 0x2a31790, formatted type open",
    0x2a8d340: "Hash multiply/rotate and indexmap insert_full 0x26edfe0, #11389",
    0x2c81080: "L1 notional quantity location, overflow and address hash, outer owner open",
    0x2dd4310: "L1Map call 0x24c9aa0 and unresolved 0x57bbfd0, outer owner open",
    0x2dd4530: "L1 size arithmetic and tick divisor with order-book helper, domain caller",
    0x38da9e0: "L1 wei arithmetic and map lookup, domain caller",
    0x38daf80: "0x4221a90 delegated wei and 0x45584b0 lookup, staking candidate",
    0x3ced0f0: "0x3d08df0 action error drop and 0x4554cb0 lookup, dispatch candidate",
    0x3ee7120: "revm-context-interface location and L1Map call, EVM adapter candidate",
    0x4528e00: "L1Map insert and decimal parser, first-party collection candidate",
    0x45294a0: "reserve deployments remaining and main dex references, DEX candidate",
    0x45295b0: "Partial Borrow Liquidation and Short references, risk/exchange candidate",
    0x46dc450: "Address hashing and IndexMapCore get_index_of, #11389",
    0x4752e40: "Native lazy TLS initialization, 56-byte state payload and map cleanup. See README.",
    0x561f860: "BTree map and enumerate locations with clone helper, concrete caller type open",
    0x59404e0: "Book formatting bytes and L1Map helper, orderbook candidate",
    0x5a33760: "Books, clearinghouses and size locations with orderbook helper, mixed domain caller",
    0x5a34440: "Tokio locations and node_slow reference, abci candidate",
    0x5b550b0: "Memory helper and no direct named first-party anchor, owner open",
    **{a: "Hash table capacity overflow, hashbrown raw location and lock helpers, #11389"
       for a in (0x1557260, 0x1557920, 0x1558b60, 0x15597c0, 0x155a430)},
}


def windows(catalogue):
    with open(catalogue, "rb") as f:
        data = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        assert sha(data) == FROZEN
        key = b'"windows":['
        start = data.find(key) + len(key)
        end = data.find(b'],"components":', start)
        while start < end:
            stop = data.find(b'},{', start, end)
            stop = end-1 if stop < 0 else stop
            row = json.loads(data[start:stop+1])
            if row["target"] == "node115":
                yield row
            start = stop+2


def main():
    if not __debug__ or len(sys.argv) != 3:
        raise SystemExit("usage: python3 inventory.py FROZEN_BYTE_COVERAGE_JSON OUTPUT")
    with open("artifacts/node/115/hl-node", "rb") as f:
        elf = ELFFile(f)
        node = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        assert sha(node) == SHA
        seg = [(s["p_vaddr"], s["p_vaddr"]+s["p_filesz"], s["p_vaddr"]-s["p_offset"])
               for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
        rel = {k: v for k, t, v in struct.iter_unpack(
            "<QQq", elf.get_section_by_name(".rela.dyn").data()) if t == 8}

    def read(a, n):
        off = a-next(o for l, h, o in seg if l <= a and a+n <= h)
        return node[off:off+n]

    def location(k):
        if not 0x430400 <= rel.get(k, 0) < 0xb9ea40:
            return
        n, line, col = struct.unpack("<QII", read(k+8, 16))
        if 0 < n <= 256:
            text = read(rel[k], n)
            if text.endswith(b".rs"):
                return f"{text.decode().split('code_Mainnet/')[-1]}:{line}:{col}"

    with gzip.open("research/work-items/RE-001-node115-function-owners/owners.tsv.gz", "rt") as f:
        owners = {int(r["start_va"], 16): (r["owner"], r["rule"]) for r in csv.DictReader(f, delimiter="\t")}
    with open("research/work-items/RE-001-node115-rust-std-lead-routing/routes.tsv") as f:
        routes = {int(r["start"], 16): r["route"] for r in csv.DictReader(f, delimiter="\t")}
    registry = {}
    totals = {d: Counter() for d in LIBS}
    highlights = {}
    for w in windows(sys.argv[1]):
        a, end, dep = w["start"], w["end"], w.get("dependency")
        registry[a] = (end, dep, w["id"])
        if dep in LIBS or a in LEADS:
            assert sha(read(a, end-a)) == w["target_body_sha256"]
            if dep in LIBS:
                totals[dep].update(windows=1, qualified=int(w["relocation_qualified"]),
                                   size=end-a, equal=w["raw_equal_bytes"])
            if a in LEADS or not w["relocation_qualified"]:
                highlights[hex(a)] = [w["id"], dep, w["component"], end-a,
                                      w["raw_equal_bytes"], w["relocation_qualified"]]
    starts = sorted(registry)
    print("Linux x86-64 #115", SHA)
    print("catalogue", FROZEN, "aligned starts", len(starts))
    print("registry", json.dumps(totals, sort_keys=True))
    print("named examples and partials", json.dumps(highlights, sort_keys=True))
    asm = Cs(CS_ARCH_X86, CS_MODE_64)
    groups = Counter()
    found = set()
    with open(sys.argv[2], "w") as log:
        writer = csv.writer(log, delimiter="\t", lineterminator="\n")
        writer.writerow(["VA", "bytes", "body_sha256", "prior_owner", "owner_rule", "prior_route",
                         "nearest_std_or_builtins_window", "locations", "direct_targets", "reason"])
        for r in csv.DictReader(open("work/index/node-115-fde.tsv"), delimiter="\t"):
            a, end = int(r["start_va"], 16), int(r["end_va"], 16)
            i = bisect.bisect_left(starts, a)
            near = starts[max(0, i-1):i+1]
            if any(s < end and registry[s][0] > a for s in near):
                continue
            nearest = min(near, key=lambda s: abs(a-s))
            owner, rule = owners[a]
            nn = registry[nearest][1] in LIBS
            lead = owner in ("sysroot:std", "sysroot:compiler_builtins")
            if not (nn or lead or a in LEADS):
                continue
            if nn:
                found.add(a)
            route = routes.get(a, "")
            groups["rows"] += 1
            groups["bytes"] += end-a
            groups["nearest"] += int(nn)
            groups["owner_leads"] += int(lead)
            groups["both"] += int(nn and lead)
            groups["prior_routes"] += int(bool(route))
            body = read(a, end-a)
            sites, calls = set(), set()
            for va, size, op, args in asm.disasm_lite(body, a):
                if op in ("call", "jmp") and args.startswith("0x"):
                    dest = int(args, 16)
                    if not a <= dest < end:
                        calls.add(hex(dest))
                if "[rip " in args:
                    k = va+size+int(args.split("[rip ")[1].split("]")[0].replace(" ", ""), 0)
                    site = location(k)
                    if site:
                        sites.add(site)
                    if op in ("call", "jmp"):
                        calls.add(hex(k)+"->"+hex(rel.get(k, 0)))
            assert va+size == end, hex(a)
            reason = REASON.get(a, {
                0x1500e50: "Calls startup shlex join 0x15b0450 and command output 0x1536720 with inline Once, node-runtime candidate",
                0x54a9c70: "exchange begin_block locations alongside inline std, alloc and vendor code",
                0x2950340: "Two DbAccount Entry calls and state writes, REVM commit_account candidate",
            }.get(a, ("Only a standard file Location, enclosing type unproven" if rule == "library-location"
                      else "Caller proximity only, no candidate type identified") +
                      (". Previous route " + route if route else "")))
            writer.writerow([hex(a), end-a, sha(body), owner, rule, route,
                             registry[nearest][2] if nn else "", ",".join(sorted(sites)),
                             ",".join(sorted(calls)), reason])
    print("review set", json.dumps(groups, sort_keys=True))
    print("nearest observations outside set", [hex(a) for a in sorted(REASON.keys()-found)])
    assert found <= REASON.keys()


if __name__ == "__main__":
    main()
