"""Recompute the conditional Bytes callback sets directly from the node #115 ELF."""
from pathlib import Path
from copy import deepcopy
import argparse
import gzip
import json
import sys

import capstone
import elftools
from census import (EMPTY, MUT, ODD, SHARED, STATIC, TARGET, clone_prefix, dispatch, methods,
                    reject_others, require, runs, sha, universe)
from proof import read_binary
import atomic
import compiler
import sites
import tables

HERE = Path(__file__).resolve().parent


def controls(b, rows, local, variants, statics, calls):
    rejected = []

    def deny(name, fn, reason):
        try:
            fn()
        except ValueError as e:
            require(str(e) == reason, f"wrong rejection for {name}: {e}")
            rejected.append(name)
        else:
            raise ValueError("unrejected change: " + name)

    data = {8*k:k for k in range(6)}
    require(list(runs(data)) == [0, 8] and not runs({k:v for k, v in data.items() if k != 16}),
            "overlapping run and missing word")
    # A callback that actually fills the result must never be rejected as a scalar stub.
    for addr in (STATIC, MUT, SHARED, ODD):
        require(clone_prefix(b.decode(local[addr][0])) is None, "genuine clone excluded")
    rust = list(b.decoder.disasm(bytes.fromhex(compiler.CLONE), 0))
    require(clone_prefix(rust) is None, "owned clone excluded")
    # A new fifth kind of receiver must force revision, not disappear into the 199 negatives.
    for table in (0x63f4e78, 0x6406188, 0x6495398):
        changed = dict(local)
        changed[table] = local[STATIC]
        deny("recognized clone replaces rejected entry " + hex(table),
             lambda: reject_others(b, changed, variants, statics), "unexplained clone")
    for addr, field, value, why in ((ODD, "clone_returns", ODD, "normal return or fallback"),
                                    (MUT, "clone_returns", SHARED, "normal return or fallback"),
                                    (EMPTY, "clone_returns", STATIC, "normal clone transition")):
        altered = deepcopy(rows)
        altered[addr][field] = value
        deny("wrong transition " + hex(addr), lambda: tables.domains(altered), why)
    for n in (0, 4):
        altered = deepcopy(rows)
        altered[SHARED]["methods"][n] = altered[STATIC]["methods"][n]
        deny("duplicated slot " + str(n), lambda: tables.domains(altered), "distinct per-table callback")
    for method, (site, x, proof, rebuilt, instruction) in calls.items():
        deny(method + " promoted", lambda: sites.verify_site(dict(site, kind="fixed"), x, proof,
                                                            rebuilt, instruction),
             "do not promote a conditional call")
        deny(method + " different receiver", lambda: sites.verify_site(site, x, proof,
                                                                      dict(rebuilt, evidence={}), instruction),
             "receiver proof")
        deny(method + " changed operand", lambda: sites.verify_site(site, dict(x, operand="rax"),
                                                                    proof, rebuilt, instruction),
             "decoded method")
    return rejected


def encode(x):
    return (json.dumps(x, sort_keys=True, indent=2) + "\n").encode()


def collect():
    print("Linux x86-64 node #115", TARGET)
    print("Python", sys.version.split()[0], "Capstone", capstone.__version__, "pyelftools", elftools.__version__)
    b = read_binary()
    local, variants, summary, raw = universe(b)
    print("five-pointer runs", summary["windows"], "local", len(local),
          "not fully indexed", len(summary["partially_indexed"]))
    limits = [int(x, 16) for x in summary["data_rel_ro"]]
    statics, rows, methods_report = tables.mapped(b, local, variants, limits)
    methods_report["promotion_stores"] = tables.promotion_values(b)
    methods_report["sets"] = tables.domains(rows)
    excluded = reject_others(b, local, variants, statics)
    print("incompatible", excluded["totals"])
    independent = atomic.scan(b, local)
    print("independent lock screen", independent["distinct_entries"], independent["first_lock"])
    calls, examples = sites.audit(b)
    print("open calls", len(calls.splitlines()) - 1, "conditional callbacks",
          {key: len(values) for key, values in methods_report["sets"].items()})
    rejected = controls(b, rows, local, variants, statics, examples)
    print("PASS", len(rejected), "negative controls")
    return {"windows.tsv.gz": raw, "census.json": encode(dict(target_sha256=TARGET, scope=summary,
                                                              exclusions=excluded, controls=rejected)),
            "atomic.json": encode(independent), "methods.json": encode(methods_report), "calls.tsv": calls}


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--export", type=Path)
    args = parser.parse_args()
    for name, payload in collect().items():
        if args.export:
            args.export.mkdir(exist_ok=True)
            out = args.export / name
            require(not out.exists(), "refuse to overwrite export")
            out.write_bytes(gzip.compress(payload, mtime=0) if name.endswith(".gz") else payload)
        else:
            raw = (HERE / name).read_bytes()
            require((gzip.decompress(raw) if name.endswith(".gz") else raw) == payload, "changed " + name)
        print(name, len(payload), sha(payload))


if __name__ == "__main__":
    main()
