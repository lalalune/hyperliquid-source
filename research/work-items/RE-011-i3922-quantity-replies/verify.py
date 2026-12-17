"""RE-011 #3922. Rebuild the three no-argument, fallible u64 callbacks."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
LOCK = HERE.parent / "RE-011-i3922-lock-scoped-rpc-handlers/records.json"
spec = importlib.util.spec_from_file_location("chain", HERE.parent / "RE-011-i3922-chain-id/verify.py")
chain = importlib.util.module_from_spec(spec)
spec.loader.exec_module(chain)
rpc, require = chain.rpc, chain.require

# Method, closure, callback VA and read symbol. The lock packet independently
# binds the method to a read body and its target hash.
SPECS = [
    ("eth_blockNumber", "6height28", 0x2d00810, "read_height17"),
    ("eth_gasPrice", "5price28", 0x2d011b0, "read_price17"),
    ("eth_bigBlockGasPrice", "8bigprice28", 0x2d016d0, "read_bigprice17"),
]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true", help="also the default")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    sources = {"rpc": [chain.PREV / "rpc.rs", HERE / "spec.rs"], "model": [HERE / "harness.rs"]}
    keys = [key for _, key, *_ in SPECS] + ["FnOnce40call_once"]
    funcs = chain.build(sources, keys)
    variants = chain.build(sources, keys, "borrowed")
    read, fdes, ptr, _ = rpc.target()
    routes = {r["method"]: r for r in json.loads(rpc.ROUTES.read_bytes())["routes"]}
    doc = json.loads(LOCK.read_bytes())
    require(doc["target_sha256"] == rpc.SHA, "lock packet target")
    handlers = {r["rpc_method"]: r for r in doc["records"]}
    records, bodies, forward, reverse = [], bytearray(), {}, {}
    for i, (method, key, start, reader) in enumerate(SPECS):
        route = routes[method]
        desc, literal = (int(route[k], 16) for k in ("descriptor", "literal"))
        once = ptr[desc+24]
        require(route["tag"] == 0 and ptr[desc+32] == ptr[desc+40] == start
                and once == int(route["once"], 16), "dispatch")
        handler = handlers[method]
        callee = handler["start"]
        size = fdes[callee]["end"] - callee
        require(chain.digest(read(callee, size)) == handler["target_body_sha256"], "handler")
        # RIP-relative method name in the read function, independent of the wrapper.
        require(read(callee+31, 3) == b"\x48\x8d\x05"
                and callee+38+struct.unpack("<i", read(callee+34, 4))[0] == literal
                and read(literal, len(method), ".rodata") == method.encode(), "handler method")
        name, = [n for n in funcs if key in n]
        alt, = [v for n, v in variants.items() if key in n]
        dest = {**chain.replies.FIXED, reader: callee, "MethodResponse8quantity": 0x22d6660,
                "drop_in_place$LT$rpc..Id": 0x2df9080}
        record = chain.verify_body(read, fdes, start, funcs[name], dest, forward, reverse)
        require(len(record["relocations"]) == 12, "callback edges")
        shim, = [n for n, (_, edges, _) in funcs.items() if any(s == name for *_, s in edges)]
        targets = {name: start, "drop_slow": 0x64e6eb8, "_Unwind_Resume": 0x63f0a50,
                   "panic_in_cleanup": 0x64df4c0}
        witness = chain.verify_body(read, fdes, once, funcs[shim], targets, forward, reverse)
        record.update(method=method, symbol=name, source_offset=len(bodies), descriptor=desc,
                      literal=literal, handler=callee, consuming_witness=witness)
        records.append(record)
        bodies.extend(funcs[name][0])
        print(method, hex(start), "read", hex(callee), "raw", record["comparison"]["raw_equal_bytes"],
              "LSDA", len(funcs[name][2]), "FnOnce witness", hex(once))
        other = handlers[SPECS[i-1][0]]["start"]
        chain.controls(read, fdes, start, funcs[name], dest, alt, {**dest, reader: other})
    chain.save(HERE, sources, records, bodies, args.write, [LOCK, Path(__file__).resolve()])


if __name__ == "__main__":
    main()
