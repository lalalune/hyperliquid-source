"""RE-011 #3922. Rebuild the decimal network ID callback."""
import argparse
import importlib.util
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
PREV = HERE.parent / "RE-011-i3922-chain-id/verify.py"
spec = importlib.util.spec_from_file_location("chain", PREV)
chain = importlib.util.module_from_spec(spec)
spec.loader.exec_module(chain)
rpc, require = chain.rpc, chain.require


def dispatch(read, ptr):
    def follow(site, opcode):
        end = site + len(opcode) + 4
        require(read(site, len(opcode)) == opcode, "wrong instruction")
        return end + struct.unpack("<i", read(end-4, 4))[0]

    literal = follow(0x2e377fe, b"\x48\x8d\x15")
    require(read(literal, 11, ".rodata") == b"net_version" and
            read(0x2e37810, 5) == bytes.fromhex("b90b000000"), "name or length")
    require(follow(0x2e37815, b"\xe8") == 0x2cff400, "registration")
    desc = follow(0x2cff468, b"\x48\x8d\x05")
    require(ptr[desc+32] == ptr[desc+40] == 0x2cffb40 and ptr[desc+24] == 0x2dd5170,
            "descriptor")
    require(ptr[0x64e2200] == 0x46f3eb0 and ptr[0x64e1ef8] == 0x167fea0, "accessors")
    return dict(literal=literal, descriptor=desc, selector=ptr[0x64e2200], formatter=ptr[0x64e1ef8])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true", help="also the default")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    sources = {"rpc": [chain.PREV / "rpc.rs", HERE / "spec.rs"], "model": [HERE / "harness.rs"]}
    keys = ("netid28", "FnOnce40call_once")
    funcs = chain.build(sources, keys)
    name, = [n for n in funcs if keys[0] in n]
    alt, = [v for n, v in chain.build(sources, keys, "short_buffer").items() if keys[0] in n]
    read, fdes, ptr, _ = rpc.target()
    route = dispatch(read, ptr)
    start, once = ptr[route["descriptor"]+40], ptr[route["descriptor"]+24]
    dest = {**chain.replies.FIXED, "rpc7network": 0x64e2200, "rpc7decimal": 0x64e1ef8,
            "12handle_error": 0x64df498, "_rjem_malloc": 0x64df480, "memcpy": 0x64df508,
            "MethodResponse8response": 0x22d16f0, "drop_in_place$LT$rpc..Id": 0x2df9080}
    forward, reverse = {}, {}
    record = chain.verify_body(read, fdes, start, funcs[name], dest, forward, reverse)
    require(len(record["relocations"]) == 16, "callback edges")
    shim, = [n for n, (_, edges, _) in funcs.items() if any(s == name for *_, s in edges)]
    targets = {name: start, "drop_slow": 0x64e6ea8, "_Unwind_Resume": 0x63f0a50,
               "panic_in_cleanup": 0x64df4c0}
    witness = chain.verify_body(read, fdes, once, funcs[shim], targets, forward, reverse)
    record.update(method="net_version", symbol=name, source_offset=0, route=route,
                  consuming_witness=witness)
    print("net_version", hex(start), "LSDA", len(funcs[name][2]), "FnOnce witness", hex(once))
    chain.controls(read, fdes, start, funcs[name], dest, alt, {**dest, "MethodResponse8response": 0x22d6660})
    chain.save(HERE, sources, [record], funcs[name][0], args.write, [Path(__file__).resolve()])


if __name__ == "__main__":
    main()
