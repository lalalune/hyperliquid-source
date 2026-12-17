"""RE-011 #3922. Rebuild the eth_feeHistory handler destructor."""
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


def check_child(read, fdes):
    """The nested future also releases an optional vector in its initial state."""
    child = 0x29eaf30
    require(fdes[child]["end"] >= 0x29eaff1, "child extent")
    for va, expected in [
        (0x29eaf3b, "0fb687a0020000 85c0 747a 83f803"),
        (0x29eafc0, "488b7310 4889f0 48f7d8 0f8008010000 0f8302010000"),
        (0x29eafd6, "488b7b18 48c1e603 31d2"),
        (0x29eafeb, "ff25"),
    ]:
        anchor = bytes.fromhex(expected)
        require(read(va, len(anchor)) == anchor, "child ownership path")
    delta, = struct.unpack("<i", read(0x29eafed, 4))
    require(0x29eaff1 + delta == 0x64df4a0, "child allocator")
    return child


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true", help="also the default")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    sources = {"model": [HERE / "harness.rs"]}
    keys = ("drop_in_place$LT$model..Server..fees..",)
    (name, built), = chain.build(sources, keys).items()
    alt, = chain.build(sources, keys, "narrow").values()
    read, fdes, ptr, routes = rpc.target()
    method = "eth_feeHistory"
    route = rpc.trace(read, fdes, ptr, routes[method], 0x2d0c7cb)
    start = route["drop"]
    require((start, route["handler"], route["size"], route["align"]) ==
            (0x29ead00, 0x2a1fd20, 760, 8), "handler table mismatch")
    require(read(0x2d0c79a, 5) == bytes.fromhex("bff8020000")
            and read(0x2d0c7b9, 5) == bytes.fromhex("baf8020000")
            and read(0x2d0c7e4, 3) == bytes.fromhex("ff5018"), "allocation, copy or poll")
    dest = {"model..History": check_child(read, fdes), "_rjem_sdallocx": 0x64df4a0,
            "_Unwind_Resume": 0x63f0a50}
    record = chain.verify_body(read, fdes, start, built, dest, {}, {})
    require(len(record["relocations"]) == 3, "missing reference")
    record.update(method=method, symbol=name, source_offset=0, route=route)
    print(method, hex(start), "LSDA", len(built[2]), route)
    chain.controls(read, fdes, start, built, dest, alt, {**dest, "model..History": 0x29e8830})
    chain.save(HERE, sources, [record], built[0], args.write, [Path(__file__).resolve()])


if __name__ == "__main__":
    main()
