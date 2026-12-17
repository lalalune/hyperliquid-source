"""#115 SendMultiSig field names, static UTF-8 and growth probes."""
import struct
import sys
from entries import ACT, HERE, OUT, RDI, RDX, RSI, SHA, curve, model, require, signing

KEY = 0x41c5490


def cases():
    yield from ("multi_sig_action_hash", "nonce", "", "_", "__", "a__bc_def_", "_x", "a_1b",
                "a_Bc", "a_é_b", "x_ßb_€_🚀", "a_B__c_d__", "x-abc", "é_Ω", "___end___")
    for width in (1, 2, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129):
        for suffix in ("", "_x", "_é", "_€", "_🚀"):
            yield "q"*width + suffix


def trace(oracle, text):
    raw = text.encode()

    def run(cpu, mem):
        mem.put_bytes(ACT, raw)
        mem.put_bytes(OUT, b"\xcc"*32)
        ret = cpu.run(KEY, {RDI: OUT, RSI: ACT, RDX: len(raw)})
        cap, ptr, length = struct.unpack("<3Q", mem.bytes_at(OUT, 24))
        require(ret == OUT and mem.bytes_at(OUT+24, 8) == b"\xcc"*8, "result extent")
        require(length <= cap and (cap or ptr == 1), "String layout")
        require(not raw or mem.bytes_at(ACT, len(raw)) == raw, "borrowed input")
        result = mem.bytes_at(ptr, length).decode() if length else ""
        return text, result, cap

    return oracle.evaluate(run)


def main():
    image = model.load_image(expected=SHA)
    require(image.exact_fde(KEY) == (KEY, 0x41c57e4), "name FDE")
    oracle = signing.Oracle(image)
    rows = [trace(oracle, s) for s in cases()]
    require(len(rows) == len(set(rows)) == 100, "fixture inventory")
    output = signing.table("input output capacity", rows)
    path = HERE/"names.tsv"
    if sys.argv[1:] == ["--write"]:
        path.write_text(output)
    require(output == path.read_text(), "stale field names")
    print(HERE.name, SHA, hex(KEY), len(rows), "field names", curve.sha(output.encode()))


if __name__ == "__main__":
    main()
