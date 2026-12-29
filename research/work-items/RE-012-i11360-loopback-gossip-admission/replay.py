"""Check the #115 listener call sites and their exact operands before replaying offline tests."""
from hashlib import sha256
import importlib.util
import json
from pathlib import Path


HERE = Path(__file__).resolve().parent
ORIGINAL = HERE.parent / "RE-012-node115-gossip-rpc-dispatch"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def require(condition, text):
    if not condition:
        raise ValueError(text)


def main():
    require(sha256((HERE.parents[2] / "artifacts/node/115/hl-node").read_bytes()).hexdigest() == TARGET, "wrong node")
    spec = importlib.util.spec_from_file_location("listener115", ORIGINAL / "verify.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    image = m.load_image()
    old = json.loads((ORIGINAL / "records.json").read_text(encoding="utf-8"))
    require(old["target_sha256"] == TARGET, "wrong record")
    current = m.bindings(image)
    for k, value in current.items():
        require(value == old[k], k)
    fields = [
        (0x5a5e392, "be10000000ba02000000", "ordinary total and per address"),
        (0x5a5e3b6, "be02000000ba02000000", "reserved total and per address"),
        (0x5a6247b, "be3c000000", "block counter seconds"),
        (0x5a5e353, "be3c000000", "connection counter seconds"),
        (0x5a6000b, "ba01000000b9e8030000", "charge one against 1000"),
        (0x5a5de31, "b910270000", "charge rounds against 10000"),
        (0x5a5dcd7, "4983ff63", "largest end minus start"),
        (0x5a5dc16, "4181fc7f000001", "exact localhost"),
        (0x5a60f4d, "48c783400e0000e8030000", "request limit"),
    ]
    rejected = 0
    for site, opcode, name in fields:
        actual = m.read(image, site, len(opcode) // 2)
        require(actual.hex() == opcode, name)
        original = m.IMMEDIATES[site]
        try:
            m.IMMEDIATES[site] = (actual[:-1] + bytes([actual[-1] ^ 1])).hex()
            try:
                m.bindings(image)
            except ValueError as exc:
                require(str(exc) == f"immediate at {site:#x}", "unrelated failure")
                rejected += 1
            else:
                raise AssertionError("changed operand accepted")
        finally:
            m.IMMEDIATES[site] = original
        print(hex(site), opcode, name)
    callback = old["records"][0]
    raw = bytes.fromhex((ORIGINAL / "rebuilt.hex").read_text(encoding="utf-8"))
    target = m.read(image, m.ENTRY, callback["end"] - callback["start"])
    require(raw == target and sha256(raw).hexdigest() == callback["target_body_sha256"], "address exemption")
    controls = m.controls(image, raw, target)
    require(controls == old["rejected_controls"], "prior controls")
    print(len(current["edges"]), "bindings,", len(current["fdes"]), "FDEs,",
          rejected, "limit controls,", controls, "existing controls")


if __name__ == "__main__":
    main()
