"""Replay wrapper branches statically and compare the reconstructed CLI parser."""
import hashlib
import json
import re
import subprocess as sp
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, "tools")
import node_runtime_cli_validators_115 as elf
from freeze_snapshot_115 import relative_relocations, rip_target

packet = Path(__file__).resolve().parent
cid = packet.parents[1] / "RE-001-node115-cid-address-reader"
raw = sp.check_output([sys.executable, cid / "verify.py"])
assert raw == (cid / "static.json").read_bytes()
img = elf.load()
print(elf.SHA, "reader verification", hashlib.sha256(raw).hexdigest())
data = Path("artifacts/node/115/hl-node").read_bytes()
links = relative_relocations(data)
bounds = elf.extents(img)
records = json.loads((packet.parent / "records.json").read_bytes())
assert records["targetSHA256"] == elf.SHA
for option, name, site in [("validator", "addr_val", 0x5654942), ("signer", "addr_sig", 0x5654ab1)]:
    row, = (r for r in records["validators"] if r["argument"] == option)
    start = elf.FUNCS[name]
    for m in row["bindings"][0]["methods"]:
        assert links[int(m["slot"], 16)] == int(m["target"], 16)
    assert int(row["bindings"][0]["methods"][1]["target"], 16) == start
    slot = rip_target(data, site, b"\xff\x15", 6)
    assert links[slot] == 0x150d640
    print(row["command"], option, hex(start), hex(bounds[start]), hex(site),
          img.read(site, 17).hex(), hex(slot), hex(links[slot]))
    for error in (True, False):
        text = b"bad" if error else b"0"*40
        args = (img, name, text, len(text), error, b"stub", False)
        result, events, _, _ = elf.call_wrapper(*args)
        assert result[0] == ("err" if error else "ok")
        print("tag", int(error), result, events)
        if error:
            assert img.read(site+10, 1) == b"\x01"
            assert elf.call_wrapper(*args, patches={site+10: 0})[0][0] == "ok"
            print("detected tag mutation", hex(site+10))

# Success projection from the independently verified CID reader contract.
digits = "Ab"*20
cases = ["bad", digits, "0x000"+digits, "0X"+digits, "é"+digits[1:], "0x"*2+digits]
cases.extend(prefix + "0"*n for prefix in ("", "0x", "0X", "1") for n in range(85))
for i in range(40):
    for c in range(128):
        if c != 10:
            cases.append(digits[:i]+chr(c)+digits[i+1:])
inputs = "".join(s+"\n" for s in cases).encode()
expected = b"".join(b"1111\n" if re.fullmatch(r"(?:0x)?0*[0-9a-fA-F]{40}", s)
                    else b"0000\n" for s in cases)
print("input", hashlib.sha256(inputs).hexdigest(), "values", len(cases))
with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp) / "probe"
    lib = Path(sys.argv[1]) / "debug"
    sp.run(["rustc", "--edition=2024", packet/"probe.rs", "-L", lib/"deps",
            "--extern", f"hl_node={lib}/libhl_node.rlib", "-o", exe], check=True)
    actual = sp.check_output([exe], input=inputs)
    print(list(zip(cases[:6], actual.splitlines()[:6])))
    assert actual == expected
    print("accepted", actual.count(b"1"), "rejected", actual.count(b"0"),
          "mismatches 0", hashlib.sha256(actual).hexdigest())
