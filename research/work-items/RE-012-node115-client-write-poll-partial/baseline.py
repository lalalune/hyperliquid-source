"""Align the body registered for 0x5ab2e60 (chunk-write rebuilt.hex) with node #115 using check.py."""
import json
import pathlib

import check

HERE = pathlib.Path(__file__).resolve().parent
HEX = HERE.parent / "RE-012-node115-chunk-write/rebuilt.hex"
body = bytes.fromhex("".join(HEX.read_text().split()))[1418 : 1418 + 2968]
check.rebuilt = lambda target, parts: body
print(json.dumps(check.compare(None, "write"), sort_keys=True))
