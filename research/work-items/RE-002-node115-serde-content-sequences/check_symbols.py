"""Replay the observed metadata delta and reject drift beyond legacy hash renaming."""
import json
from pathlib import Path

from rebuild import digest, require, verify_report

# The only differences in the two fresh Linux x86-64 rustc 1.95.0 layouts.
SUFFIXES = {
    "0dd66867afa395eb": "95e972e7cca481a9",
    "1f54007cd640bfaf": "71b4c6c5df419c7d",
    "280be7ddcef505fe": "ee4a50481a1747e8",
    "2afda79f205ebe08": "4f05be157992cd53",
    "661171e26bf1c870": "b8e122e24590e0b4",
    "79c4f9d652eaeaea": "10334705720cfe48",
    "bcaed93d96fddc6b": "fb8c7dc36f865817",
    "c79adb2bda6242ea": "69f33f4d3c2cc2c7",
    "cf366b4237192a19": "8501ed131c404d81",
    "d7640e73d6829ea9": "9fcc735f42151a68",
}


def main():
    original = Path(__file__).with_name("comparison.json").read_bytes()
    require(digest(original) == "2c0e030a8948bced119da552a02e60cde0cc9dbe9d63db9e85bfc4827bcf1cbe", "archive")
    replay = original
    for a, b in SUFFIXES.items():
        replay = replay.replace(f"17h{a}E".encode(), f"17h{b}E".encode())
    require(digest(replay) == "19c5642db528806343a6f8aed27af9bf22369fea74afc1722446d27b17c6f21d", "replay")
    verify_report(original, original)
    verify_report(original, replay)

    def reject(case, change):
        fresh = json.loads(replay)
        change(fresh["records"], fresh["withheld"])
        try:
            verify_report(original, (json.dumps(fresh, indent=2) + "\n").encode())
        except ValueError as exc:
            print("Rejected", case, str(exc))
        else:
            raise ValueError("accepted " + case)

    def collision(rows, held):
        held[0]["probes"]["u2"]["symbol"] = held[1]["probes"]["u2"]["symbol"]

    def split(rows, held):
        probe = rows[1]["probes"]["u2"]
        probe["symbol"] = probe["symbol"][:-17] + "0123456789abcdefE"

    def stem(rows, held):
        probe = rows[0]["probes"]["u16"]
        probe["symbol"] = probe["symbol"].replace("visit_seq", "visit_map")

    def template(rows, held):
        probe = rows[0]["probes"]["u2"]
        probe["symbol"] = probe["symbol"].replace("TaggedContentVisitor", "ContentVisitor")

    def helper(rows, held):
        rows[0]["probes"]["u2"]["edges"][0]["destination"] += 1

    def invalid(rows, held):
        held[1]["probes"]["u16"]["symbol"] += ".llvm.1"

    def mask(rows, held):
        rows[1]["relocations"][0]["offset"] += 1

    for case in (collision, split, stem, template, helper, invalid, mask):
        reject(case.__name__, case)


if __name__ == "__main__":
    main()
