#!/usr/bin/env python3
"""Export the raw llvm-objdump windows cited by this packet (independent of Capstone).

    python3 research/work-items/RE-012-node115-vault-summaries-response/export_disassembly.py
"""
import hashlib
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = ROOT / "artifacts" / "node" / "115" / "hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# Half-open linked-VA windows, grouped by owning FDE.
WINDOWS = [
    ("serde tag matcher: length 14 compare and field index", 0x2744700, 0x274472B),
    ("serde tag matcher: index 14 return", 0x2744B4F, 0x2744B58),
    ("NodeInfoRequest tag deserializer prologue and table jump", 0x273EBC0, 0x273EC56),
    ("NodeInfoRequest tag deserializer arm 14", 0x273EE22, 0x273EE34),
    ("VaultSummaries content: map-path discriminant and payload stores", 0x1FBC8B4, 0x1FBC8F5),
    ("VaultSummaries content: sequence-path discriminant and payload stores", 0x1FBC9F9, 0x1FBCA32),
    ("Visitor::expecting for the struct variant", 0x2773310, 0x2773329),
    ("request future poll: state table and niche decode", 0x29738E0, 0x297390E),
    ("request future poll: variant table jump", 0x297396D, 0x2973998),
    ("request future poll: vaultSummaries arm, pending and ready paths", 0x2975B46, 0x2975C73),
    ("request future poll: panic Location site (line 198)", 0x297635A, 0x297636D),
    ("request future poll: panic Location site (line 156)", 0x2976B43, 0x2976B5D),
    ("HTTP handler: box, poll and convert", 0x2E401C3, 0x2E4022B),
    ("HTTP handler: result conversion call", 0x2E404BB, 0x2E404D9),
    ("request future drop_in_place", 0x29EBCA0, 0x29EBD83),
    ("vault-summary future drop_in_place", 0x29E9E00, 0x29E9EB1),
    ("response dispatch prologue", 0x2F00C30, 0x2F00C62),
    ("response dispatch tag 17 arm", 0x2F01059, 0x2F01075),
    ("JSON response builder", 0x2EF7330, 0x2EF76DB),
    ("record sequence writer", 0x2EB9880, 0x2EB999D),
    ("record writer", 0x2ED7B10, 0x2ED7CD6),
    ("name: string field writer", 0x2EBC990, 0x2EBCA92),
    ("vaultAddress/leader: address field writer", 0x2EC45D0, 0x2EC46B1),
    ("hex adapter", 0x2EDE1B0, 0x2EDE2B4),
    ("impl-serde to_hex_raw", 0x2EABB50, 0x2EABC6F),
    ("tvl: float field writer", 0x2EBFD30, 0x2EBFDEF),
    ("tvl: float value writer", 0x2EDF980, 0x2EDFA63),
    ("tvl: float text normalizer", 0x44A61D0, 0x44A6312),
    ("isClosed: bool field writer", 0x2EBC090, 0x2EBC1A0),
    ("relationship: Compound check and key", 0x2ED9040, 0x2ED9077),
    ("relationship: field writer", 0x2EC0590, 0x2EC064F),
    ("relationship: enum writer", 0x2ED8C30, 0x2ED8E75),
    ("relationship: tag field writer", 0x2EBD0A0, 0x2EBD1A2),
    ("relationship: data field writer", 0x2EC9560, 0x2EC961F),
    ("relationship: parent payload writer", 0x2ED8660, 0x2ED8736),
    ("relationship: childAddresses B-tree walk", 0x2EC1B70, 0x2EC2189),
    ("createTimeMillis: u64 field writer", 0x2EBF720, 0x2EBF7D1),
    ("createTimeMillis: unsigned decimal writer", 0x2EAC1F0, 0x2EAC3A2),
    ("record vector drop", 0x2F03CA0, 0x2F03D7B),
]


def main():
    digest = hashlib.sha256(TARGET.read_bytes()).hexdigest()
    if digest != SHA256:
        raise SystemExit("unexpected target digest " + digest)
    version = subprocess.run(["llvm-objdump", "--version"], check=True, capture_output=True,
                             text=True).stdout.splitlines()
    lines = ["# target sha256 %s" % SHA256,
             "# tool: %s" % " ".join(v.strip() for v in version[:2] if v.strip()),
             "# command: llvm-objdump -d -M intel --start-address=S --stop-address=E <target>"]
    for title, start, end in WINDOWS:
        out = subprocess.run(["llvm-objdump", "-d", "-M", "intel", "--start-address=%#x" % start,
                              "--stop-address=%#x" % end, str(TARGET)],
                             check=True, capture_output=True, text=True).stdout.splitlines()
        body = [l for l in out if l[:1] == " " and ":" in l]
        lines.append("")
        lines.append("## %s [%#x, %#x)" % (title, start, end))
        lines.extend(body)
    (HERE / "disassembly.llvm.txt").write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
