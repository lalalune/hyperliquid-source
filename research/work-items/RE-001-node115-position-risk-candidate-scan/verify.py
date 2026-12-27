#!/usr/bin/env python3
"""Verify a bounded static packet against the original pinned node #115 ELF.

No native code is executed. Corruption controls exercise semantic checks with
in-memory overlays after the original target digest has been authenticated.
"""
import argparse
import hashlib
import importlib.util
import json
import struct
from pathlib import Path

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PIN = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def require(condition, label):
    if not condition:
        raise ValueError(label)


class Overlay:
    def __init__(self, image, address, replacement):
        self.image, self.address, self.replacement = image, address, replacement
        self.sections = image.sections

    def get(self, address, size):
        result = bytearray(self.image.get(address, size))
        for i, value in enumerate(self.replacement):
            relative = self.address + i - address
            if 0 <= relative < size:
                result[relative] = value
        return bytes(result)


def check_facts(image, relocations, packet, decoder):
    for fact in packet["facts"]:
        address = int(fact["address"], 16)
        kind = fact["kind"]
        if kind == "bytes":
            expected = bytes.fromhex(fact["hex"])
            require(image.get(address, len(expected)) == expected, fact["label"])
            continue
        if kind == "relative_word":
            displacement = struct.unpack("<i", image.get(address, 4))[0]
            require(int(fact["base"], 16) + displacement == int(fact["target"], 16), fact["label"])
            continue
        if kind == "import":
            observed = relocations.get(address)
            require(observed is not None and observed[0] & 0xffffffff == 6, fact["label"])
            sections = {s["name"]: s for s in image.sections}
            symbol_address = sections[".dynsym"]["address"] + (observed[0] >> 32) * 24
            name_offset = struct.unpack("<I", image.get(symbol_address, 4))[0]
            expected = fact["name"].encode("ascii") + b"\0"
            require(image.get(sections[".dynstr"]["address"] + name_offset, len(expected)) == expected, fact["label"])
            continue
        if kind == "literal":
            require(image.get(address, len(fact["ascii"])) == fact["ascii"].encode("ascii"), fact["label"])
            continue
        if kind == "relocation":
            observed = relocations.get(address)
            require(observed is not None and observed[0] == 8 and observed[1] == int(fact["target"], 16), fact["label"])
            continue
        rows = list(decoder.disasm(image.get(address, 15), address, count=1))
        require(len(rows) == 1, fact["label"])
        row = rows[0]
        if kind == "instruction":
            require((row.mnemonic, row.op_str) == (fact["mnemonic"], fact["operands"]), fact["label"])
        elif kind == "direct":
            require(row.mnemonic == fact["mnemonic"] and len(row.operands) == 1 and row.operands[0].type == X86_OP_IMM and row.operands[0].imm == int(fact["target"], 16), fact["label"])
        elif kind == "rip":
            operands = [o for o in row.operands if o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP]
            require(row.mnemonic == fact["mnemonic"] and len(operands) == 1 and row.address + row.size + operands[0].mem.disp == int(fact["target"], 16), fact["label"])
            if "register" in fact:
                require(row.reg_name(row.operands[0].reg) == fact["register"], fact["label"])
        else:
            raise ValueError("unknown fact kind")


EXPECTED_README_MD_EXACT = ['# Position response risk-candidate scan', '', 'Target Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`; base `a8616af9432b8d8517b2af677880e117b7c28ef3`. This is partial HL115-099 / RE-001 research; the captured target was never executed or emulated.', '', 'The position-response producer calls `0x2f063f0` and stores its presence word and binary64 result together at response `+0x10/+0x18`. Within that helper, the selected normal continuation scans an owned array of 32-byte records in order and returns the first candidate satisfying its numerical and row bounds. This contribution reconstructs that scan after the preceding lookups and helper outputs are resolved. It does not assign a public economic name or units to the result.', '', '## Prior work and boundary', '', "`RE-001-node115-position-response-entry-quotient` already owns the earlier position quotient and decimal conversion in producer `0x2c7fd80`. [#3261](https://github.com/lalalune/hyperliquid-source/pull/3261) and [#2834](https://github.com/lalalune/hyperliquid-source/pull/2834) own neighboring margin range and row work. Their findings are dependencies, not new claims here. The new scope is the actual caller-to-helper-to-response handoff and the helper's ordered candidate scan, conditional on its earlier 0x2ee49a0 row construction, 0x38b54b0, 0x4716be0 and 0x3beb700 returning normally.", '', 'At `0x2c80135` the producer calls the helper when its selected flag is nonzero, then saves RAX and XMM0; `0x2c803fd..0x2c8040d` copy those to the final response. The flag-zero path supplies a zero presence word and does not call the helper. This packet does not determine all response variants, actual snapshot identity, or the upstream construction and ownership of every row.', '', '## Selected scan', '', "The helper first obtains a 32-byte-row array via `0x2ee49a0`; after its other calls, their signed results form a base by checked additions. The scan starts only when that setup and intervening operations return normally. Write `q` for the signed value originally read from the helper's first argument `+0x10`, `h` for incoming R9, and `base` for the already-combined signed helper result at stack `+0x20`. The exponent byte is resolved through the selected asset row at `+0x1d`. For `q != 0`, `n = f64(unsigned_abs(q)) / powers[exponent]`; for `q == 0`, the native selected path supplies `0.0`. This source limits nonzero-q exponents to 0..21, whose literal power table bytes are bound; it stops outside that documented input domain. `direction` is +1.0 if q is positive and −1.0 otherwise.", '', 'Each row is addressed in 32-byte strides. A qword tag 2 stops scanning. Other tags supply a u64 upper word at `+8`, a pointer at `+0x10` to a record whose signed word `+0x10` and byte `+0x18` are used below, and a u64 lower word at `+0x18`. A negative pointed-to signed word reaches a separate native exceptional path; the source reports a stop. With `v` as that nonnegative signed word and `d` as the byte, the selected arithmetic is:', '', '1. `numerator = f64(saturating_sub(saturating_add(base, v), h)) / 1_000_000`.', '2. `candidate = numerator / ((1 / (2*d) - direction) * n)`.', '3. Skip unless the ordered comparisons admit `0 < candidate <= 1e15` and `n*candidate >= f64(lower)/1e6`.', "4. If the row tag's low bit is set, also require `n*candidate <= f64(upper)/1e6`; equality passes. Otherwise no upper comparison is made.", '5. Return presence 1 and that candidate for the first accepted row; exhausting the supplied array or encountering tag 2 returns absence.', '', 'Native signed overflows call a diagnostic boundary before continuation with the saturated endpoint; the source projects that normal-return continuation and does not model the diagnostic side effects. IEEE floating operations retain their native order; invalid or unordered candidates cannot satisfy the subsequent ordered lower-bound comparison. The output is conditional on valid row pointers, initialized fields, stable input, ordinary helper returns and the selected floating environment. This is not a model of every exceptional path, whole liquidation calculation, all price units, or actual on-chain reachability.', '', '## Source and verification', '', '`src/node115-risk-candidate-scan` uses typed already-resolved rows, raw offset names, an explicit stop for negative pointed-to words or out-of-scope exponent, and preserves scan order and bound direction. It is not a callback standing in for the preceding lookup or iterator producer. Three deterministic tests cover first match, tag-2 stop, inclusive limits, empty and zero inputs, integer saturation, minimum signed quantity, zero divisor and stop boundaries.', '', 'The verifier binds three windows, 1,948 bytes / 414 instructions, 85 facts and 79 changed-byte controls to the full original digest. It binds the caller, selected helper body, output offsets, floating constants and power table. These controls check evidence drift; the arithmetic interpretation is static analysis, not native execution.', '', '```sh', 'PYTHONPATH=/path/to/capstone python3 research/work-items/RE-001-node115-position-risk-candidate-scan/verify.py --target /path/to/original/hl-node', 'cargo test --offline --manifest-path src/node115-risk-candidate-scan/Cargo.toml', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
        raise AssertionError('README.md exact mismatch')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", type=Path, default=ROOT / "artifacts/node/115/hl-node")
    args = parser.parse_args()
    packet = json.loads((HERE / "records.json").read_text())
    data = args.target.read_bytes()
    require(hashlib.sha256(data).hexdigest() == PIN == packet["target_sha256"], "target SHA-256")
    require(capstone.__version__ == "5.0.7", "use recorded Capstone 5.0.7")
    helper_path = ROOT / "research/work-items/RE-001-node115-registry-row-labels/verify.py"
    spec = importlib.util.spec_from_file_location("node115_elf_support", helper_path)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    image = helper.Image(data)
    relocations = image.relocs()
    _, fdes = helper.eh_frame_records(data, image.sections)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    byte_count = row_count = 0
    for window in packet["windows"]:
        start, end = int(window["start"], 16), int(window["end"], 16)
        enclosing = [f for f in fdes if f["start"] <= start and end <= f["end"]]
        require(len(enclosing) == 1 and [hex(enclosing[0]["start"]), hex(enclosing[0]["end"])] == window["fde"], "enclosing FDE")
        # Decode from the FDE boundary so an interior byte cannot impersonate
        # an instruction start, then retain only the selected window.
        f = enclosing[0]
        decoded = list(decoder.disasm(image.get(f["start"], f["end"] - f["start"]), f["start"]))
        rows = [r for r in decoded if start <= r.address < end]
        require(rows and rows[0].address == start and rows[-1].address + rows[-1].size == end, "window instruction boundaries")
        raw = image.get(start, end - start)
        require(hashlib.sha256(raw).hexdigest() == window["sha256"], "window SHA-256")
        actual = [[hex(r.address), r.bytes.hex(), r.mnemonic + " " + r.op_str] for r in rows]
        require(actual == window["rows"], "retained instruction rows")
        byte_count += len(raw)
        row_count += len(rows)
    check_facts(image, relocations, packet, decoder)
    rejected = []
    for control in packet["controls"]:
        altered_image, altered_relocations = image, relocations
        address = int(control["address"], 16)
        if control["kind"] == "bytes":
            replacement = bytes.fromhex(control["replacement_hex"])
            require(image.get(address, len(replacement)) != replacement, "control must change input")
            altered_image = Overlay(image, address, replacement)
        elif control["kind"] == "relocation":
            altered_relocations = dict(relocations)
            old = relocations[address]
            new_target = int(control.get("target", hex(old[1])), 16)
            new_info = int(control.get("info", hex(old[0])), 16)
            require((old[0], old[1]) != (new_info, new_target), "control must change relocation")
            altered_relocations[address] = (new_info, new_target, old[2])
        else:
            raise ValueError("unknown control")
        try:
            # Intentionally bypass the global digest/window comparisons here:
            # each corruption must be caught by the semantic fact checks.
            check_facts(altered_image, altered_relocations, packet, decoder)
        except ValueError:
            rejected.append(control["label"])
        else:
            raise ValueError("semantic corruption accepted: " + control["label"])
    print(json.dumps({"issue": packet["issue"], "target_sha256": PIN,
                      "selected_windows": len(packet["windows"]), "selected_bytes": byte_count,
                      "selected_instructions": row_count, "semantic_facts": len(packet["facts"]),
                      "semantic_corruptions_rejected": rejected,
                      "scope": "selected static windows, not full component or runtime equivalence"}, indent=2))


if __name__ == "__main__":
    main()
