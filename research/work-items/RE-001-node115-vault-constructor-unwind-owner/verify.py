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


def check_lsda(image, fdes, packet):
    def uleb(pos):
        value = shift = 0
        while True:
            byte = image.get(pos, 1)[0]
            pos += 1
            value |= (byte & 0x7f) << shift
            if byte < 0x80:
                return value, pos
            shift += 7
            require(shift < 64, "oversized ULEB")
    for expected in packet["lsda_rows"]:
        owner, lsda, site = (int(expected[k], 16) for k in ("owner", "lsda", "site"))
        matches = [f for f in fdes if f["start"] == owner and f["lsda"] == lsda]
        require(len(matches) == 1, "FDE LSDA association")
        require(image.get(lsda, 1) == b"\xff", "omitted LPStart")
        type_encoding = image.get(lsda + 1, 1)[0]
        require(type_encoding in (0xff, 0x9b), "recorded LSDA type encoding")
        pos = lsda + 2
        if type_encoding != 0xff:
            _, pos = uleb(pos)
        require(image.get(pos, 1) == b"\x01", "call-site encoding")
        length, pos = uleb(pos + 1)
        end = pos + length
        found = []
        while pos < end:
            start, pos = uleb(pos)
            span, pos = uleb(pos)
            landing, pos = uleb(pos)
            action, pos = uleb(pos)
            if owner + start <= site < owner + start + span:
                found.append((owner + landing if landing else None, action))
        require(pos == end and len(found) == 1, "unique call-site entry")
        target = int(expected["landing"], 16) if expected["landing"] else None
        require(found[0] == (target, 0), "cleanup landing")


EXPECTED_README_MD_EXACT = ['# Vault constructor temporary across transfer error and unwind', '', "Advances HL115-064 / RE-001 by binding an actual outer constructor's owned", '184-byte temporary to its transfer invocation and error/unwind cleanup. This', 'is a local ownership boundary, not a claim that the complete transaction rolls', 'back, commits atomically or persists partially.', '', 'Target node115 SHA-256:', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Original ELF disassembly and exception metadata only; no native execution or', 'emulation. Four windows contain 1,941 bytes / 395 instructions, 227 anchored', 'facts and 229 rejected controls, including changed exception landing targets.', '', '## Prior work', '', '[#2220](https://github.com/lalalune/hyperliquid-source/pull/2220) covers entry', 'guards. `RE-001-node115-vault-value-transfer` establishes the selected', '`0x44ae810` debit/context-subtract/credit/context-add sequence and delegates', 'share adjustment to `0x44ad9e0`; it explicitly leaves outer ownership and', 'rollback unresolved. [#5577](https://github.com/lalalune/hyperliquid-source/pull/5577)', 'recovers a selected share-row continuation of that helper, not its complete', 'prepass or transaction rollback. [#6587](https://github.com/lalalune/hyperliquid-source/pull/6587)', 'and [#6635](https://github.com/lalalune/hyperliquid-source/pull/6635) are prior', 'guard/context work. This packet does not repeat their arithmetic or claim', 'that dropping a local object undoes borrowed-context changes.', '', '## Actual temporary and borrowed-context handoff', '', 'On the admitted constructor branch, `0x44ae320` builds a 0xb8-byte value at', '`rsp+0xc8`. Its owned descriptor fields at +0x20/+0x38 are moved from the', 'constructor input, its +0x50/+0x58/+0x60 region begins as an empty flat', 'container, and its tag is the Boolean derived from an input byte. The retained', 'instructions also show metadata, two 20-byte identities and flags initialized', 'in that same temporary.', '', 'At `0x44ae58a..0x44ae5ad`, the constructor passes:', '', '- output = `rsp+0x180`;', '- vault = `rsp+0xc8`;', '- identity in RDX, amount in RCX, metadata in R8, mode 1 in R9;', '- the separately supplied context-triple pointer as the seventh stack argument.', '', 'The actual target is `0x44ae810` through relocation `0x64e7bb0`. At its entry,', 'the vault is retained in RBP; the separate stack argument is loaded at', '`0x44ae8c0`, and its first word supplies the transfer context. These are', 'separate ownership channels, under the normal valid/nonalias input premise.', 'The constructor does not make a snapshot of the shared transfer context in', 'its local 0xb8-byte vault value.', '', 'The previously recovered transfer path calls `0x447db40`, subtracts context', '+0x4a8, calls `0x4472ea0`, adds context +0x4a8 back, and then invokes', '`0x44ad9e0` at **0x44aee4c**. The selected instruction window binds that actual', 'last invocation and its vault/context arguments; the predecessor remains the', 'source for the complete earlier admission and value-update contract.', '', '## Normal result ownership', '', "The constructor checks the transfer's result against `0x8000000000000019`.", 'On that error arm it copies the error payload to output, writes outer tag 1,', 'and calls `0x44e0b60` with **the same `rsp+0xc8` temporary** at `0x44ae654`.', 'On the other selected arm, it first disposes of the transfer result via', '`0x44e1250`, copies **0xb8 bytes** from the temporary to output +8, and writes', 'outer tag 0. Thus its successful result moves the value; the error branch', 'destroys it. No claim is made that a normal returned error can occur after', 'all the value writes: the instruction evidence does not establish such a', 'failure trigger.', '', '## Actual unwind route', '', 'The exception tables independently identify the owning frames and call sites:', '', '| Owning FDE | LSDA | Call-site interval | Inspected call | Landing |', '| --- | --- | --- | --- | --- |', '| `0x44ae810` | `0x33bacc` | `0x44ae810` + `0x9e7` | share helper at `0x44aee4c` | none |', '| `0x44ae320` | `0x33baa8` | `0x44ae58a` + `0x29` | transfer at `0x44ae5ad` | `0x44ae7e7`, action 0 |', '', 'If an unwind escapes the share-helper call, this selected core call-site has', "no local landing. The constructor's call-site instead identifies cleanup", '`0x44ae7e7`. That landing saves the exception pointer in RBX, passes', '`rsp+0xc8` to `0x44e0b60` at `0x44ae7f2`, restores the exception argument and', 'calls the unwind-resume routine at `0x44ae7fa`. It performs no explicit write', 'through the borrowed transfer-context pointer before resuming. If cleanup', 'itself unwinds, a different landing invokes the existing abort boundary;', 'normal cleanup return is a premise of the stated resume sequence.', '', 'This is an actual metadata-bound route, not an inference that nearby code is', 'a catch block. The verifier parses both recorded type-table encodings,', 'requires the FDE-to-LSDA association, locates the unique call-site interval and', 'checks the target/action. Controls changing the constructor landing or', 'inventing a local core landing are rejected independently of the file hash.', '', "## What the temporary's destructor does", '', '`0x44e0b60` releases nonempty buffers described by temporary +0x20/+0x28 and', '+0x38/+0x40. For the **flat +0x50 representation**, a nonzero capacity frees', 'its +0x58 backing pointer at 72 bytes per capacity element; zero capacity', 'skips that release. With tag <2 it then returns. Under that selected valid', 'layout and normal deallocator behavior, these are owned-allocation releases,', 'not restoration of context +0x4a8 or inverse calls to the debit/credit helpers.', '', 'The tree representation at +0x50 delegates to `0x3913600`, and tags >=2 have', 'another traversal via `0x39094e0`; their complete semantics remain opaque in', 'this contribution. The post-helper state is not assumed still flat merely', 'because the constructor initialized it flat. The general unwind proof stops', 'at the actual destructor call, while the release-only characterization is', 'explicitly conditional on its inspected layout branches.', '', '## Reproduction and limits', '', '```sh', 'python3 research/work-items/RE-001-node115-vault-constructor-unwind-owner/verify.py --target /path/to/hl-node', '```', '', 'The packet checks the original target, exact instruction boundaries, FDEs,', 'relocations, exception call-site ownership and corruption controls. It does', 'not execute a failing transfer or manufacture a stubbed failure oracle.', '', 'Downstream transaction work can now distinguish cleanup of this temporary', 'vault from rollback of the shared transfer context. Remaining work includes', 'an actual outer transaction commit/discard owner, the share-helper prepass,', 'all destructor subobjects and unwind cases, failure reachability, persistence', 'and concurrency. The absence of a local inverse write is not evidence that', 'no higher layer rolls back or discards the encompassing state.']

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
    check_lsda(image, fdes, packet)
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
            check_lsda(altered_image, fdes, packet)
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
