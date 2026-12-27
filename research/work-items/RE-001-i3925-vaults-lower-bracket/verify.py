"""#3925. Test the attribution of the lower mapped-inventory bracket on #115."""
import csv
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x

EXPECTED_OFFLINE_LOG_EXACT = ['$ python3 -Bu research/work-items/RE-001-i3925-vaults-lower-bracket/verify.py', 'RE-001-i3925-vaults-lower-bracket a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 Capstone 5.0.7', 'Previously compared node115-i3925-b8-vaults-366b500', "mapped inventory lower bracket ['0x293cfd0', '0x366b500']", 'parent 0x28b9990, call 0x28b9c41 -> 0x293c870', 'parent 0x2927020, call 0x292728f -> 0x293cfd0', 'parent 0x28b9e30, call 0x28ba0e8 -> 0x293d110', 'key at 0x292715f -> 0x45a1e4 spec', 'key at 0x292719d -> 0x5fea60 spots', 'key at 0x29271db -> 0x5fea65 deploy_time', 'key at 0x2927228 -> 0x5fea70 deploy_gas_wei', 'key at 0x293cfea -> 0x5fea7e evm_contract', "three wrong fields rejected, target visitor [('deployer', 13), ('spec', 13), ('spots', 13), ('deploy_time', 13), ('deploy_gas_wei', 13), ('deploy_gas_token', 13), ('evm_contract', 13), ('full_name', 13), ('seeded_usdc', 13), ('non_circulating_users', 13), ('deployer_trading_fee_share', 13), ('frozen_users', 13), ('annotation', 13), ('relationship', 10), ('s', 12)]", '   Compiling node115-vaults-field-visitors v0.1.0 (<repo>/src/node115-vaults-field-visitors)', '    Finished `release` profile [optimized] target(s) in 0.30s', '     Running tests/bracket_115.rs (<fresh>/release/deps/bracket_115-c51dcff25f78138e)', '', 'running 1 test', 'test vault_visitor_matches_the_target_on_the_bracketed_schema ... ok', '', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '   Compiling node115-vaults-field-visitors v0.1.0 (<repo>/src/node115-vaults-field-visitors)', '    Finished `release` profile [optimized] target(s) in 0.33s', '     Running tests/bracket_115.rs (<fresh>/release/deps/bracket_115-c51dcff25f78138e)', '', 'running 1 test', 'test vault_visitor_matches_the_target_on_the_bracketed_schema ... ok', '', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '$ cargo +1.95.0 test --offline --locked --manifest-path src/node115-vaults-field-visitors/Cargo.toml', '   Compiling node115-vaults-field-visitors v0.1.0 (<repo>/src/node115-vaults-field-visitors)', '    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.33s', '     Running unittests src/lib.rs (work/fields/debug/deps/node115_vaults_field_visitors-15c3e03afe5bf5be)', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/adversarial_115.rs (work/fields/debug/deps/adversarial_115-2cef702b511684b0)', '', 'running 4 tests', 'test every_key_and_the_pool_user_alias_select_their_field_in_all_forms ... ok', 'test key_from_bytes_rmp_keeps_the_out_slot_when_the_length_overruns ... ok', 'test near_misses_are_ignored_not_rejected ... ok', 'test sub_account_tracker_raw_key_matcher_selects_both_maps_and_ignores_the_rest ... ok', '', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/bracket_115.rs (work/fields/debug/deps/bracket_115-e241e608f18d5b68)', '', 'running 1 test', 'test vault_visitor_matches_the_target_on_the_bracketed_schema ... ok', '', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '   Doc-tests node115_vaults_field_visitors', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LEFT, GAP, RIGHT = 0x293C870, 0x293CFD0, 0x293D110
VISITOR = 0x28606A0
FIELDS = ROOT / "src/node115-vaults-field-visitors"
VECTORS = FIELDS / "tests/bracket_115.tsv"


def require(ok, label):
    if not ok:
        raise ValueError(label)


class Visitor(x.Machine):
    def step(self, row):
        # The shared interpreter treats indirect jumps as tail calls.
        # This one dispatches within the visitor via the length jump table.
        if row.va == 0x28606BE:
            dest = self.regs[x.RDX]
            require(row.op == "jmpi" and row.a == ("r", x.RDX)
                    and VISITOR <= dest < 0x2860901, "visitor switch")
            return dest
        return super().step(row)

    def visit(self, key):
        out = x.HEAP_BASE
        self.memory.reset(256)
        self.memory.put_bytes(out + 64, key)
        result = self.run(VISITOR, {x.RDI: out, x.RSI: out+64, x.RDX: len(key)})
        require(result == out and self.memory.read(out, 1) == 9, "visitor result")
        return self.memory.read(out+1, 1)


def inspect(image):
    inventory = HERE.parent / "RE-001-node115-vaults-mapped-inventory/inventory.tsv"
    with inventory.open() as fp:
        rows = list(csv.DictReader(fp, delimiter="\t"))
    leads = [int(r["start_va"], 16) for r in rows if r["in_bracket"] == "1"
             and int(r["start_va"], 16) < 0x3800000]
    require(leads == [GAP, 0x366B500], leads)
    shard = json.loads((ROOT / "research/byte-windows/fp-vaults.json").read_text())
    registered = {w["start"]: w for w in shard["windows"]}
    for start in [LEFT, RIGHT, VISITOR, 0x366B500]:
        row = registered[start]
        require(image.exact_fde(start)[1] == row["end"], "neighbor extent")
        pos = image.offset(start)
        digest = hashlib.sha256(image.blob[pos:pos + row["end"] - start]).hexdigest()
        require(digest == row["target_body_sha256"], row["id"])
    print("Previously compared", registered[0x366B500]["id"])
    print("mapped inventory lower bracket", [hex(a) for a in leads])
    base, text = image.text_bytes()
    rel = image.relative()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def data(addr, n):
        pos = image.offset(addr)
        return image.blob[pos:pos+n]

    def decode(start, end):
        require(image.exact_fde(start) == (start, end), hex(start))
        body = list(md.disasm(data(start, end-start), start))
        require(sum(ins.size for ins in body) == end-start, hex(start))
        return {ins.address: ins for ins in body}

    require(image.exact_fde(VISITOR)[1] == 0x2860901, "visitor extent")
    for start, end in [(LEFT, 0x293CFCA), (GAP, 0x293D109), (RIGHT, 0x293D19B)]:
        decode(start, end)
    require([a for a in image.starts if LEFT <= a <= RIGHT] == [LEFT, GAP, RIGHT], "adjacency")
    refs = {a: [] for a in [LEFT, GAP, RIGHT]}
    for op in (b"\xe8", b"\xe9"):
        i = text.find(op)
        while 0 <= i <= len(text) - 5:
            dest = base + i + 5 + struct.unpack_from("<i", text, i+1)[0]
            if dest in refs:
                refs[dest].append(base+i)
            i = text.find(op, i+1)
    require(GAP not in rel.values(), "additional relative pointer")
    for dest, site, start, end in [(LEFT, 0x28B9C41, 0x28B9990, 0x28B9E21),
                                   (GAP, 0x292728F, 0x2927020, 0x292743C),
                                   (RIGHT, 0x28BA0E8, 0x28B9E30, 0x28BA158)]:
        call = decode(start, end)[site]
        require(refs[dest] == [site] and call.mnemonic == "call"
                and int(call.op_str, 16) == dest, hex(dest))
        print(f"parent {start:#x}, call {site:#x} -> {dest:#x}")

    def schema(array):
        keys = []
        for pos in range(array, array + 13*16, 16):
            size = int.from_bytes(data(pos+8, 8), "little")
            require(0 < size < 64, "key size")
            keys.append(data(rel[pos], size))
        return keys

    keys = schema(0x6440998)
    require(keys == schema(0x6476928) and len(set(keys)) == 13, "field arrays")
    require(keys[6] == b"evm_contract", "field 6")
    image.exact_fde(0x25E8750)

    def key_at(site, key):
        raw = data(site, 20)
        require(raw[:3] == b"\x48\x8d\x35" and raw[7] == 0xBA and raw[15] == 0xE8, hex(site))
        addr = site + 7 + struct.unpack_from("<i", raw, 3)[0]
        size = struct.unpack_from("<I", raw, 8)[0]
        require(site + 20 + struct.unpack_from("<i", raw, 16)[0] == 0x25E8750, "writer")
        require(size == len(key) and data(addr, size) == key, "literal mismatch")
        print(f"key at {site:#x} -> {addr:#x} {key.decode()}")

    for index, site in [(1, 0x292715F), (2, 0x292719D), (3, 0x29271DB),
                        (4, 0x2927228), (6, 0x293CFEA)]:
        key_at(site, keys[index])
    for wrong in [b"relationship", keys[5], keys[7]]:
        try:
            key_at(0x293CFEA, wrong)
        except ValueError as err:
            require(str(err) == "literal mismatch", str(err))
        else:
            raise ValueError("wrong field accepted")
    visitor = Visitor(image)
    vectors = [(k.decode(), visitor.visit(k)) for k in keys + [b"relationship", b"s"]]
    require([f for _, f in vectors] == [13]*13 + [10, 12], vectors)
    print("three wrong fields rejected, target visitor", vectors)
    require(VECTORS.read_text() == "".join(f"{k}\t{f}\n" for k, f in vectors), "vector drift")


if __name__ == "__main__":
    print(HERE.name, SHA, "Capstone", capstone.__version__)
    inspect(x.load_image(expected=SHA))
    for _ in range(2):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(["cargo", "+1.95.0", "test", "--offline", "--locked", "--release",
                            "--test", "bracket_115", "--target-dir", tmp], cwd=FIELDS, check=True)
