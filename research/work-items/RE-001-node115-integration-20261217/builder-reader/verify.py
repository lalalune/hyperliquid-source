"""Static #115 owner-map projection and deterministic, synthetic comparison inputs."""
import contextlib
import hashlib
import io
from pathlib import Path
import runpy
import struct
import sys

EXPECTED_OFFLINE_LOG_EXACT = ['Linux x86-64 #115 offline synthetic comparisons, original source a022237e78499403d26c929f636cf2dfc52e291f', 'src, rust-toolchain.toml, research/components.json input Git blob/path digest 976c152d61c4b619d691281286f4cddc80e72ba8239ab797e46d258c08aab520', 'Network namespace with loopback only, original UID and dropped capabilities', 'CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=3 RUST_TEST_THREADS=2', 'Python 3.12.3', 'python3 -B verify.py > sample.tsv 2> trace.txt', '2ffa89d88a1ccd95af06da2945a1b0d053bc4e295294abacb642b3efcc65a20e sample.tsv', '9b540a26e973e2357f3cf955afa2e5407bfd0ccdcc0a495915098bdb5cd8e143 trace.txt', 'hl-node metadata 352 packages 352 nodes 531 edges', 'rustc 1.95.0 (59807616e 2026-04-14)', 'host: x86_64-unknown-linux-gnu', 'LLVM version: 22.1.2', '+ cargo -V', 'cargo 1.95.0 (f2d3ce0bd 2026-03-21)', '2bbd37025312a75fcd5729dd1cf600c4fb1af91fa8cef1a68b62bf461c500bf9  src/info-api/Cargo.lock', '3d4b3b09d73f0a91302828b57d59be29079b6b6100ce2fd367aefc5f9cf05aa6  src/hl-node/Cargo.lock', 'af95d89234565502b83427a04559d4e353ae1e7e9d059439962492580d460074  src/hl-node/src/http_server.rs', '0225b021dabea708532f1916ba4ef0dca22be9b36c6662bf571cc637dca9bcc3  src/info-api/src/handler.rs', 'a73c58a5f3be36143cdc8ff7852a62046fe8240a580b4d5909001b58201bfec6  src/info-api/src/position.rs', 'afea0ee34f5b7ec0900ddd6c4351d3bb292db7bc4400e63853feddc291f20b98  src/info-api/src/position/builder_approvals.rs', 'e7a9ae0cd9bf66140dfa017dc4eb37066c72522ca567b480fc4461fc866c7654  src/info-api/tests/builder_approvals.rs', '+ rustfmt --edition 2021 --check src/info-api/tests/builder_approvals.rs src/info-api/src/position/builder_approvals.rs ../probe.rs', '+ cargo metadata --manifest-path src/hl-node/Cargo.toml --locked --offline --format-version 1', '+ cargo test --manifest-path src/info-api/Cargo.toml --locked --offline', 'test result: ok. 19 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test malformed_reachable_data_never_publishes_partial_results ... ok', 'test three_distinct_owners_and_a_miss_use_the_256_byte_probe ... ok', 'test tree_keys_and_fee_words_include_every_internal_separator ... ok', 'test compact_read_covers_all_heads_and_the_native_eleventh_key ... ok', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '+ cargo test --release --manifest-path src/info-api/Cargo.toml --locked --offline', 'test result: ok. 19 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test malformed_reachable_data_never_publishes_partial_results ... ok', 'test three_distinct_owners_and_a_miss_use_the_256_byte_probe ... ok', 'test tree_keys_and_fee_words_include_every_internal_separator ... ok', 'test compact_read_covers_all_heads_and_the_native_eleventh_key ... ok', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '+ cargo clippy --release --manifest-path src/info-api/Cargo.toml --locked --offline --test builder_approvals -- -D warnings', '+ export APPROVAL_CASES=$OUT/sample.tsv', '+ cargo test --manifest-path src/info-api/Cargo.toml --release --offline --locked --test approval_comparison -- --exact decoded_reader_queries --nocapture', 'pages=74 approvals=206 approvedBuilders=30 maxBuilderFee=236 byte_matches=266', 'test decoded_reader_queries ... ok', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '+ python3 -B ../controls.py', 'owner_offset exit 101', '  left: 0', ' right: 206', 'test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'skip_wrap exit 101', 'test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'compact_value exit 101', '  left: "11936128519141120809"', ' right: "9"', 'test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'tree_value exit 101', '  left: "2097664"', ' right: "9999"', 'test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'restored exit 0', 'pages=74 approvals=206 approvedBuilders=30 maxBuilderFee=236 byte_matches=266', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'READER-PASS', 'Prior probe assertion at the engine write boundary', 'assertion failed: eng.write().unwrap().approve_builder_fee(owner, [0x55; 20], 0.00001).is_err()', 'Additional integrated archive checks', 'owners=21 entries=100 valid=26 invalid=5 mismatches [valid integrated, model, invalid integrated, model]=[0, 0, 0, 0]', 'test approved_builders_probe ... ok', 'approval_probe => 0', 'approvals.tsv c10adcf60d3f111d7a95801726194dc012a5b0cf262561dda718f36c1d88ef51', '+ cargo test --release --manifest-path src/hl-node/Cargo.toml --locked --offline --test info_state', 'test requests_without_backing_state_fail_instead_of_reporting_zero ... ok', '+ cargo rustc --release --manifest-path src/hl-node/Cargo.toml --bin hl-node --locked --offline -- -Clink-arg=-Wl,-Map=$OUT/current/hl-node.map', 'CURRENT-PASS', 'Existing dependent builds emitted warnings', 'warning: `anyhow` (lib) generated 9 warnings (run `cargo fix --lib -p anyhow` to apply 9 suggestions)', 'warning: `chrono` (lib) generated 1 warning', 'warning: `hl-node` (lib) generated 1 warning (run `cargo fix --lib -p hl-node` to apply 1 suggestion)', 'warning: `node115-outcome-payload` (lib) generated 4 warnings', 'warning: `secp256k1-sys` (lib) generated 101 warnings', 'warning: `secp256k1` (lib) generated 7 warnings', "warning: secp256k1-sys@0.10.0: /usr/include/x86_64-linux-gnu/bits/stdio2.h:85:1: error: expected identifier or '(' before '{' token", 'db119362d7139e62209dc03e317adc91b602c3490d66a4e9220f83e08af0eb1c release/hl-node']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')



def log(*args):
    print(*args, file=sys.stderr)


previous = Path("research/work-items/RE-001-node115-integration-20261217/approved-builders")
raw = io.TextIOWrapper(io.BytesIO())
checks = io.StringIO()
with contextlib.redirect_stdout(raw), contextlib.redirect_stderr(checks):
    earlier = runpy.run_path(str(previous / "verify.py"))
assert checks.getvalue() == (previous / "trace.txt").read_text()
q = earlier["q"]
log(checks.getvalue().splitlines()[0])
log("approved-builders trace", q["sha"](checks.getvalue().encode()))
route, = [r for r in q["rows"] if r[1] == "maxBuilderFee"]
assert [int(route[0]), route[2], route[21], int(route[24]), route[28]] == [
    28, 0x2976863, 0x2a43d70, 31, 0x2f00030]
log(next(s for s in earlier["routes"].getvalue().splitlines() if "\tmaxBuilderFee\t" in s))

sites = """273bf30 273e298 273e2a7 273e2bb 273e2bf 273e2c9 273e2dc 273e2e0 273e2ea
29738e0 29748d8 29748ee 29748f1 29748f8 29748fe 297578e 2975bf2 2975bf6 2975c0c 2975c0f 2976866 2976870 2976879 2976887 297689e
2a43d70 2a43efb 2a43f00 2a43f0a 2a43f12 2a43f18 2a43f1d 2a43f27 2a43f2a 2a43f30 2a43f40 2a43f4c 2a43f50 2a43f89 2a43f97 2a43fb0 2a43fcf 2a43ff5 2a440b9 2a440be 2a440c8 2a441d5 2a441d9 2a44201 2a44206 2a4420f 2a44218 2a44224 2a4422b 2a44232 2a4423a 2a4423e 2a44264 2a44295 2a4429d 2a442a1 2a444f5
2b6e2b0 2b6e2bb 2b6e2c2 2b6e2c8 2b6e2ce 2b6e2d6 2b6e2e9 2b6e30b 2b6e30f 2b6e322 2b6e339 2b6e346 2b6e350 2b6e354 2b6e359
2b6e540 2b6e547 2b6e554 2b6e561 2b6e56e 2b6e5ac 2b6e5b4 2b6e5be 2b6e610
2b41610 2b41611 2b41730 2b4176a 2b41771 2b41788 2b417dd
26fe590 26fe597 26fe5c9 26fe5f6 26fe607 26fe60e 26fe61b 26fe624 26fe637 26fe660 26fe672
2eeae10 2eeae17 2eeae20 2eeae26 2eeae2e 2eeae3f 2eeae6d 2eeae71 2eeaffb 2eeb002 2eeb006 2eeb028 2eeb045 2eeb052 2eeb055 2eeb05f 2eeb066 2eeb074 2eeb07c 2eeb08e 2eeb0c0 2eeb0d6 2eeb0da 2eeb0f7
2f07b70 2f07bc0 2f07c37 2f07c50 2f07c5f 2f07c7b 2f07d19 2f07d1d
2f00c30 2f01481 2f01488
2f00030 2f00077 2f002e3
2ee1ee0 2ee1eee 2ee1ef4 2ee1f10 2ee1f33 2ee1f37 2ee1f7b 2ee1f9b 2ee1faa 2ee1fb6 2ee1fd7 2ee1fdf 2ee1ffe 2ee2009 2ee2040"""
ins = {}
for line in sites.splitlines():
    start, *pcs = [int(s, 16) for s in line.split()]
    ops = q["lookup"](start)
    end, sha = q["frames"][start]
    log(f"FDE 0x{start:x}..0x{end:x} {sha}")
    for pc in pcs:
        i = ins[pc] = ops[pc]
        log(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


def imm(pc):
    arg = ins[pc].operands[-1]
    assert arg.type == q["X86_OP_IMM"]
    return arg.imm


def disp(pc):
    arg = ins[pc].operands[-1]
    assert arg.type == q["X86_OP_MEM"]
    return arg.mem.disp


def literal(pc, n):
    return q["read"](".rodata", q["rip"](ins[pc]), n)


assert literal(0x273e298, imm(0x273e2a7)) == b"maxBuilderFee"
assert literal(0x273e2bf, imm(0x273e2c9)) == b"user"
assert literal(0x273e2e0, imm(0x273e2ea)) == b"builder"
assert imm(0x273e2dc) == disp(0x2976879) == disp(0x273e2bb)+20
for pc, dest in ((0x2a43f0a, 0x2b6e2b0), (0x2a440c8, 0x2b6e2b0),
                 (0x2b6e322, 0x2b6e540), (0x2b6e346, 0x26fe590), (0x2b6e5b4, 0x2b41610),
                 (0x2a44201, 0x24c65e0), (0x2a44264, 0x24c65e0), (0x2f00077, 0x2ee1ee0)):
    assert q["direct"](ins[pc]) == dest
state_at, table_at = disp(0x2a43f00), imm(0x2a43efb)
assert state_at == disp(0x2a440be) == 0xb00
assert table_at == imm(0x2a440b9) == earlier["imm"](0x2a4e4c4)+earlier["disp"](0x2ef4058) == 0x13f8
assert disp(0x2b6e2bb) == disp(0x2eeae17) == 16
assert disp(0x2eeaffb) == imm(0x2b6e339) == 24
assert imm(0x2b6e5ac) == imm(0x2a43f89) == 20
stride = 1 << imm(0x2eeb074)
key_at = disp(0x2eeb07c)
assert stride == 1 << imm(0x26fe61b) == 1 << imm(0x2b6e359) == 256
assert key_at == disp(0x26fe624) == disp(0x2b6e2d6) == 232
assert key_at+16 == disp(0x26fe637) == disp(0x2eeb08e) == disp(0x2b6e2e9)
assert imm(0x26fe597) == imm(0x2eeb002) == 57
assert imm(0x26fe672) == imm(0x2eeb0d6) == 16
assert imm(0x2a44232) == imm(0x2a44295) == 5
assert imm(0x2a4423a) == imm(0x2a4429d) == 24
assert disp(0x2f07d1d) == imm(0x2a43fb0) == 8
assert disp(0x2a43f4c) == imm(0x2f07d19) == 96
assert disp(0x2a43ff5) == disp(0x2f07bc0) == 320
assert imm(0x29748f8) == 31 and disp(0x2f01481) == 8
assert q["direct"](ins[0x2f01488]) == 0x2f00030
assert imm(0x2f002e3) == 200 and imm(0x2ee1eee) == 20
pairs = literal(0x2ee1f10, 200)
assert pairs == literal(0x2ee1fdf, 200) == literal(0x2ee1ffe, 200)
assert pairs == b"".join(b"%02d" % n for n in range(100))


def unsigned(n):
    out = b""
    while n > imm(0x2ee1fb6):
        n, rem = divmod(n, imm(0x2ee1fd7))
        out = pairs[rem*2:rem*2+2]+out
    if n < imm(0x2ee1f9b):
        return bytes([n | imm(0x2ee1faa)]) + out
    return pairs[n*2:n*2+2]+out


def placement(ops, key):
    """Evaluate the unbranched owner bucket arithmetic on a synthetic 20-byte address."""
    assert len(key) == 20
    table = bytes(56) + bytes(range(16))
    regs = {}
    mask = (1 << 64)-1
    for i in ops:
        dst, src = i.operands
        name = i.reg_name(dst.reg)
        assert dst.size == 8 or name == 'ebx'
        if name == 'ebx':
            name = 'rbx'
        if src.type == 3:
            buf = {"rdi": table, "rcx": key}[i.reg_name(src.mem.base)]
            assert not src.mem.index
            off = src.mem.disp
            arg = int.from_bytes(buf[off:off+src.size], "little")
        elif src.type == 2:
            arg = src.imm
        else:
            assert src.type == 1
            arg = regs[i.reg_name(src.reg)]
        if i.mnemonic in ("mov", "movabs"):
            result = arg
        elif i.mnemonic == "add":
            result = regs[name] + arg
        elif i.mnemonic == "xor":
            result = regs[name] ^ arg
        elif i.mnemonic == "or":
            result = regs[name] | arg
        elif i.mnemonic == "rol":
            result = (regs[name] << arg) | (regs[name] >> (64-arg))
        else:
            raise ValueError(i.mnemonic)
        regs[name] = result & mask
    return regs["r9"]


ops = [i for i in q["code"](0x2eeae10) if 0x2eeae6d <= i.address <= 0x2eeaff4]
log("straight-line index operations", len(ops))
for value, expected in ((0x11, (94, 15)), (0x22, (3, 14)), (0x33, (90, 15))):
    h = placement(ops, bytes([value])*20)
    assert (h >> 57, h & 15) == expected
    log(f"owner={value:02x}*20 hash={h:#018x} tag={h>>57} start16={h&15}")

# Build physical row images independently of the Rust reader. Emit a compact
# stream of mappings and expected wire bytes. Every address here is synthetic.
state, rows, control = 0x20000, 0x30000, 0x40000
owners = [bytes([i])*20 for i in range(1, 29)]
pages = {1: bytearray(state_at+8), state: bytearray(table_at+72),
         rows: bytearray(stride*len(owners)), control: bytearray([255]*48)}
struct.pack_into("<Q", pages[1], state_at, state)
struct.pack_into("<4Q", pages[state], table_at+8, rows, len(owners), control, 31)
pages[state][table_at+56:] = bytes(range(16))
queries = []
crossed = wrapped = 0
boundaries = (1, 9, 10, 99, 100, 9999, 10000, 99999999, 100000000, 2**63, 2**64-1)
for idx, owner in enumerate(owners):
    h = placement(ops, owner)
    slot = h & 31
    while pages[control][slot] != 255:
        slot = (slot+1) & 31
    crossed += ((slot - (h & 31)) & 31) >= 16
    pages[control][slot] = h >> 57
    pages[control][32:] = pages[control][:16]
    pages[control-8*(slot+1)] = struct.pack("<Q", idx)
    begin = idx*stride
    pages[rows][begin+key_at:begin+key_at+20] = owner
    deep = idx == 27
    n = 71 if deep else idx % 12
    keys = sorted(hashlib.sha256(owner + bytes([i])).digest()[:20] for i in range(n))
    values = [boundaries[(idx+i) % len(boundaries)] for i in range(n)]
    ptr = 0x50000 + idx*0x10000
    if not deep:
        head = (15-idx) % 16
        wrapped += head+n > 16
        struct.pack_into("<4Q", pages[rows], begin+128, 16, ptr, head, n)
        pages[ptr] = bytearray([0xa5]*512)
        for i, (key, fee) in enumerate(zip(keys, values)):
            at = ((head+i) % 16) * 32
            pages[ptr][at:at+20] = key
            struct.pack_into("<Q", pages[ptr], at+24, fee)
    else:
        # Height two. Root separator 35, then two five-key interior nodes.
        struct.pack_into("<4Q", pages[rows], begin+128, 1 << 63, ptr, 2, n)
        def page(address, parent, edge, indices, children=()):
            buf = pages[address] = bytearray(320+8*len(children))
            struct.pack_into("<Q", buf, 0, parent)
            struct.pack_into("<HH", buf, 316, edge, len(indices))
            for i, index in enumerate(indices):
                struct.pack_into("<Q", buf, 8+i*8, values[index])
                buf[96+i*20:116+i*20] = keys[index]
            for i, child in enumerate(children):
                struct.pack_into("<Q", buf, 320+i*8, child)
        middle = [ptr+512, ptr+1024]
        page(ptr, 0, 0, [35], middle)
        for j, mid in enumerate(middle):
            children = [ptr + (3+6*j+i)*512 for i in range(6)]
            begin = 36*j
            page(mid, ptr, j, range(begin+5, begin+35, 6), children)
            for edge, child in enumerate(children):
                at = begin+6*edge
                page(child, mid, edge, range(at, at+5))
    queries.append((owner.hex(), "-", earlier["body"](keys)))
    for key, fee in zip(keys, values):
        queries.append((owner.hex(), key.hex(), unsigned(fee)))
    queries.append((owner.hex(), "00"*20, unsigned(0)))

for owner in [bytes(20), bytes([255])*20]:
    queries.append((owner.hex(), "-", b"[]"))
    queries.append((owner.hex(), "ff"*20, unsigned(0)))
out = bytearray()
for addr, image in sorted(pages.items()):
    out.extend(f"m\t{addr:x}\t{image.hex()}\n".encode())
for owner, key, expected in queries:
    out.extend(f"q\t{owner}\t{key}\t".encode() + expected + b"\n")
log(f"owners=28 misses=2 second_groups={crossed} wrapped={wrapped} tree=71 pages={len(pages)} queries={len(queries)}")
log("comparison sha256", q["sha"](out))
sys.stdout.buffer.write(out)
