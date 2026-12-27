"""Bind the request generator, enqueue paths and three cleanup sites to node #115."""
from hashlib import sha256
import json
from pathlib import Path
import sys
import tarfile

import capstone
from abci_preflight_result115 import read_va
from elf_index import sections
from fde_extents import fde_extents

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE = "d3386f101bcb4bd252d8e9d2fb41ec3b0862a15a62b478c355b2982efa469e3e"
PREFIX = "librocksdb-sys-0.11.0+8.1.1/rocksdb/"
FUNCTIONS = {
    0x5D5A350: "dequeIN7rocksdb6DBImpl12FlushRequestESaIS2_EED2Ev",
    0x5D8479C: "DBImplC2E",
    0x5D878F0: "DBImplD2Ev",
    0x5DDA9B0: "FlushRequestESaIS2_EE16_M_push_back_aux",
    0x5DDAE20: "SchedulePendingFlush",
    0x5DE0B30: "GenerateFlushRequest",
}
SITES = (0x5D84A13, 0x5D87D02, 0x5D8844A)
RANGES = (
    (0x5DE0B5C, 0x5DE0B62), (0x5DDAE28, 0x5DDAE30),
    (0x5DDAE40, 0x5DDAE61), (0x5DDAE89, 0x5DDAEF1),
    (0x5DDAF1E, 0x5DDAF76), (0x5DDB150, 0x5DDB169),
    *((site - 7, site + 5) for site in SITES),
    (0x5D5A362, 0x5D5A3AB), (0x5D5A3D5, 0x5D5A445),
    (0x5D5A4C3, 0x5D5A4D1), (0x5D5A541, 0x5D5A5B1),
    (0x5D5A5F0, 0x5D5A5FE), (0x5D5A66F, 0x5D5A676),
)


EXPECTED_OFFLINE_LOG_EXACT = ['node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7', 'librocksdb-sys d3386f101bcb4bd252d8e9d2fb41ec3b0862a15a62b478c355b2982efa469e3e', 'Python 3.14.10', 'pytest 8.4.1', 'GNU objdump (GNU Binutils) 2.47', 'x86_64', 'Control c5974944ee97ed0d32500e312f217eda1134cc13', '=========================== short test summary info ============================', 'FAILED tests/test_composite_teardown_5a350_115.py::test_unsigned_chunk_bounds_preserve_both_live_ranges', 'FAILED tests/test_composite_teardown_5a350_115.py::test_terminal_slot_wrap_skips_block_deletes_only', 'FAILED tests/test_composite_teardown_5a350_115.py::test_first_slot_wrap_reads_only_middle', 'FAILED tests/test_composite_teardown_5a350_115.py::test_middle_walk_refuses_missing_backing_after_first_slot_wrap', '4 failed, 14 passed in 0.12s', 'Revised destructor and original packet replay', '..................                                                       [100%]', '18 passed in 0.20s', 'excerpt lines verified byte-for-byte: 206', 'census for 0x5d5a350: 3 sites, as recorded', 'model tests passed: 18', 'ALL CHECKS PASSED', '46 primary FDE ranges, 20519 bytes', '51 ranges including helpers and siblings, 20971 bytes, raw equality, no masks', 'Combined option, teardown and row checks', '........................................................................ [ 33%]', '........................................................................ [ 66%]', '.......................................................................  [100%]', '215 passed in 1.64s']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main(crate):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    if not __debug__:
        raise RuntimeError("assertions required")
    node = Path("artifacts/node/115/hl-node").read_bytes()
    assert sha256(node).hexdigest() == NODE
    assert sha256(crate.read_bytes()).hexdigest() == CRATE
    print("node #115", NODE, "capstone", capstone.__version__)
    print("librocksdb-sys", CRATE)
    with tarfile.open(crate) as archive:
        for path, markers in (
            ("db/db_impl/db_impl.h", (b"struct FlushRequest {", b"FlushReason flush_reason;",
                                      b"cfd_to_max_mem_id_to_persist;", b"std::deque<FlushRequest> flush_queue_;")),
            ("include/rocksdb/listener.h", (b"enum class FlushReason : int",)),
            ("db/db_impl/db_impl_compaction_flush.cc", (b"req->flush_reason = flush_reason;",
                                                       b"flush_queue_.push_back(flush_req);")),
        ):
            data = archive.extractfile(PREFIX + path).read()
            lines = data.splitlines()
            hits = [[n for n, line in enumerate(lines, 1) if marker in line] for marker in markers]
            assert all(hits)
            print(path, sha256(data).hexdigest(), hits)

    entries = {w["start"]: w for w in json.loads(Path("research/byte-windows.json").read_bytes())["windows"]
               if w["start"] in FUNCTIONS}
    secs = sections(node)
    frames = {f["start"]: f for f in fde_extents(node)[1] if f["section"] == ".text"}
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    code = {}
    for address, marker in FUNCTIONS.items():
        frame, entry = frames[address], entries[address]
        assert entry["component"] == "foundation" and marker in entry["label"]
        assert entry["end"] == frame["end"]
        raw = read_va(node, secs, address, frame["end"] - address, True)
        src = entry["source"]
        with open(src["path"], "rb") as f:
            f.seek(src["offset"])
            assert f.read(len(raw)) == raw
        assert src["body_sha256"] == sha256(raw).hexdigest() == entry["target_body_sha256"]
        instructions = list(decoder.disasm(raw, address))
        assert sum(i.size for i in instructions) == len(raw)
        code.update({i.address: i for i in instructions})
        print(hex(address), len(raw), hex(frame["fde"]), src["body_sha256"], entry["label"])

    for site in SITES:
        assert code[site - 7].bytes.hex() == "488dbb78120000"
        assert (code[site].mnemonic, code[site].op_str) == ("call", "0x5d5a350")
    assert code[0x5DDB154].bytes == code[SITES[0] - 7].bytes
    assert (code[0x5DDB164].mnemonic, code[0x5DDB164].op_str) == ("jmp", "0x5dda9b0")
    assert [code[a].mnemonic for a in (0x5D5A39A, 0x5D5A42F, 0x5D5A43F,
                                        0x5D5A571, 0x5D5A587)] == ["jae", "jb", "je", "jae", "jb"]
    for pc, end in RANGES:
        while pc < end:
            insn = code[pc]
            print(f"{pc:#x} {insn.bytes.hex()} {insn.mnemonic} {insn.op_str}".rstrip())
            pc += insn.size
        assert pc == end


if __name__ == "__main__":
    main(Path(sys.argv[1]))
