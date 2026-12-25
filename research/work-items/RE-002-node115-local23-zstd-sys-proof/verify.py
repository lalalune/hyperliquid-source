"""Offline #115 RocksDB dictionary ABI proof. Run from repository root."""
import hashlib
import io
import json
import re
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("Assertions required")

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CALLER, FINAL, TRAIN, ERROR = 0x60ef340, 0x62ab6d0, 0x62abcd0, 0x62ab6c0


def sha(data):
    return hashlib.sha256(data).hexdigest()


node = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(node) == TARGET
print("node115", TARGET)
elf = ELFFile(io.BytesIO(node))
assert elf["e_machine"] == "EM_X86_64" and elf.little_endian


def read(section, va, length):
    s = elf.get_section_by_name(section)
    off = va - s["sh_addr"]
    assert 0 <= off <= s["sh_size"] - length
    pos = s["sh_offset"] + off
    return node[pos:pos + length]


decoder = Cs(CS_ARCH_X86, CS_MODE_64)
decoder.detail = True
ins = {}
for start, packet, symbol in [
    (CALLER, "rocksdb-snappy-source-link", "_ZN7rocksdb22BlockBasedTableBuilder15EnterUnbufferedEv"),
    (TRAIN, "zstd-source-link", "ZDICT_trainFromBuffer"),
    (0x62aa6f0, "zstd-source-link", "ZDICT_analyzeEntropy"),
    (FINAL, "zstd-tail-link", "ZDICT_finalizeDictionary"),
    (ERROR, "zstd-text-tail", "ZDICT_isError"),
]:
    base = Path("research/work-items") / ("RE-002-node115-" + packet)
    report = json.loads((base / "linked-comparison.json").read_bytes())
    code = (base / "linked-code.bin").read_bytes()
    assert report["target_sha256"] == TARGET and sha(code) == report["code_sha256"]
    row, = [r for r in report["records"] if r["start"] == start]
    assert symbol in [b["symbol"] for b in row["builds"]]
    fde = row["fde"]
    rel, size = struct.unpack("<iI", read(".eh_frame", fde + 8, 8))
    assert fde + 8 + rel == start and start + size == row["end"]
    actual = read(".text", start, size)
    source = code[row["offset"]:row["offset"] + size]
    assert sha(source) == row["sha256"] == sha(actual)
    assert actual == source
    print(f"{symbol} va={start:#x} fde={fde:#x} equal={size}/{size} sha256={sha(actual)}")
    pos = start
    for i in decoder.disasm(actual, start):
        assert i.address == pos
        ins[pos] = i
        pos += i.size
    assert pos == row["end"]

vendor = Path("src/node115-db/vendor")
z = vendor / "zstd-sys-2.2.0+zstd.1.6.0"
rocks = vendor / "librocksdb-sys-0.11.0+8.1.1/rocksdb"


def check(path, *parts):
    raw = path.read_bytes()
    clean = re.sub(r"/\*.*?\*/|//[^\n]*", "", raw.decode(), flags=re.S)
    flat = " ".join(clean.split())
    for part in parts:
        assert part in flat, part
    print("reference", path.name, sha(raw))


check(z / "Cargo.toml", 'name = "zstd-sys"', 'version = "2.2.0+zstd.1.6.0"')
lib = z / "zstd/lib"
check(lib / "zdict.h", "int compressionLevel; unsigned notificationLevel; unsigned dictID; } ZDICT_params_t;",
      "ZDICT_finalizeDictionary(void* dstDictBuffer, size_t maxDictSize, const void* dictContent, size_t dictContentSize, const void* samplesBuffer, const size_t* samplesSizes, unsigned nbSamples, ZDICT_params_t parameters);")
check(lib / "dictBuilder/zdict.c", "(params.compressionLevel == 0) ? ZSTD_CLEVEL_DEFAULT : params.compressionLevel",
      "int compressionLevel, const void* srcBuffer, const size_t* fileSizes, unsigned nbFiles, const void* dictBuffer, size_t dictBufferSize, unsigned notificationLevel)",
      "compressionLevel, samplesBuffer, samplesSizes, nbSamples, customDictContent, dictContentSize, notificationLevel")
check(lib / "zstd.h", "define ZSTD_CLEVEL_DEFAULT 3")
check(rocks / "table/block_based/block_based_table_builder.cc",
      "if (r->compression_opts.use_zstd_dict_trainer) { dict = ZSTD_TrainDictionary(",
      "else { dict = ZSTD_FinalizeDictionary(")
check(rocks / "include/rocksdb/advanced_options.h", "kDefaultCompressionLevel = 32767;")
check(rocks / "util/compression.h", "if (level == CompressionOptions::kDefaultCompressionLevel) { level = 3;",
      "ZDICT_finalizeDictionary( dict_data.data(), max_dict_bytes, samples.data(), std::min(static_cast<size_t>(samples.size()), max_dict_bytes), samples.data(), sample_lens.data(), static_cast<unsigned>(sample_lens.size()), {level, 0 , 0 });")


def trace(start, stop):
    pos = start
    while pos < stop:
        i = ins[pos]
        print(f"{pos:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
        pos += i.size
    assert pos == stop


for span in [(0x60ef780, 0x60ef786), (0x60ef7b4, 0x60ef7df),
             (0x60ef7ff, 0x60ef83a), (0x60f0678, 0x60f069d),
             (0x60f06b8, 0x60f0737), (ERROR, ERROR + 14),
             (FINAL, 0x62ab708), (0x62ab71b, 0x62ab732), (0x62aba24, 0x62aba53),
             (0x62aa6f0, 0x62aa747), (0x62aaad0, 0x62aaad7)]:
    trace(*span)

for site, dest in [(0x60ef822, TRAIN), (0x60f071b, FINAL),
                   (0x60ef82d, ERROR), (0x60f072a, ERROR), (0x62aba4e, 0x62aa6f0)]:
    assert ins[site].mnemonic == "call" and ins[site].operands[0].imm == dest
assert ins[0x60ef7d0].mnemonic == "je" and ins[0x60ef7d0].operands[0].imm == 0x60f0678
assert ins[0x60f0687].operands[1].imm == 32767
assert ins[0x60f068d].operands[1].imm == ins[0x62ab71b].operands[1].imm == 3


def depth(start, stop):
    total = 0
    while start < stop:
        op = ins[start]
        if op.mnemonic == "push":
            total += 8
        elif op.mnemonic == "sub" and op.op_str.startswith("rsp,"):
            total += op.operands[1].imm
        start += op.size
    assert start == stop
    return total


def displacement(op, idx):
    mem = op.operands[idx].mem
    assert op.reg_name(mem.base) == "rsp" and not mem.index
    return mem.disp


# Coordinate zero is caller RSP just before CALL, after the sample count push.
reserved = depth(0x60f06e9, 0x60f071b)
assert reserved == ins[0x60f0720].operands[1].imm == 32
push = depth(0x60f071a, 0x60f071b)
level = push + displacement(ins[0x60f06fa], 0)
written = [0, level, level + 4, push + displacement(ins[0x60f0704], 0)]
assert written == [0, 8, 12, 16]
frame = 8 + depth(FINAL, 0x62ab6e5)
extra = depth(0x62aba24, 0x62aba3c)


def slots(count_load):
    loads = [count_load, ins[0x62ab6e9], ins[0x62ab727], ins[0x62ab6f6]]
    assert all(op.operands[1].size == 4 for op in loads)
    return [displacement(op, 1) - frame - (extra if n == 0 else 0)
            for n, op in enumerate(loads)]


count = ins[0x62aba3c]
assert slots(count) == written
print(f"frame_with_return={frame:#x} outgoing_delta={extra:#x} caller={written} callee={slots(count)}")
bad = bytearray(count.bytes)
bad[count.disp_offset] ^= 8
mutant, = decoder.disasm(bytes(bad), count.address)
assert slots(mutant) != written and slots(mutant)[0] == level
print(f"REJECT {bad.hex()} callee={slots(mutant)} count aliases level")

# Entropy call pushes notification, content length and content pointer in reverse.
entropy_frame = 8 + depth(0x62aa6f0, 0x62aa725)
outgoing = [depth(site, 0x62aba3c) for site in (0x62aba3c, 0x62aba3b, 0x62aba3a)]
incoming = [displacement(ins[site], 1) - entropy_frame
            for site in (0x62aa72d, 0x62aa725, 0x62aaad0)]
assert incoming == outgoing == [0, 8, 16]
assert ins[0x62aa73d].op_str == "r14d, r9d"
assert displacement(ins[0x62aba35], 1) - 8 == displacement(ins[0x62ab72e], 0)
print(f"entropy frame_with_return={entropy_frame:#x} caller={outgoing} callee={incoming} count=r9d->r14d")
