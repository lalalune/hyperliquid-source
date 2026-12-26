"""Checker for RE-001-dboptions-log-readahead-size-115.

Run from the repository root:
    python3 research/work-items/RE-001-dboptions-log-readahead-size-115/verify.py

Checks, in order:
  1. artifact digest against provenance/artifacts.json
  2. MANIFEST.sha256 entries (hash + exactly two spaces + name)
  3. excerpt regeneration against a fresh objdump run (relative binary path)
  4. fixed samples + 3 seeded random gate spots byte-for-byte against fresh
     objdump AND the raw binary (vaddr -> file offset via PT_LOAD segments)
  5. FDE ranges in frames.txt against a fresh objdump --dwarf=frames run
  6. census reproduction (call counts and displacement totals)
  7. model constants (offsets, defaults, OptionTypeInfo map, embeds)
  8. relocation records against a fresh readelf -r run
  9. data literals against the raw binary
 10. the model test suite passes
"""

import hashlib
import json
import os
import random
import re
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
BIN = "work/hl-node-115.bin"
BIN_ABS = os.path.join(ROOT, BIN)

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

WINDOWS = [
    ("dboptions-ctor-60b2db0.objdump.txt", 0x60B2DB0, 0x60B3154),
    ("dboptions-copy-ctor-5d38750.objdump.txt", 0x5D38750, 0x5D38DA5),
    ("dboptions-options-ctor-60b3280.objdump.txt", 0x60B3280, 0x60B3B87),
    ("dboptions-assign-60c3480.objdump.txt", 0x60C3480, 0x60C3AF4),
    ("immutabledboptions-ctor-60a3b60.objdump.txt", 0x60A3B60, 0x60A4363),
    ("immutabledboptions-copy-5da6bc0.objdump.txt", 0x5DA6BC0, 0x5DA7600),
    ("builddboptions-60c2e20.objdump.txt", 0x60C2E20, 0x60C3477),
    ("static-init-60aa2b0.objdump.txt", 0x60AA2B0, 0x60B1D78),
    ("dboptions-configurable-ctor-60a47f0.objdump.txt", 0x60A47F0, 0x60A636B),
    ("configoptions-ctor-60bb890.objdump.txt", 0x60BB890, 0x60BB932),
    ("persist-60d4a00.objdump.txt", 0x60D4A00, 0x60D4B7E),
    ("persist-inner-60d2820.objdump.txt", 0x60D2820, 0x60D49D3),
    ("verify-options-60d13a0.objdump.txt", 0x60D13A0, 0x60D24EA),
    ("parse-60cfb60.objdump.txt", 0x60CFB60, 0x60D1354),
]

# (vaddr, instruction bytes) pinned by direct reads of the excerpts.
FIXED_SAMPLES = [
    (0x60B2FE9, bytes.fromhex("48c7832002000000000000")),  # ctor movq $0,0x220(%rbx)
    (0x60D4A6C, bytes.fromhex("488b8320020000")),  # outer Persist mov 0x220(%rbx),%rax
    (0x60A40C9, bytes.fromhex("488b8520020000")),  # immutable ctor mov 0x220(%rbp),%rax
    (0x60A40D0, bytes.fromhex("488983a0010000")),  # immutable ctor mov %rax,0x1a0(%rbx)
    (0x60C332F, bytes.fromhex("488b85a0010000")),  # BuildDBOptions mov 0x1a0(%rbp),%rax
    (0x60C3336, bytes.fromhex("48898320020000")),  # BuildDBOptions mov %rax,0x220(%rbx)
    (0x60AFA9C, bytes.fromhex("48c785f0b3ffffa0010000")),  # map movq $0x1a0 (log_readahead)
    (0x60BB8DB, bytes.fromhex("48c7473000000800")),  # ConfigOptions movq $0x80000,0x30(%rdi)
    (0x5D38B52, bytes.fromhex("488b8520020000")),  # copy ctor mov 0x220(%rbp),%rax
    (0x5D38B60, bytes.fromhex("48898320020000")),  # copy ctor mov %rax,0x220(%rbx)
    (0x60AF8C4, bytes.fromhex("48c78570b2ffff98010000")),  # map movq $0x198 (avoid)
    (0x60AF9B0, bytes.fromhex("48c78530b3ffff9a010000")),  # map movq $0x19a (write_dbid)
    (0x60AFB79, bytes.fromhex("48c785b0b4ffffb8010000")),  # map movq $0x1b8 (best_efforts)
    (0x60AFC6C, bytes.fromhex("48c78570b5ffffbc010000")),  # map movq $0x1bc (max_bgerror)
]

EXPECTED_CALLS = {
    0x60B2DB0: 11, 0x5D38750: 3, 0x60B3280: 6, 0x60C3480: 3,
    0x60A3B60: 6, 0x5DA6BC0: 4, 0x60C2E20: 12, 0x60D4A00: 1,
    0x60D2820: 1, 0x60D13A0: 1, 0x60CFB60: 1,
}

FAILS = []


def fail(msg):
    FAILS.append(msg)
    print("FAIL:", msg)


def segments(data):
    e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 0x36)
    segs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr = struct.unpack_from("<IIQQ", data, off)
        p_filesz = struct.unpack_from("<Q", data, off + 32)[0]
        if p_type == 1:
            segs.append((p_offset, p_vaddr, p_filesz))
    return segs


def v2o(segs, vaddr):
    for p_offset, p_vaddr, p_filesz in segs:
        if p_vaddr <= vaddr < p_vaddr + p_filesz:
            return p_offset + (vaddr - p_vaddr)
    return None


def objdump(args):
    return subprocess.run(["objdump"] + args + [BIN], cwd=ROOT,
                          capture_output=True, text=True, check=True).stdout


def parse_excerpt(path):
    """(vaddr, bytes) pairs from one objdump excerpt file.

    Long instructions wrap: the continuation line carries an address but
    no mnemonic, so its bytes are appended to the previous instruction.
    """
    out = []
    line_re = re.compile(r"^\s+([0-9a-f]+):\t((?:[0-9a-f]{2} )+)(.*)$")
    for line in open(path):
        m = line_re.match(line)
        if not m:
            continue
        b = bytes.fromhex(m.group(2).replace(" ", ""))
        if m.group(3).strip() == "":
            if out:
                prev_addr, prev_bytes = out[-1]
                out[-1] = (prev_addr, prev_bytes + b)
            continue
        out.append((int(m.group(1), 16), b))
    return out


EXPECTED_FRAMES_EXACT = ['# FDE header lines (objdump --dwarf=frames, GNU objdump 2.42) for the', '# excerpted windows, in the order of export_excerpts.py WINDOWS.', '# The static initializer 0x60aa2b0..0x60b1d78 is __static_initialization_and_destruction_0v.', '', '# DBOptions default ctor 0x60b2db0..0x60b3154 [OK]', '0075e7f8 0000000000000044 0002e5cc FDE cie=00730230 pc=00000000060b2db0..00000000060b3154', '# DBOptions copy ctor 0x5d38750..0x5d38da5 [OK]', '00730a64 000000000000004c 00000838 FDE cie=00730230 pc=0000000005d38750..0000000005d38da5', '# DBOptions(Options&) ctor 0x60b3280..0x60b3b87 [OK]', '0075e864 000000000000004c 0002e638 FDE cie=00730230 pc=00000000060b3280..00000000060b3b87', '# DBOptions::operator= 0x60c3480..0x60c3af4 [OK]', '0036c65c 000000000000002c 0036c660 FDE cie=00000000 pc=00000000060c3480..00000000060c3af4', '# ImmutableDBOptions(DBOptions&) ctor 0x60a3b60..0x60a4363 [OK]', '0075e2b4 000000000000004c 0002e088 FDE cie=00730230 pc=00000000060a3b60..00000000060a4363', '# ImmutableDBOptions copy ctor 0x5da6bc0..0x5da7600 [OK]', '007367a8 000000000000004c 0000657c FDE cie=00730230 pc=0000000005da6bc0..0000000005da7600', '# BuildDBOptions 0x60c2e20..0x60c3477 [OK]', '0075f83c 000000000000003c 0002f610 FDE cie=00730230 pc=00000000060c2e20..00000000060c3477', '# static initializer (type map) 0x60aa2b0..0x60b1d78 [OK]', '0075e774 000000000000005c 0002e548 FDE cie=00730230 pc=00000000060aa2b0..00000000060b1d78', '# DBOptionsConfigurable ctor 0x60a47f0..0x60a636b [OK]', '0075e398 0000000000000050 0002e16c FDE cie=00730230 pc=00000000060a47f0..00000000060a636b', '# ConfigOptions default ctor 0x60bb890..0x60bb932 [OK]', '0075ed24 000000000000002c 0002eaf8 FDE cie=00730230 pc=00000000060bb890..00000000060bb932', '# PersistRocksDBOptions (outer) 0x60d4a00..0x60d4b7e [OK]', '00760660 0000000000000034 00030434 FDE cie=00730230 pc=00000000060d4a00..00000000060d4b7e', '# PersistRocksDBOptions (inner) 0x60d2820..0x60d49d3 [OK]', '00760600 0000000000000038 000303d4 FDE cie=00730230 pc=00000000060d2820..00000000060d49d3', '# VerifyRocksDBOptionsFromFile 0x60d13a0..0x60d24ea [OK]', '00760588 0000000000000050 0003035c FDE cie=00730230 pc=00000000060d13a0..00000000060d24ea', '# RocksDBOptionsParser::Parse 0x60cfb60..0x60d1354 [OK]', '0076051c 0000000000000044 000302f0 FDE cie=00730230 pc=00000000060cfb60..00000000060d1354']

def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'target': 'node #115', 'work_item': 'RE-001-dboptions-log-readahead-size-115', 'task': 'RE-001', 'question': 'What field is DBOptions+0x220, the value the outer PersistRocksDBOptions copies into ConfigOptions+0x30 when non-null?', 'answer': 'DBOptions+0x220 is rocksdb::DBOptions::log_readahead_size (size_t, default 0)', 'artifact_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'catalogue': {'ctor': 'librocksdb-sys 0.11.0+8.1.1: _ZN7rocksdb9DBOptionsC1Ev', 'ctor_range': '0x60b2db0..0x60b3154', 'copy_ctor': 'librocksdb-sys 0.11.0+8.1.1: _ZN7rocksdb9DBOptionsC1ERKS_', 'copy_ctor_range': '0x5d38750..0x5d38da5', 'options_ctor': 'librocksdb-sys 0.11.0+8.1.1: _ZN7rocksdb9DBOptionsC1ERKNS_7OptionsE', 'options_ctor_range': '0x60b3280..0x60b3b87', 'assign': 'librocksdb-sys 0.11.0+8.1.1: _ZN7rocksdb9DBOptionsaSERKS_', 'assign_range': '0x60c3480..0x60c3af4', 'immutable_ctor': 'librocksdb-sys 0.11.0+8.1.1: _ZN7rocksdb18ImmutableDBOptionsC1ERKNS_9DBOptionsE', 'immutable_ctor_range': '0x60a3b60..0x60a4363', 'build_dboptions': 'librocksdb-sys 0.11.0+8.1.1: _ZN7rocksdb15BuildDBOptionsERKNS_18ImmutableDBOptionsERKNS_16MutableDBOptionsE', 'build_dboptions_range': '0x60c2e20..0x60c3477', 'type_map_builder': 'librocksdb-sys 0.11.0+8.1.1: _Z41__static_initialization_and_destruction_0v', 'type_map_builder_range': '0x60aa2b0..0x60b1d78'}, 'field_map': {'struct': 'rocksdb::DBOptions (tail +0x218..+0x290)', 'header': 'v8.1.1 include/rocksdb/options.h, declaration order', 'fields': [{'offset': '+0x218', 'size': 1, 'default': 0, 'name': 'wal_compression', 'evidence': 'mov %si,0x218(%rbx) in the default ctor writes +0x218/+0x219 together (both 0)'}, {'offset': '+0x219', 'size': 1, 'default': 0, 'name': 'atomic_flush', 'evidence': 'same 2-byte store as wal_compression'}, {'offset': '+0x21a', 'size': 1, 'default': 0, 'name': 'avoid_unnecessary_blocking_io', 'evidence': 'movb $0x0,0x21a(%rbx) in the default ctor'}, {'offset': '+0x21b', 'size': 1, 'default': 'false (header)', 'name': 'write_dbid_to_manifest', 'evidence': 'OPEN UNKNOWN: the default ctor never stores +0x21b and no code in the binary reads DBOptions+0x21b (the only 0x21b(%reg) hit is the stack slot -0x21b(%rbp))'}, {'offset': '+0x220', 'size': 8, 'default': 0, 'name': 'log_readahead_size', 'evidence': "movq $0x0,0x220(%rbx) in the default ctor; header: 'The number of bytes to prefetch when reading the log... If 0, then the prefetching is disabled.' (options.h L2389-2399)"}, {'offset': '+0x228', 'size': 16, 'default': 'null', 'name': 'file_checksum_gen_factory', 'evidence': 'movups %xmm0,0x228(%rbx) in the default ctor'}, {'offset': '+0x238', 'size': 1, 'default': 0, 'name': 'best_efforts_recovery', 'evidence': 'movb $0x0,0x238(%rbx) in the default ctor'}, {'offset': '+0x23c', 'size': 4, 'default': 2147483647, 'name': 'max_bgerror_resume_count', 'evidence': 'movl $0x7fffffff,0x23c(%rbx) in the default ctor; header default INT_MAX'}, {'offset': '+0x240', 'size': 8, 'default': 1000000, 'name': 'bgerror_resume_retry_interval', 'evidence': 'movq $0xf4240,0x240(%rbx) in the default ctor'}, {'offset': '+0x248', 'size': 1, 'default': 0, 'name': 'allow_data_in_errors', 'evidence': 'movb $0x0,0x248(%rbx) in the default ctor'}, {'offset': '+0x250', 'size': 32, 'default': '"__hostname__"', 'name': 'db_host_id', 'evidence': 'std::string built from the GOT slot 0x64fee88 (R_X86_64_RELATIVE, addend 0x4342d1 -> the string "__hostname__")'}, {'offset': '+0x270', 'size': 8, 'default': 'empty', 'name': 'checksum_handoff_file_types', 'evidence': 'zeroed by the default ctor (FileTypeSet)'}, {'offset': '+0x278', 'size': 16, 'default': 'null', 'name': 'compaction_service', 'evidence': 'shared_ptr null in the default ctor'}, {'offset': '+0x288', 'size': 1, 'default': 1, 'name': 'lowest_used_cache_tier', 'evidence': 'mov %ax,0x101... low byte 1 at +0x288 in the default ctor (kNonVolatileBlockTier)'}, {'offset': '+0x289', 'size': 1, 'default': 1, 'name': 'enforce_single_del_contracts', 'evidence': 'same store as lowest_used_cache_tier, high byte 1 at +0x289'}], 'rodata_constants': [{'address': '0x458e70', 'value': '0x00000010FFFFFFFF', 'note': 'max_open_files=-1, max_file_opening_threads=16'}, {'address': '0x4594f0', 'value': '0xFFFFFFFF00000002', 'note': 'max_background_jobs=2, max_background_compactions=-1'}, {'address': '0x459148', 'value': '0x0000025800000258', 'note': 'stats_dump_period_sec=600, stats_persist_period_sec=600'}, {'address': '0x4562b0', 'value': '[1000, 0]', 'note': 'keep_log_file_num=1000, recycle_log_file_num=0'}, {'address': '0x451490', 'value': '[0, 1048576]', 'note': 'compaction_readahead_size=0, random_access_max_buffer_size=1MB'}, {'address': '0x4517a0', 'value': '[1048576, 100]', 'note': 'max_write_batch_group_size_bytes=1MB, write_thread_max_yield_usec=100'}], 'note': 'the full default-ctor field map matches the v8.1.1 declaration order at every checkable field; the six .rodata constants above are byte-exact'}, 'configoptions_resolved_names': {'note': '#4108 left ConfigOptions +0x2c/+0x30 unnamed; this work item resolves both from v8.1.1 include/rocksdb/convenience.h L56-188, whose field order and defaults match the ctor exactly', 'fields': [{'offset': '+0x2c', 'size': 1, 'default': 255, 'name': 'sanity_level', 'evidence': 'movb $0xff,0x2c(%rdi) in the ctor; header default kSanityLevelExactMatch'}, {'offset': '+0x30', 'size': 8, 'default': 524288, 'name': 'file_readahead_size', 'evidence': 'movq $0x80000,0x30(%rdi) in the ctor; the outer Persist overwrites it with DBOptions+0x220 when non-null'}]}, 'copy_paths': [{'function': 'DBOptions copy ctor 0x5d38750', 'read': 'mov 0x220(%rbp),%rax at 0x5d38b52', 'write': 'mov %rax,0x220(%rbx) at 0x5d38b60', 'note': 'verbatim qword copy'}, {'function': 'DBOptions(const Options&) 0x60b3280', 'read': 'mov 0x220(%rbp),%rax', 'write': 'mov %rax,0x220(%rbx)', 'note': 'verbatim qword copy'}, {'function': 'DBOptions::operator= 0x60c3480', 'read': 'mov 0x220(%rbp),%rax', 'write': 'mov %rax,0x220(%rbx)', 'note': 'verbatim qword copy (2 such pairs in the function)'}, {'function': 'ImmutableDBOptions copy ctor 0x5da6bc0', 'read': 'mov 0x1a0(%rbp),%rax', 'write': 'mov %rax,0x1a0(%rbx)', 'note': 'ImmutableDBOptions+0x1a0 copied verbatim'}], 'compaction': {'function': 'ImmutableDBOptions(DBOptions&) 0x60a3b60', 'pairs': [{'src': 'DBOptions+0x220', 'dst': 'ImmutableDBOptions+0x1a0', 'read': 'mov 0x220(%rbp),%rax at 0x60a40c9', 'write': 'mov %rax,0x1a0(%rbx) at 0x60a40d0', 'field': 'log_readahead_size'}, {'src': 'DBOptions+0x228', 'dst': 'ImmutableDBOptions+0x1a8', 'field': 'file_checksum_gen_factory'}, {'src': 'DBOptions+0x238', 'dst': 'ImmutableDBOptions+0x1b8', 'field': 'best_efforts_recovery'}, {'src': 'DBOptions+0x23c', 'dst': 'ImmutableDBOptions+0x1bc', 'field': 'max_bgerror_resume_count'}, {'src': 'DBOptions+0x240', 'dst': 'ImmutableDBOptions+0x1c0', 'field': 'bgerror_resume_retry_interval'}, {'src': 'DBOptions+0x248', 'dst': 'ImmutableDBOptions+0x1c8', 'field': 'allow_data_in_errors'}, {'src': 'DBOptions+0x250', 'dst': 'ImmutableDBOptions+0x1d0', 'field': 'db_host_id'}, {'src': 'DBOptions+0x270', 'dst': 'ImmutableDBOptions+0x1f0', 'field': 'checksum_handoff_file_types'}, {'src': 'DBOptions+0x278', 'dst': 'ImmutableDBOptions+0x228', 'field': 'compaction_service'}, {'src': 'DBOptions+0x288 (byte)', 'dst': 'ImmutableDBOptions+0x1f8', 'field': 'lowest_used_cache_tier'}, {'src': 'DBOptions+0x289 (byte)', 'dst': 'ImmutableDBOptions+0x238', 'field': 'enforce_single_del_contracts'}], 'packed_bool_groups': [{'dst': '+0x197', 'bytes': ['DBOptions+0x218 wal_compression', 'DBOptions+0x219 atomic_flush', 'DBOptions+0x138 persist_stats_to_disk', 'DBOptions+0x21a avoid_unnecessary_blocking_io']}, {'dst': '+0x190', 'bytes': ['DBOptions+0x210', 'DBOptions+0x211', 'DBOptions+0x212', 'DBOptions+0x214']}, {'dst': '+0x194', 'bytes': ['DBOptions+0x215', 'DBOptions+0x216']}, {'dst': '+0x196', 'bytes': ['DBOptions+0x217']}, {'dst': '+0x158', 'bytes': ['DBOptions+0x1c0 enable_thread_tracking', 'DBOptions+0x1d0 enable_pipelined_write', 'DBOptions+0x1d1 unordered_write', 'DBOptions+0x1d2 allow_concurrent_memtable_write']}, {'dst': '+0x15c', 'bytes': ['DBOptions+0x1d3 enable_write_thread_adaptive_yield']}], 'note': 'the packed groups store the source bytes in ascending source order at ascending destination offsets (LE u32 store); the +0x197 group is built as (src21a<<24)|(src138<<16)|(src219<<8)|src218'}, 'reverse_bridge': {'function': 'rocksdb::BuildDBOptions 0x60c2e20', 'read': 'mov 0x1a0(%rbp),%rax at 0x60c332f', 'write': 'mov %rax,0x220(%rbx) at 0x60c3336', 'source': 'options_helper.cc L319: options.log_readahead_size = immutable_db_options.log_readahead_size;', 'note': 'BuildDBOptions also takes max_open_files from MutableDBOptions (L135), not from ImmutableDBOptions'}, 'persist_bridge': {'function': 'rocksdb::PersistRocksDBOptions (outer) 0x60d4a00', 'source': 'options_parser.cc L67-97', 'steps': ['ConfigOptions default ctor at rbp-0x90', 'delimiter replaced with "\\n  " (string at 0x446696)', 'invoke_prepare_options (+0x03) set to 0', 'mov 0x220(%rbx),%rax at 0x60d4a6c (rbx = DBOptions&)', 'test %rax,%rax; je skip when the value is 0', 'mov %rax,-0x60(%rbp) = ConfigOptions temp+0x30 (file_readahead_size) when non-null', 'call the inner PersistRocksDBOptions 0x60d2820'], 'source_lines': 'if (db_opt.log_readahead_size > 0) { config_options.file_readahead_size = db_opt.log_readahead_size; } (options_parser.cc L85-91)', 'note': 'the ConfigOptions temp keeps the 0x80000 default at +0x30 unless DBOptions+0x220 is non-null'}, 'verify_chain': {'steps': ['inner Persist 0x60d2820 writes the OPTIONS file, then calls VerifyRocksDBOptionsFromFile 0x60d13a0 (options_parser.cc L262-264)', 'Verify 0x60d13a0 forwards ConfigOptions+0x30 into Parse 0x60cfb60 (mov 0x30(%rbx),%rax at 0x60d144d; mov %rax,0x30(%rsp); call 0x60cfb60 at 0x60d14c8)', 'Parse 0x60cfb60 reads ConfigOptions+0x30 (mov 0x30(%r12),%rax at 0x60cfc2b) and builds the LineFileReader with it (options_parser.cc L502-504)', 'the 4-arg Parse overload stores its file_readahead_size argument into ConfigOptions+0x30 (mov %rdx,0x30(%rbx) at 0x60d0a0f)'], 'note': 'the re-read uses the bridged size: a nonzero log_readahead_size sizes the LineFileReader that re-reads the OPTIONS file just written'}, 'option_type_info': {'builder': '__static_initialization_and_destruction_0v 0x60aa2b0..0x60b1d78', 'note': 'the name -> offset map is built by the static initializer, not by the DBOptionsConfigurable ctor (0x60a47f0), which only embeds a DBOptions at +0x2d8 and an ImmutableDBOptions at +0x98', 'entries': [{'name': 'log_readahead_size', 'string': '0x43d7dc', 'lea': '0x60afa6d', 'offset': '0x1a0', 'movq': 'movq $0x1a0,-0x4c10(%rbp) at 0x60afa9c', 'match': 'equals the ImmutableDBOptions ctor dest +0x1a0'}, {'name': 'best_efforts_recovery', 'string': '0x4310fa', 'lea': '0x60afb55', 'offset': '0x1b8', 'movq': 'movq $0x1b8,-0x4b50(%rbp) at 0x60afb79', 'match': 'equals the ImmutableDBOptions ctor dest +0x1b8'}, {'name': 'max_bgerror_resume_count', 'string': '0x43d7ef', 'lea': '0x60afc36', 'offset': '0x1bc', 'movq': 'movq $0x1bc,-0x4a90(%rbp) at 0x60afc6c', 'match': 'equals the ImmutableDBOptions ctor dest +0x1bc'}, {'name': 'avoid_unnecessary_blocking_io', 'string': '0x44b4da', 'lea': '0x60af895', 'offset': '0x198', 'movq': 'movq $0x198,-0x4d90(%rbp) at 0x60af8c4', 'match': 'OPEN UNKNOWN: the ImmutableDBOptions ctor packs avoid at +0x19a, not +0x198 (+0x198 is atomic_flush)'}, {'name': 'write_dbid_to_manifest', 'string': '0x44a4ea', 'lea': '0x60af981', 'offset': '0x19a', 'movq': 'movq $0x19a,-0x4cd0(%rbp) at 0x60af9b0', 'match': "OPEN UNKNOWN: the ImmutableDBOptions ctor never reads DBOptions+0x21b; +0x19a is avoid's pack slot"}, {'name': 'max_open_files', 'string': '0x433299', 'lea': '0x60ab468', 'offset': '0x40', 'movq': 'movq $0x40,-0x4910(%rbp) at 0x60ab497', 'match': 'OPEN UNKNOWN: max_open_files is mutable (BuildDBOptions takes it from MutableDBOptions); ImmutableDBOptions+0x40 holds info_log_level'}], 'name_string': '"log_readahead_size" at 0x43d7dc is referenced exactly once binary-wide (the lea at 0x60afa6d)', 'no_entry': '"file_readahead_size" has no string in the binary (it is a ConfigOptions field, not a DBOptions one)'}, 'configurable': {'function': 'DBOptionsConfigurable ctor 0x60a47f0..0x60a636b', 'embeds': [{'offset': '+0x2d8', 'what': 'DBOptions', 'evidence': 'lea 0x2d8(%rbx),%rax at 0x60a496e; call DBOptions copy ctor 0x5d38750 at 0x60a4980'}, {'offset': '+0x98', 'what': 'ImmutableDBOptions', 'evidence': 'lea 0x98(%rbx),%rax at 0x60a495b; mov %rbp,%rdi; call ImmutableDBOptions ctor 0x60a3b60 at 0x60a4997'}]}, 'call_census': {'0x60b2db0': {'name': 'rocksdb::DBOptions::DBOptions()', 'direct_calls': ['0x5d3567a', '0x5d74d1c', '0x5e34fb3', '0x5e35694', '0x5fcf921', '0x60a43f7', '0x60c2e37', '0x60cc184', '0x60cd701', '0x60cf51b', '0x6203e02'], 'tail_jumps': [], 'qword_hits_file_offsets': []}, '0x5d38750': {'name': 'rocksdb::DBOptions::DBOptions(const DBOptions&)', 'direct_calls': ['0x5e5cfa6', '0x60a4980', '0x60a5248'], 'tail_jumps': [], 'qword_hits_file_offsets': []}, '0x60b3280': {'name': 'rocksdb::DBOptions::DBOptions(const Options&)', 'direct_calls': ['0x5d396ff', '0x5e65578', '0x5e73442', '0x5e79d2e', '0x5e81f5a', '0x6207796'], 'tail_jumps': [], 'qword_hits_file_offsets': []}, '0x60c3480': {'name': 'rocksdb::DBOptions::operator=', 'direct_calls': ['0x60c3b85', '0x60c3bd1', '0x60c3d7a'], 'tail_jumps': [], 'qword_hits_file_offsets': []}, '0x60a3b60': {'name': 'rocksdb::ImmutableDBOptions::ImmutableDBOptions(const DBOptions&)', 'direct_calls': ['0x5d855c5', '0x5e5d2dc', '0x60823c0', '0x60a440a', '0x60a4997', '0x60a526d'], 'tail_jumps': [], 'qword_hits_file_offsets': []}, '0x5da6bc0': {'name': 'rocksdb::ImmutableDBOptions::ImmutableDBOptions(const ImmutableDBOptions&)', 'direct_calls': ['0x5da895a', '0x6082420', '0x61903ce', '0x61a0eff'], 'tail_jumps': [], 'qword_hits_file_offsets': []}, '0x60c2e20': {'name': 'rocksdb::BuildDBOptions', 'direct_calls': ['0x5d48922', '0x5d5878f', '0x5d69a88', '0x5d71b79', '0x5d72361', '0x5d73283', '0x5d753be', '0x5d858aa', '0x5e427fb', '0x5e5af6b', '0x5e5c2f8', '0x60a24f8'], 'tail_jumps': [], 'qword_hits_file_offsets': []}, '0x60d4a00': {'name': 'rocksdb::PersistRocksDBOptions (outer)', 'direct_calls': ['0x5d71c00'], 'tail_jumps': [], 'qword_hits_file_offsets': []}, '0x60d2820': {'name': 'rocksdb::PersistRocksDBOptions (inner)', 'direct_calls': ['0x60d4aa3'], 'tail_jumps': [], 'qword_hits_file_offsets': []}, '0x60d13a0': {'name': 'rocksdb::RocksDBOptionsParser::VerifyRocksDBOptionsFromFile', 'direct_calls': ['0x60d44a4'], 'tail_jumps': [], 'qword_hits_file_offsets': []}, '0x60cfb60': {'name': 'rocksdb::RocksDBOptionsParser::Parse', 'direct_calls': ['0x60d14c8'], 'tail_jumps': [], 'qword_hits_file_offsets': []}}, 'displacement_census': {'range': '0x5c00000..0x6400000 (RocksDB .text)', 'method': 'positive displacements only, grouped by FDE; a negative -0x220(%rbp) is a stack slot, not a field', 'disp_0x220': {'instructions': 633, 'functions': 232}, 'disp_0x1a0': {'instructions': 681, 'functions': 288}, 'note': 'most hits belong to unrelated structs that share the displacement; the DBOptions/ImmutableDBOptions-typed sites are the ones pinned in this packet'}, 'literals': {'log_readahead_size_string': '0x43d7dc (18 bytes + NUL)', 'persist_delimiter': '"\\n  " (0x0a, 0x20, 0x20) at 0x446696', 'hostname_default': '"__hostname__" at 0x4342d1 (GOT 0x64fee88, R_X86_64_RELATIVE addend 0x4342d1)', 'max_manifest_file_size_string': '"max_manifest_file_size" at 0x44a4d3'}, 'model': {'file': 'tools/dboptions_log_readahead_size_115.py', 'checks': 'defaults, verbatim copies, immutable compaction both directions, Persist bridge, Parse/Verify round trip, OptionTypeInfo lookups, Configurable embeds'}, 'tests': {'file': 'tests/test_dboptions_log_readahead_size_115.py'}, 'corrections': ['#4108 left ConfigOptions +0x2c/+0x30 unnamed and DBOptions+0x220 open; this work item resolves all three: +0x2c is sanity_level (0xff), +0x30 is file_readahead_size (0x80000), +0x220 is log_readahead_size (0)', '#4108 described the outer Persist delimiter as "\\n " (one space); the raw bytes at 0x446696 are "\\n  " (newline + two spaces), matching options_parser.cc L79', 'the DBOptions OptionTypeInfo map is built by the static initializer __static_initialization_and_destruction_0v (0x60aa2b0..0x60b1d78), not by the DBOptionsConfigurable ctor'], 'open_unknowns': ['DBOptions+0x21b (write_dbid_to_manifest per the v8.1.1 header): never stored by the default ctor, never read by any code in the binary; whether it is a real field left unwritten or padding in this build is unresolved', 'OptionTypeInfo offset for avoid_unnecessary_blocking_io is 0x198, but the ImmutableDBOptions ctor packs avoid at +0x19a (+0x198 is atomic_flush, +0x199 is persist_stats_to_disk)', 'OptionTypeInfo offset for write_dbid_to_manifest is 0x19a, but the ImmutableDBOptions ctor never reads DBOptions+0x21b and BuildDBOptions does not copy the field at all', 'OptionTypeInfo offset for max_open_files is 0x40, but max_open_files is mutable (BuildDBOptions takes it from MutableDBOptions) and ImmutableDBOptions+0x40 holds info_log_level']}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_RELOCATIONS_EXACT = ['# Relocation entries (readelf -r work/hl-node-115.bin) for the slots this', '# work item pins. The db_host_id default string lives behind a GOT slot:', '# the DBOptions default ctor loads the pointer from 0x64fee88 (see the', '# ctor excerpt, mov 0x64fee88(%rip) region) and the relocation resolves it', '# to the .rodata string "__hostname__" at 0x4342d1.', '0000064fee88  000000000008 R_X86_64_RELATIVE                    4342d1', '', '# No relocation backs the "log_readahead_size" name string: it is a plain', '# .rodata string at 0x43d7dc (18 bytes + NUL), referenced exactly once', '# binary-wide by the lea at 0x60afa6d in the static initializer.', '# Likewise the ConfigOptions delimiter literals (";" at 0x43d5c7,', '# "\\n  " at 0x446696) are plain .rodata with no relocations.']

def relocations_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_RELOCATIONS_EXACT else 'relocations.txt'

def main():
    _exact_dir = os.path.dirname(os.path.abspath(__file__))
    if frames_exact_mismatch(open(os.path.join(_exact_dir, 'frames.txt')).read().splitlines()):
        raise AssertionError('frames.txt exact mismatch')
    if records_exact_mismatch(json.load(open(os.path.join(_exact_dir, 'records.json')))):
        raise AssertionError('records.json exact mismatch')
    if relocations_exact_mismatch(open(os.path.join(_exact_dir, 'relocations.txt')).read().splitlines()):
        raise AssertionError('relocations.txt exact mismatch')
    data = open(BIN_ABS, "rb").read()
    segs = segments(data)

    # 1. artifact digest
    art = json.load(open(os.path.join(ROOT, "provenance", "artifacts.json")))
    want = None
    for a in art.get("files", []):
        if a.get("path") == "artifacts/node/115/hl-node":
            want = a.get("sha256")
    if want != DIGEST:
        fail("provenance digest mismatch: %r" % want)
    if hashlib.sha256(data).hexdigest() != DIGEST:
        fail("binary digest mismatch")

    # 2. manifest
    manifest = open(os.path.join(HERE, "MANIFEST.sha256")).read().splitlines()
    for line in manifest:
        if not line.strip():
            continue
        m = re.match(r"^([0-9a-f]{64})  (.+)$", line)
        if not m:
            fail("manifest line malformed: %r" % line)
            continue
        path = os.path.join(HERE, m.group(2))
        if not os.path.exists(path):
            fail("manifest file missing: " + m.group(2))
            continue
        actual = hashlib.sha256(open(path, "rb").read()).hexdigest()
        if actual != m.group(1):
            fail("manifest hash mismatch: " + m.group(2))

    # 3. excerpt regeneration
    for name, start, stop in WINDOWS:
        fresh = objdump(["-d", "--start-address=" + hex(start),
                         "--stop-address=" + hex(stop)])
        saved = open(os.path.join(HERE, name)).read()
        if fresh != saved:
            fail("excerpt mismatch on regeneration: " + name)

    # 4. fixed samples + seeded random gate spots vs objdump AND raw binary
    excerpts = []
    for name, _s, _e in WINDOWS:
        excerpts += parse_excerpt(os.path.join(HERE, name))
    by_addr = dict(excerpts)
    samples = list(FIXED_SAMPLES)
    rng = random.Random(115)
    picks = rng.sample(excerpts, 3)
    samples += [(a, b) for a, b in picks]
    for vaddr, expect in samples:
        off = v2o(segs, vaddr)
        if off is None:
            fail("no file offset for %#x" % vaddr)
            continue
        if data[off:off + len(expect)] != expect:
            fail("raw binary mismatch at %#x" % vaddr)
        if by_addr.get(vaddr) != expect:
            fail("excerpt mismatch at %#x" % vaddr)
    print("gate spots: " + ", ".join(hex(a) for a, _b in picks))

    # 5. FDE ranges
    frames = objdump(["--dwarf=frames"])
    fdes = {}
    for m in re.finditer(r"FDE cie=\S+ pc=([0-9a-f]+)\.\.([0-9a-f]+)", frames):
        fdes[int(m.group(1), 16)] = int(m.group(2), 16)
    for name, start, stop in WINDOWS:
        if fdes.get(start) != stop:
            fail("FDE mismatch for %s: %#x..%#x" % (name, start, stop))
    # frames.txt lines must all appear in the fresh frames output.
    for line in open(os.path.join(HERE, "frames.txt")):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line not in frames:
            fail("frames.txt line missing from fresh frames: " + line[:60])

    # 6. census reproduction
    sys.path.insert(0, HERE)
    import census as C
    calls, tails, hits, _slots = C.scan()
    for t, want_n in EXPECTED_CALLS.items():
        if len(calls[t]) != want_n:
            fail("calls for %#x != %d: %d" % (t, want_n, len(calls[t])))
    if any(tails.values()) or any(hits.values()):
        fail("unexpected tail jumps or qword hits")
    totals, by_func = C.disp_census()
    if totals[0x220] != 633 or len(by_func[0x220]) != 232:
        fail("disp 0x220 census != 633/232: %d/%d"
             % (totals[0x220], len(by_func[0x220])))
    if totals[0x1A0] != 681 or len(by_func[0x1A0]) != 288:
        fail("disp 0x1a0 census != 681/288: %d/%d"
             % (totals[0x1A0], len(by_func[0x1A0])))

    # 7. model constants
    sys.path.insert(0, os.path.join(ROOT, "tools"))
    import dboptions_log_readahead_size_115 as model
    if model.LOG_READAHEAD_SIZE_OFFSET != 0x220:
        fail("model DBOptions offset wrong")
    if model.LOG_READAHEAD_SIZE_IMMUTABLE_OFFSET != 0x1A0:
        fail("model ImmutableDBOptions offset wrong")
    if model.LOG_READAHEAD_SIZE_DEFAULT != 0:
        fail("model default wrong")
    if model.CONFIGOPTIONS_FILE_READAHEAD_SIZE_DEFAULT != 0x80000:
        fail("model ConfigOptions +0x30 default wrong")
    if model.CONFIGOPTIONS_SANITY_LEVEL_DEFAULT != 0xFF:
        fail("model ConfigOptions +0x2c default wrong")
    if model.OPTION_TYPE_INFO.get("log_readahead_size") != 0x1A0:
        fail("model map log_readahead_size wrong")
    if model.OPTION_TYPE_INFO.get("best_efforts_recovery") != 0x1B8:
        fail("model map best_efforts_recovery wrong")
    if model.OPTION_TYPE_INFO.get("max_bgerror_resume_count") != 0x1BC:
        fail("model map max_bgerror_resume_count wrong")
    if model.CONFIGURABLE_DBOFFSET != 0x2D8:
        fail("model Configurable DBOptions embed wrong")
    if model.CONFIGURABLE_IMMUTABLE_OFFSET != 0x98:
        fail("model Configurable ImmutableDBOptions embed wrong")
    if len(model.OPEN_UNKNOWNS) != 4:
        fail("model open unknowns != 4")
    if model.DBOptions().write_dbid_to_manifest is not None:
        fail("model +0x21b should be unwritten (None)")

    # 8. relocation records
    relocs = subprocess.run(["readelf", "-r", BIN_ABS], capture_output=True,
                            text=True, check=True).stdout
    if ("0000064fee88  000000000008 R_X86_64_RELATIVE                    "
            "4342d1") not in relocs:
        fail("relocation record missing: db_host_id GOT slot 0x64fee88")

    # 9. data literals
    def lit(vaddr, want_bytes, what):
        off = v2o(segs, vaddr)
        if off is None or data[off:off + len(want_bytes)] != want_bytes:
            fail("literal wrong: " + what)
    lit(0x458E70, struct.pack("<Q", 0x00000010FFFFFFFF),
        "max_open_files/max_file_opening_threads at 0x458e70")
    lit(0x4594F0, struct.pack("<Q", 0xFFFFFFFF00000002),
        "max_background_jobs/compactions at 0x4594f0")
    lit(0x459148, struct.pack("<Q", 0x0000025800000258),
        "stats periods at 0x459148")
    lit(0x451490, struct.pack("<QQ", 0, 1048576),
        "compaction_readahead/random_access at 0x451490")
    lit(0x4517A0, struct.pack("<QQ", 1048576, 100),
        "write batch group/yield at 0x4517a0")
    lit(0x446696, b"\n  ", "persist delimiter at 0x446696")
    lit(0x43D7DC, b"log_readahead_size\x00", "name string at 0x43d7dc")
    lit(0x4342D1, b"__hostname__\x00", "db_host_id default at 0x4342d1")
    lit(0x44B4DA, b"avoid_unnecessary_blocking_io\x00", "avoid name string")
    lit(0x44A4EA, b"write_dbid_to_manifest\x00", "write_dbid name string")
    lit(0x4310FA, b"best_efforts_recovery\x00", "best_efforts name string")
    lit(0x43D7EF, b"max_bgerror_resume_count\x00", "max_bgerror name string")
    lit(0x433299, b"max_open_files\x00", "max_open_files name string")

    # 10. model tests
    out = subprocess.run([sys.executable,
                          os.path.join(ROOT, "tests",
                                       "test_dboptions_log_readahead_size_115.py")],
                         capture_output=True, text=True)
    if out.returncode != 0 or "tests passed" not in out.stdout:
        fail("model tests failed: " + out.stdout + out.stderr)

    if FAILS:
        print("%d CHECK(S) FAILED" % len(FAILS))
        return 1
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
