"""Static evidence for the RE-005 gate-postcheck packet.

Answers, for the authenticated hl-node 115 artifact only
(open edge 4 of RE-005-node115-key-consumers, PR #2604):

1.  The gate bodies gate_c (0x2cb6500) and gate_a (0x2aeaef0)
    manufacture a key pair at the embedded record's
    +0x78/+0x80, check it through a log-only lookup, and
    return an outcome byte in al through a single ret.  What
    do the gates' later phases do with the record after
    those checks - in particular the merged pair, which is
    loaded once more late in each gate (gate_c 0x2cbb0ba /
    0x2cbb0c3, gate_a 0x2aefb11 / 0x2aefb29), and the
    sub-object at +0x90, whose address is taken at gate_c
    0x2cb6b4e / 0x2cb715f (gate_a 0x2aeb52e / 0x2aebb3f)?
2.  What determines the returned outcome byte in the later
    phases: which conditions set it, on which arms, and
    through which channels (return register, the record's
    own state bytes at +0x71 and +0x120)?

Method: both gates are censused completely for bracket
accesses through the record register rbx; the four relative
jump tables each gate dispatches through (entry byte +0x71,
sub-state bytes +0xd0, +0xad0 and +0x120) are read through
the section table; the exit funnel is derived by scanning
every jump whose target lands in the epilogue span; the
post-check direct callees that receive the record or its
sub-objects are pinned by address and byte pattern; every
string is re-read through the section table on each run.
The two gates (22 KB each) are hash- and pin-pinned only;
the six smaller post-check callees (955 B and below, plus
the 1,820 B builder and the 1,136 B phase callee) are
exported in full.
"""

import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from artifacts import ROOT  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

TARGET = ROOT / 'artifacts' / 'node' / '115' / 'hl-node'
TARGET_SIZE = 105896032
TARGET_SHA256 = ('a6e2897cd051213d004802deca416e8eca62b7a8278'
                 'fa39f249e98c3867b5301')
WORK_ITEM = 'RE-005-node115-gate-postcheck'
OUT = ROOT / 'research' / 'work-items' / WORK_ITEM
SNAPSHOT = '<authenticated-node115>'

OWNERS = {
    'gate_c': ('0x2cb6500', '0x2cbbbdf',
               '62835f8a447ea034c30a4fa0663abad74226444817882'
               'c469f883d7d92e4a8d0'),
    'gate_a': ('0x2aeaef0', '0x2af0654',
               'd1b4e3ecb40fb4027b69240f48eacf2de2cf5f7e8c3ae'
               '5c0e6910a784fdcce29'),
    'checker_a': ('0x2c7f360', '0x2c7f71b',
                  'ff59e02e9d3e078985ba6e3b58d8f64f3a6ed5171f2'
                  '120d314cbb5a3c744daed'),
    'checker_b': ('0x2c7fa40', '0x2c7fd80',
                  'c2dd071311e360249b28d2cacda998b6727b2e1d57a'
                  '74ebde965c96325b6c6fa'),
    'drop_pair': ('0x2ca0790', '0x2ca0818',
                  '822e344d7f1a38846b7da399bcf1728c8358ece0d2'
                  'a2f8865ab7ad5b4b395dff'),
    'drop_ad0': ('0x2c901a0', '0x2c90377',
                 'dc731c80a04136974157e79d914b0ff4cb92b0a727'
                 'e09fba107ed5b5a825cfd1'),
    'builder_11c': ('0x2d47710', '0x2d47e2c',
                    '65d0f8b4c398983ab6c076e052b826b2b88b8b2662'
                    '89b5b56de797dcf204997f'),
    'phase90_call': ('0x26e11f0', '0x26e1660',
                     '3a81c61eebd3b384556fad90d718eabb5047a7eaf'
                     '5968c34e807c62f626733d9'),
}
EXPORTED = ('checker_a', 'checker_b', 'drop_pair', 'drop_ad0',
            'builder_11c', 'phase90_call')

FRAMES = {'builder_11c': {'cie': {'bytes_hex': '1c00000000000000017a504c5200017810079b11244b051b1b0c070890010000',
                         'va': '0x103d604'},
                 'fde': {'bytes_hex': '5000000098f6150070aaba011c0700000477e90dff410e10420e18420e20420e28420e30410e38470ed00483078c068d058e048f03860203a2030e38410e30420e28420e20420e18420e10410e08410ed0040000',
                         'va': '0x119cc98'}},
 'checker_a': {'cie': {'bytes_hex': '1c00000000000000017a504c5200017810079b11244b051b1b0c070890010000',
                       'va': '0x103d604'},
               'fde': {'bytes_hex': '50000000700e1500e80eaf01bb0300000433240eff410e10420e18420e20420e28420e30410e38470ec00283078c068d058e048f03860203db020e38410e30420e28420e20420e18420e10410e08410ec0020000',
                       'va': '0x118e470'}},
 'checker_b': {'cie': {'bytes_hex': '1c00000000000000017a504c5200017810079b11244b051b1b0c070890010000',
                       'va': '0x103d604'},
               'fde': {'bytes_hex': '50000000fc0e15003c15af01400300000417240eff410e10420e18420e20420e28420e30410e38440ea00183078c068d058e048f03860203e5010e38410e30420e28420e20420e18420e10410e08410ea0010000',
                       'va': '0x118e4fc'}},
 'drop_ad0': {'cie': {'bytes_hex': '1c00000000000000017a504c5200017810079b11244b051b1b0c070890010000',
                      'va': '0x103d604'},
              'fde': {'bytes_hex': '38000000a03e1500f8ecaf01d701000004270c0eff420e10410e18410e2083038e0202a50e18410e10420e08460e20440e18410e10420e08410e2000',
                      'va': '0x11914a0'}},
 'drop_pair': {'cie': {'bytes_hex': '1c00000000000000017a504c5200017810079b11244b051b1b0c070890010000',
                       'va': '0x103d604'},
               'fde': {'bytes_hex': '380000003871150050c0b0018800000004aff30dff420e10410e18410e2083038e0202480e18410e10420e08430e20440e18410e10420e08410e2000',
                       'va': '0x1194738'}},
 'gate_a': {'cie': {'bytes_hex': '1c00000000000000017a504c5200017810079b11244b051b1b0c070890010000',
                    'va': '0x103d604'},
            'fde': {'bytes_hex': '6400000098ef130050e996016457000004d72b0eff410e10420e18420e20420e28420e30410e38470eb8204f0eb8404f0eb8604f0eb880014f0ee08d0183078c068d058e048f0386020307530e38410e30420e28420e20420e18420e10410e08410ee08d01000000',
                    'va': '0x117c598'}},
 'gate_c': {'cie': {'bytes_hex': '1c00000000000000017a504c5200017810079b11244b051b1b0c070890010000',
                    'va': '0x103d604'},
            'fde': {'bytes_hex': '64000000dc9215001cfcb101df56000004a3ed0dff410e10420e18420e20420e28420e30410e38470eb8204f0eb8404f0eb8604f0eb880014f0ee08d0183078c068d058e048f0386020391520e38410e30420e28420e20420e18420e10410e08410ee08d01000000',
                    'va': '0x11968dc'}},
 'phase90_call': {'cie': {'bytes_hex': '1c00000000000000017a504c5200017810079b11244b051b1b0c070890010000',
                          'va': '0x103d604'},
                  'fde': {'bytes_hex': '50000000e4420f0004f95a01700400000467e10fff410e10420e18420e20420e28420e30410e38440e800183078c068d058e048f03860203e3030e38410e30420e28420e20420e18420e10410e08410e80010000',
                          'va': '0x11318e4'}}}
COPY_SLOT = 0x64DF508
STATE_SLOT = 0x64E0918

# The four relative jump tables each gate dispatches
# through.  Byte counts are bounded by the neighbouring
# table (entry -> sub_d0 -> sub_ad0 -> sub_120 in .rodata):
# gate_c 5 / 9 / 32 / 5 entries, gate_a 5 / 9 / 28 / 5.
TABLES_SPEC = {
    'gate_c': {
        'entry': {'base': 0x60BB44, 'count': 5,
                  'byte_site': 0x2CB6555, 'byte': '+0x71'},
        'sub_d0': {'base': 0x60BB58, 'count': 9,
                   'byte_site': 0x2CB6B47, 'byte': '+0xd0'},
        'sub_ad0': {'base': 0x60BB7C, 'count': 32,
                    'byte_site': 0x2CB6B71, 'byte': '+0xad0'},
        'sub_120': {'base': 0x60BBFC, 'count': 5,
                    'byte_site': 0x2CB67E9, 'byte': '+0x120'},
    },
    'gate_a': {
        'entry': {'base': 0x6041EC, 'count': 5,
                  'byte_site': None, 'byte': '+0x71'},
        'sub_d0': {'base': 0x604200, 'count': 9,
                   'byte_site': None, 'byte': '+0xd0'},
        'sub_ad0': {'base': 0x604224, 'count': 28,
                    'byte_site': None, 'byte': '+0xad0'},
        'sub_120': {'base': 0x604294, 'count': 5,
                    'byte_site': None, 'byte': '+0x120'},
    },
}

# Epilogue spans: the first epilogue instruction and the
# single ret of each gate.
EPILOGUES = {
    'gate_c': (0x2CBB7C3, 0x2CBB7E8),
    'gate_a': (0x2AF0229, 0x2AF024E),
}
# gate_c also has one entry into the shared exit tail above
# the epilogue (the r14 checker phase jumps to 0x2cb802d).
SHARED_TAIL = {'gate_c': 0x2CB802D}

# Post-check direct callees that receive the record or one
# of its sub-objects (gate_c), and the mirrored sites in
# gate_a.  Derived from each gate's full direct-call map.
POSTCHECK_CALLS = {
    'gate_c': {
        '0x2cb69b2': '0x2d47710',
        '0x2cb6ac0': '0x26e11f0',
        '0x2cb6bad': '0x2c901a0',
        '0x2cb9985': '0x2ca0790',
        '0x2cb9923': '0x2c7f360',
        '0x2cbb490': '0x2c7fa40',
        '0x2cbb717': '0x2c7f360',
        '0x2cbb76d': '0x2ca0790',
        '0x2cbbba3': '0x2c901a0',
    },
    'gate_a': {
        '0x2aefade': '0x2abd600',
        '0x2aefef6': '0x2a91280',
        '0x2af017d': '0x2a90a50',
        '0x2af01d3': '0x2abc7e0',
    },
}

# Byte pins: (address, length) per gate; the expected bytes
# are generated into GENERATED['pins'] and re-checked on
# every run.
PIN_SITES = {
    'gate_c': [
        (0x2CB654D, 5), (0x2CB6555, 4), (0x2CB6567, 5),
        (0x2CB67B8, 5), (0x2CB67E4, 5), (0x2CB6912, 7),
        (0x2CB6927, 7), (0x2CB6939, 6), (0x2CB6973, 7),
        (0x2CB6A3B, 7), (0x2CB6AC0, 5), (0x2CB6B47, 7),
        (0x2CB6B4E, 7), (0x2CB6B6C, 5), (0x2CB6BA0, 5),
        (0x2CB6BA5, 3), (0x2CB6BA8, 5), (0x2CB6BAD, 5),
        (0x2CB6BC7, 6), (0x2CB6BD6, 5), (0x2CB6BDF, 7),
        (0x2CB715F, 7), (0x2CBB069, 7), (0x2CBB07F, 3),
        (0x2CBB0B4, 4), (0x2CBB0BA, 4), (0x2CBB0C3, 7),
        (0x2CBB0CC, 6), (0x2CBB0D2, 4), (0x2CBB0DB, 5),
        (0x2CBB0E6, 7), (0x2CBB0ED, 4), (0x2CBB490, 5),
        (0x2CBB495, 3), (0x2CBB497, 6), (0x2CBB6F1, 8),
        (0x2CBB701, 7), (0x2CBB717, 5), (0x2CBB71C, 2),
        (0x2CBB71E, 6), (0x2CBB76D, 5), (0x2CBB7C3, 2),
        (0x2CBB7C7, 2), (0x2CBB7C9, 5), (0x2CBB7CE, 2),
        (0x2CBB7D0, 2), (0x2CBB7D4, 3), (0x2CBB837, 7),
        (0x2CBB849, 7), (0x2CB9923, 5), (0x2CB992C, 4),
        (0x2CB9937, 5), (0x2CB9985, 5), (0x2CB9996, 7),
        (0x2CB99A5, 2), (0x2CB99A7, 5), (0x2CB802B, 2),
        (0x2CB802D, 3), (0x2CB8034, 5), (0x2CBBB9B, 3),
        (0x2CBBBC7, 4), (0x2CBBBCE, 5),
    ],
    'gate_a': [
        (0x2AEB52E, 7), (0x2AEBB3F, 7), (0x2AEFADE, 5),
        (0x2AEFEF6, 5), (0x2AF017D, 5), (0x2AF0184, 6),
        (0x2AF01D3, 5), (0x2AF0229, 2), (0x2AF022D, 2),
        (0x2AF022F, 5), (0x2AF0234, 2), (0x2AF023A, 3),
        (0x2AEFB11, 4), (0x2AEFB1F, 3), (0x2AEFB29, 7),
        (0x2AEFB32, 6), (0x2AEFB38, 4), (0x2AEFB41, 5),
        (0x2AEE477, 5), (0x2AEE46D, 6), (0x2AEE466, 7),
        (0x2AECA14, 5),
    ],
}

STRINGS = {
    'naive_dt_panic': (0x465AB7, 43,
                       'Local time out of range for `NaiveDateTime`'),
    'display_panic': (0x4676BB, 55,
                      'a Display implementation returned an error '
                      'unexpectedly'),
}

PHASE_MAP = {
    'entry_dispatch': {'byte': '+0x71', 'gate_c_table': '0x60bb44',
                       'gate_a_table': '0x6041ec', 'arms': 5},
    'sub_dispatches': {
        '+0xd0': {'gate_c_table': '0x60bb58',
                  'gate_a_table': '0x604200', 'arms': 9},
        '+0xad0': {'gate_c_table': '0x60bb7c',
                   'gate_a_table': '0x604224',
                   'gate_c_arms': 32, 'gate_a_arms': 28},
        '+0x120': {'gate_c_table': '0x60bbfc',
                   'gate_a_table': '0x604294', 'arms': 5},
    },
    'outcome_byte': '+0x120',
    'next_state_byte': '+0x71',
    'gate_c_ret': '0x2cbb7e8',
    'gate_a_ret': '0x2af024e',
}

FINDINGS = [
    'the gates are multi-entry state machines: the prologue '
    'dispatches on byte [rbx+0x71] through the relative table '
    'at 0x60bb44 in gate_c (0x6041ec in gate_a), exactly five '
    'arms, and three more dispatches live inside - byte '
    '[rbx+0xd0] (table 0x60bb58, 9 arms), byte [rbx+0xad0] '
    '(table 0x60bb7c, 32 arms in gate_c against 28 at '
    '0x604224 in gate_a) and byte [rbx+0x120] (table '
    '0x60bbfc, 5 arms).  Every exit writes the next outer '
    'state back to +0x71 (3 or 4 on the checker exits, 4 on '
    'the wide-phase exit, 1 on the return-0 exit, 2 on the '
    'unwind path), so one call advances the machine and the '
    'caller re-invokes it',
    'the late pair loads are the unwind path\'s free, not a '
    'second consumption: gate_c loads [rbx+0x78] at '
    '0x2cbb0ba and [rbx+0x80] at 0x2cbb0c3 exactly once more, '
    'inside a landing-pad block, guarded by flag byte '
    '[rbx+0x74] != 0 and length > 0, and calls the dealloc '
    'slot 0x64df4a0 on (pointer, length).  The flag is set '
    'on the normal path at 0x2cb6bc7 (word [rbx+0x73] = '
    '0x100) immediately before the pair is (re)built at '
    '+0x78 and cleared after the free; gate_a mirrors the '
    'free at 0x2aefb11/0x2aefb29 with a sentinel-and-zero '
    'test in place of the signed test.  The full rbx census '
    'shows these are the only loads of +0x78/+0x80 besides '
    'the lookup arguments at 0x2cb68f6/0x2cb68fa',
    'the +0x90 address-takes set up the +0xd0 sub-machine: '
    'at entry state 4 (0x2cb6b40) and again inside its '
    'state-0 arm (0x2cb715f) the gate loads the state byte '
    '[rbx+0xd0], takes r15 = &[rbx+0xd0] and r13 = '
    '&[rbx+0x90] and dispatches through the +0xd0 table; '
    'the arms process the +0x90 sub-object through r13 - a '
    'direct call 0x26e11f0 (rsi = r15, rdx = r13, r8 = 1) '
    'at 0x2cb6ac0, an insert through slot 0x64e0ec0 into '
    '&[rbx+0xc0] at 0x2cb6adf, and an element free loop - '
    'while the state-3 arm (0x2cb6b65) instead spills '
    '&[rbx+0xad0] to [rsp+0x50] and &[rbx+0xd8] to '
    '[rsp+0x78] and dispatches the 32-state +0xad0 machine',
    'after the key lookup the gate dispatches on the '
    'outcome byte [rbx+0x11c]: the == 2 arm (tag nonzero) '
    'and every != 1 arm land at 0x2cb6ba0, which writes '
    'outcome 1 to the record byte at +0x120 - through the '
    '&[rbx+0x120] pointer both merge paths spill to '
    '[rsp+0x18] (0x2cb67b8, 0x2cb67e4) - destroys the '
    '+0xad0 sub-object (direct call 0x2c901a0 at '
    '0x2cb6bad), sets the +0x74 ownership flag and rebuilds '
    'the +0x78 pair from the +0x48 triple (movdqu '
    '[rbx+0x48] -> [rbx+0x78] at 0x2cb6bd6, [rbx+0x88] = '
    '[rbx+0x58] at 0x2cb6bdf).  The == 1 arm instead '
    'allocates a 0x30-byte refcounted block (alloc slot '
    '0x64df480 at 0x2cb6939), stores it at [rbx+0xa0], '
    'calls builder 0x2d47710 on a stack descriptor '
    '(0x2cb69b2) and writes the double bits '
    '0x403e000000000000 (30.0) at [rbx+0xa8] with '
    '[rbx+0xb0..+0xc0] zeroed',
    'the returned byte is decided by an exit funnel over '
    'the single ret (gate_c 0x2cbb7e8): (i) the +0x120 '
    'state-4 arm enters at 0x2cbb708 and calls checker '
    '0x2c7f360 on &[rbx+0x150] with the saved context '
    'pointer as rsi; nonzero writes outcome 4 to +0x120, '
    'sets +0x71 = 3 and returns 1, while zero continues '
    'through the [rbx+0x1e0]/[rbx+0x1d8] tag checks, the '
    '+0x168/+0x170 refcount drop, destructor 0x2ca0790 on '
    '&[rbx+0x178], the +0x138 pair free and the +0xd8 pair '
    'free into the global-state phase at 0x2cbb0e6; a '
    'second flow reaches the same call after copying '
    '[rbx+0x130] to [rbx+0x150] and zeroing [rbx+0x1e0] '
    '(0x2cbb6f1).  (ii) the +0x120 state-3 arm calls '
    'checker 0x2c7fa40 on &[rbx+0x128] (0x2cbb481) with '
    'the context pointer; bit 0 set writes outcome 3 to '
    '+0x120, +0x71 = 3, returns 1',
    'the remaining funnel entries: (iii) a wide phase '
    '(record fields up to +0x2a1f, stack copies of 0x138 '
    'and 0x7f0 bytes) exits when its r12 == 2, writing '
    'byte 4 through the [rsp+0x50] spill and byte 3 '
    'through the [rsp+0x20] spill, setting +0x71 = 4 and '
    'returning 1 (0x2cb801d-0x2cb8034); the r14 checker '
    'phase\'s nonzero arm enters the same tail mid-way at '
    '0x2cb802d (byte 4 through the [rsp+0x20] spill it '
    'just loaded, after writing byte 3 through its own '
    'r15 at 0x2cb992c).  (iv) the return-0 exit is that '
    'same phase\'s zero arm: after the +0xf8/+0x100 group '
    'is dropped (0x2ca0790 on &[rbx+0x100], call '
    '0x2ca3ab0) it writes byte 1 through r15 (0x2cb998a), '
    'sets [rbx+0xd0] = 1, clears the word at +0x73, sets '
    '+0x71 = 1 and returns 0 (0x2cb99a7) - the only zero '
    'return in the body; the shaper then drops the record',
    'precise negative: which record bytes the [rsp+0x50] '
    'and [rsp+0x20] spills name on funnel entries (iii) '
    'is not statically decidable from the gate body - '
    'both slots are redefined with unrelated values in '
    'other phases ([rsp+0x50] holds &[rbx+0x78] at '
    '0x2cb67d6 and 0x2cb67f4 and stack-copy addresses in '
    'the wide phase; [rsp+0x20] holds r15 saves at '
    '0x2cb7014/0x2cb746f and an xmm spill at 0x2cb6c02).  '
    'The values written (4 and 3), the guards, the +0x71 '
    'writes and the return bytes are pinned; the two '
    'store targets are not.  The unwind pad\'s byte-2 '
    'store through [rsp+0x20] at 0x2cbb07f has the same '
    'boundary',
    'the unwind path writes outcome 2 and +0x71 = 2: the '
    'landing pads set the +0xad0 state byte ([rbx+0xad0] '
    '= 2 at 0x2cbb069), free the +0x118/+0x120 pair, '
    'destroy the +0xd8 object (0x2ca1ca0) and the +0x120 '
    'object (0x2ca14a0 at 0x2cbb087), free the '
    'manufactured pair under its +0x74 flag, and the '
    'shared tail at 0x2cbbba8 frees the +0x48 pair under '
    'its +0x73 flag, writes byte 2 to +0x120 (0x2cbbb9b), '
    'sets +0x71 = 2 (0x2cbbbc7) and resumes the unwind '
    '(_Unwind_Resume at 0x2cbbbce) - it never reaches the '
    'ret',
    'the global-state phase at 0x2cbb0e6 (entered from '
    '0x2cb707a, 0x2cbb7a9 and 0x2cbb7be) is the same '
    'lazy-init machinery as the early phase: it loads the '
    'global through slot 0x64e0918, tests [global+0x50], '
    'and on the unset arm completes the initialisation '
    'through slot 0x64df9f0 with the .data.rel.ro '
    'descriptor statics at 0x644da18/0x644da30 as '
    'arguments.  The post-check phases also contain '
    'date/time conversion blocks whose failure paths '
    'reference the .rodata messages at 0x465ab7 and '
    '0x4676bb',
    'gate_a mirrors the funnel with the same values: its '
    'epilogue (0x2af0229-0x2af024e) is entered from '
    '0x2aefefd (checker 0x2a91280, bit-0 test, outcome 3), '
    '0x2af0184 (checker 0x2a90a50, zero test, outcome 4), '
    '0x2aeca14 (wide-phase entry, +0x71 = 4) and '
    '0x2aee477 (return 0, +0x71 = 1).  The clones swap two '
    'spill slots: gate_a\'s &[rbx+0x120] spill lives at '
    '[rsp+0x20] and its context pointer at [rsp+0x18], '
    'where gate_c uses the reverse assignment',
]

# Bootstrap-generated constants: full gate censuses, jump
# tables, exit funnels, small-body maps, pin bytes and the
# state slot's relocation fact.  Replaced in place by the
# lane bootstrap; checked on every analyze() run.


def read(va, data, size=None):
    for section in sections(data):
        if section.get('type') == 8 or not (section.get('flags', 2) & 2):
            continue
        if (section['address'] <= va and
                va < section['address'] + section['size']):
            offset = section['offset'] + va - section['address']
            end = (section['offset'] + section['size'] if size is None
                   else offset + size)
            return offset, bytes(data[offset:end])
    raise ValueError(hex(va))


def read_string(va, data, size):
    _, raw = read(va, data, size)
    return raw.decode('ascii')


def section_name(va, data):
    for section in sections(data):
        if (section['address'] <= va and
                va < section['address'] + section['size']):
            return section['name']
    raise ValueError(hex(va))


def check(condition, message):
    # A truthy spelling (1, "false") passed as the checked fact,
    # and a non-str message rode into the error unchecked.
    if type(condition) is not bool or type(message) is not str:
        raise ValueError('check requires exact bool condition and str message')
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def owners(data):
    check(len(data) == TARGET_SIZE and sha(data) == TARGET_SHA256,
          'unexpected node artifact')
    _, fdes, _ = fde_extents(data)
    extents = {(f['start'], f['end']): f for f in fdes}
    records = {}
    for role, (start, end, digest) in OWNERS.items():
        start, end = int(start, 16), int(end, 16)
        check((start, end) in extents, f'missing FDE {role}')
        offset, body = read(start, data, end - start)
        check(sha(body) == digest, f'body hash mismatch {role}')
        for kind in ('fde', 'cie'):
            fva = extents[(start, end)][kind]
            size = struct.unpack('<I', read(fva, data, 4)[1])[0] + 4
            want = FRAMES[role][kind]
            check(int(want['va'], 16) == fva and
                  read(fva, data, size)[1].hex() == want['bytes_hex'],
                  f'frame mismatch {role} {kind}')
        records[role] = {
            'start': hex(start), 'end': hex(end),
            'file_offset': hex(offset), 'bytes': end - start,
            'sha256': digest}
    return records


def frame_lines(data):
    import tempfile
    with tempfile.NamedTemporaryFile(suffix='.bin',
                                     delete=False) as tmp:
        tmp.write(data)
        name = tmp.name
    try:
        text = subprocess.run(['readelf', '-wf', name],
                              check=True, capture_output=True,
                              text=True).stdout
    finally:
        Path(name).unlink()
    wanted = []
    for start, end, _ in OWNERS.values():
        needle = (f'pc={int(start, 16):016x}..{int(end, 16):016x}')
        wanted += [ln for ln in text.splitlines() if needle in ln]
    check(len(wanted) == len(OWNERS), 'owner frame lines missing')
    return [line + '\n' for line in wanted]


def objdump_text(data, role):
    start, end = int(OWNERS[role][0], 16), int(OWNERS[role][1], 16)
    offset, body = read(start, data, end - start)
    import tempfile
    with tempfile.NamedTemporaryFile(suffix='.bin', delete=False) as tmp:
        tmp.write(body)
        name = tmp.name
    try:
        return subprocess.run(
            ['objdump', '-D', '-b', 'binary', '-m', 'i386:x86-64',
             '-M', 'intel', '--adjust-vma', str(start), name],
            check=True, capture_output=True, text=True).stdout
    finally:
        Path(name).unlink()


def exports(data, role):
    start, end = OWNERS[role][0], OWNERS[role][1]
    text = subprocess.run(
        ['objdump', '-d', '-M', 'intel', '--no-show-raw-insn',
         '--start-address', start, '--stop-address', end, str(TARGET)],
        check=True, capture_output=True, text=True).stdout
    return text.replace(str(TARGET), SNAPSHOT, 1)


def aligned_text(data, role):
    start, end = OWNERS[role][0], OWNERS[role][1]
    return subprocess.run(
        ['objdump', '-d', '-M', 'intel', '--no-show-raw-insn',
         '--start-address', start, '--stop-address', end, str(TARGET)],
        check=True, capture_output=True, text=True).stdout


_LINE = re.compile(r'^\s*([0-9a-f]+):\t[0-9a-f ]+\t(.*)$')
_ALIGNED = re.compile(r'^\s*([0-9a-f]+):\t(.*)$')
_MEM = re.compile(r'\[(\w+)([+-]0x[0-9a-f]+)?\]')
_MEM_INDEX = re.compile(r'\[(\w+)\+(\w+)\*1\]')
_RIP = re.compile(r'\[rip\+0x[0-9a-f]+\].*#\s*([0-9a-f]+)')
_DIRECT = re.compile(r'^call\s+([0-9a-f]+)\s')
_JUMP = re.compile(r'^(jmp|j\w+)\s+0x([0-9a-f]+)(?:\s.*)?$')


def classify_accesses(text, regs):
    stores, loads, leas, other_dst = {}, {}, {}, {}

    def put(table, reg, off, va):
        table.setdefault(reg, {}).setdefault(off, []).append(va)

    for ln in text.splitlines():
        m = _LINE.match(ln)
        if not m:
            continue
        va, ins = int(m.group(1), 16), m.group(2).strip()
        if ' ' not in ins:
            continue
        mnem, ops = ins.split(None, 1)
        depth, cut = 0, None
        for i, ch in enumerate(ops):
            if ch == '[':
                depth += 1
            elif ch == ']':
                depth -= 1
            elif ch == ',' and depth == 0:
                cut = i
                break
        dst = ops if cut is None else ops[:cut]
        src = '' if cut is None else ops[cut + 1:]

        def scan(fragment):
            found = []
            for mm in _MEM.finditer(fragment):
                found.append((mm.group(1), mm.group(2) or '+0x0'))
            for mm in _MEM_INDEX.finditer(fragment):
                found.append((mm.group(1), 'index'))
            return found

        if mnem == 'lea':
            for reg, off in scan(ops):
                if reg in regs:
                    put(leas, reg, off, va)
            continue
        is_store = mnem.startswith('mov')
        for reg, off in scan(dst):
            if reg in regs:
                put(stores if is_store else other_dst, reg, off, va)
        for reg, off in scan(src):
            if reg in regs:
                put(loads, reg, off, va)
    return stores, loads, leas, other_dst


def _hexsites(table):
    return {reg: {off.lstrip('+'): [hex(va) for va in vas]
                  for off, vas in sorted(offs.items())}
            for reg, offs in sorted(table.items())}


def full_census(text, regs):
    stores, loads, leas, other_dst = classify_accesses(text, regs)
    out = {}
    for name, table in (('stores', stores), ('loads', loads),
                        ('leas', leas), ('other_dst', other_dst)):
        shaped = _hexsites(table)
        if shaped:
            out[name] = shaped
    return out


def rip_map(data, role):
    rip, direct = {}, {}
    for ln in aligned_text(data, role).splitlines():
        m = _ALIGNED.match(ln)
        if not m:
            continue
        va, ins = int(m.group(1), 16), m.group(2).strip()
        rm = _RIP.search(ins)
        if rm:
            if ins.startswith('call'):
                kind = 'call'
            elif ins.startswith('lea'):
                kind = 'lea'
            else:
                kind = 'use'
            rip[hex(va)] = (kind, hex(int(rm.group(1), 16)))
            continue
        dm = _DIRECT.match(ins)
        if dm:
            direct[hex(va)] = hex(int(dm.group(1), 16))
    return rip, direct


def rela_entries(data):
    entries = {}
    for section in sections(data):
        if section['name'] != '.rela.dyn':
            continue
        for i in range(section['offset'],
                       section['offset'] + section['size'], 24):
            off, info, addend = struct.unpack_from('<QQq', data, i)
            entries[off] = (info & 0xFFFFFFFF, info >> 32, addend)
    return entries


def dynsym_name(data, index):
    secs = sections(data)
    ds_idx = next((i for i, s in enumerate(secs) if s['name'] == '.dynsym'), None)
    if ds_idx is None:
        raise ValueError('missing .dynsym section')
    ds = secs[ds_idx]
    if index < 0 or (index + 1) * 24 > ds['size']:
        raise ValueError(f'dynsym index {index} out of range')
    shoff = struct.unpack_from('<Q', data, 40)[0]
    entsize, count = struct.unpack_from('<HH', data, 58)
    sh_link = struct.unpack_from('<I', data, shoff + ds_idx * entsize + 40)[0]
    if sh_link >= len(secs) or secs[sh_link]['type'] != 3:
        raise ValueError(f'invalid .dynsym sh_link {sh_link}')
    st = secs[sh_link]
    name_off = struct.unpack_from('<I', data, ds['offset'] + 24 * index)[0]
    if name_off >= st['size']:
        raise ValueError(f'dynsym name offset {name_off} outside string table')
    start = st['offset'] + name_off
    limit = st['offset'] + st['size']
    end = data.find(b'\0', start, limit)
    if end < 0:
        raise ValueError('unterminated dynamic symbol name in string table')
    return data[start:end].decode('utf-8')

def slot_census(data):
    entries = rela_entries(data)
    records = {}
    for name, (slot, rtype, addend) in SLOT_TABLE.items():
        got = entries.get(slot)
        check(got is not None and got[0] == rtype and
              got[2] == addend, f'slot {slot:#x} mismatch')
        records[name] = {'slot': hex(slot),
                         'relocation': 'R_X86_64_RELATIVE',
                         'callee': hex(addend)}
    got = entries.get(COPY_SLOT)
    check(got is not None and got[0] == 6 and got[2] == 0,
          'copy slot relocation mismatch')
    symbol = dynsym_name(data, got[1])
    check(symbol == 'memcpy', f'copy slot symbol: {symbol}')
    records['copy_slot'] = {'slot': hex(COPY_SLOT),
                            'relocation': 'R_X86_64_GLOB_DAT',
                            'symbol': symbol}
    got = entries.get(STATE_SLOT)
    check(got is not None, 'state slot missing')
    records['state_slot'] = {
        'slot': hex(STATE_SLOT),
        'relocation_type': got[0],
        'addend': hex(got[2])}
    return records


def tables_census(data):
    records = {}
    for role, spec in TABLES_SPEC.items():
        lo = int(OWNERS[role][0], 16)
        hi = int(OWNERS[role][1], 16)
        per = {}
        for name, ts in spec.items():
            raw = read(ts['base'], data, ts['count'] * 4)[1]
            entries = {}
            for i in range(ts['count']):
                disp = struct.unpack_from('<i', raw, i * 4)[0]
                target = ts['base'] + disp
                check(lo <= target < hi,
                      f'{role} {name} entry {i} escapes body')
                entries[hex(i)] = hex(target)
            per[name] = {'base': hex(ts['base']),
                         'byte': ts['byte'],
                         'entries': entries}
        records[role] = per
    return records


def funnel_census(data, role):
    lo_e, ret = EPILOGUES[role]
    text = objdump_text(data, role)
    jumps = []
    rets = []
    for ln in text.splitlines():
        m = _LINE.match(ln)
        if not m:
            continue
        va, ins = int(m.group(1), 16), m.group(2).strip()
        if ins == 'ret':
            rets.append(va)
            continue
        jm = _JUMP.match(ins)
        if jm:
            target = int(jm.group(2), 16)
            if lo_e <= target <= ret:
                jumps.append({'site': hex(va),
                              'target': hex(target),
                              'kind': jm.group(1)})
    check(rets == [ret], f'{role} ret census: {rets}')
    records = {'ret': hex(ret), 'entries': jumps}
    tail = SHARED_TAIL.get(role)
    if tail is not None:
        extra = []
        for ln in text.splitlines():
            m = _LINE.match(ln)
            if not m:
                continue
            va, ins = int(m.group(1), 16), m.group(2).strip()
            jm = _JUMP.match(ins)
            if jm and int(jm.group(2), 16) == tail:
                extra.append({'site': hex(va),
                              'target': hex(tail),
                              'kind': jm.group(1)})
        records['shared_tail_entries'] = extra
    return records


def pins_census(data):
    records = {}
    for role, sites in PIN_SITES.items():
        per = {}
        for va, size in sites:
            _, body = read(va, data, size)
            per[hex(va)] = body.hex()
        records[role] = per
    return records


def small_maps(data):
    records = {}
    for role in EXPORTED:
        rip, direct = rip_map(data, role)
        records[role] = {
            'rip_targets': {site: {'kind': kind, 'target': target}
                            for site, (kind, target)
                            in sorted(rip.items())},
            'direct_calls': direct}
    return records


def postcheck_calls(data):
    records = {}
    for role, want in POSTCHECK_CALLS.items():
        _, direct = rip_map(data, role)
        got = {site: direct.get(site) for site in want}
        check(got == want,
              f'{role} postcheck calls mismatch: {got}')
        records[role] = want
    return records


def gate_census(data, role):
    return full_census(objdump_text(data, role), {'rbx'})


def strings_census(data):
    records = {}
    for name, (va, size, want) in STRINGS.items():
        got = read_string(va, data, size)
        check(got == want, f'string mismatch {name}: {got!r}')
        records[name] = {'va': hex(va),
                         'section': section_name(va, data),
                         'bytes': size, 'value': got}
    return records


def derive(data):
    return {
        'artifact': {'size': len(data), 'sha256': sha(data)},
        'work_item': WORK_ITEM,
        'owners': owners(data),
        'exported_bodies': list(EXPORTED),
        'slots': slot_census(data),
        'gate_census': {
            'gate_c': gate_census(data, 'gate_c'),
            'gate_a': gate_census(data, 'gate_a'),
        },
        'tables': tables_census(data),
        'funnel': {
            'gate_c': funnel_census(data, 'gate_c'),
            'gate_a': funnel_census(data, 'gate_a'),
        },
        'postcheck_calls': postcheck_calls(data),
        'small_maps': small_maps(data),
        'pins': pins_census(data),
        'strings': strings_census(data),
        'phase_map': PHASE_MAP,
        'findings': FINDINGS,
    }


def analyze(data):
    records = derive(data)
    check(GENERATED is not None, 'generated constants missing')
    check(records['slots']['state_slot'] ==
          GENERATED['state_slot'], 'state slot census mismatch')
    check(records['tables'] == GENERATED['tables'],
          'tables mismatch')
    check(records['funnel'] == GENERATED['funnel'],
          'funnel mismatch')
    check(records['pins'] == GENERATED['pins'],
          'pin bytes mismatch')
    check(records['small_maps'] == GENERATED['small_maps'],
          'small body map mismatch')
    check(records['gate_census'] == GENERATED['census'],
          'gate census mismatch')
    return records


def generate(data):
    OUT.mkdir(parents=True, exist_ok=True)
    records = analyze(data)
    (OUT / 'records.json').write_text(
        json.dumps(records, indent=1, sort_keys=True) + '\n')
    (OUT / 'frames.txt').write_text(''.join(frame_lines(data)))
    for role in EXPORTED:
        (OUT / f'{role}.objdump.txt').write_text(exports(data, role))


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('--generate', action='store_true')
    args = parser.parse_args()
    data = TARGET.read_bytes()
    if args.generate:
        generate(data)
        return
    records = analyze(data)
    expected = json.loads((OUT / 'records.json').read_text())
    check(records == expected, 'records.json is stale')
    for role in EXPORTED:
        check((OUT / f'{role}.objdump.txt').read_text() ==
              exports(data, role), f'{role}.objdump.txt is stale')
    check((OUT / 'frames.txt').read_text() ==
          ''.join(frame_lines(data)), 'frames.txt is stale')
    print(json.dumps({'packet': WORK_ITEM, 'matches': True},
                     sort_keys=True))


if __name__ == '__main__':
    main()
