"""Static evidence for the RE-005 park_timeout
timeout-provenance packet.

Answers open edge 3 of the RE-005 TLS value-object
packet (PR #2935), for the authenticated hl-node 115
artifact only: park_timeout 0x5cfd9a0 has exactly
three call sites and one tail jump, and that packet
did not trace the timeout values they pass.  Where
does each timeout come from -- a constant, a
computed value, a pass-through -- and is it capped?

SETTLED.  Every layer between the top-level callers
and park_timeout passes the timeout as a (secs u64,
nanos u32) register pair (at park_timeout itself:
rsi -> r15 at 0x5cfd9be, edx -> ebp at 0x5cfd9bc;
a zero pair returns right after the consume CAS).
The nanos word doubles as the infinity sentinel:
nanos == 0x3b9aca00 (1_000_000_000, one more than
any valid Duration nanos) means "no timeout", every
consumer tests the nanos word alone (dispatch
0x5cf6a9a, wrapper_state 0x5ce3019, registration_a
0x5cfb7ee, registration_b 0x5cec938, forwarder
0x5cfde70), and the secs word is then a don't-care.

The four references to park_timeout, one by one:

- Tail jump 0x5ce0193 (selector_timeout 0x5ce0160,
  the arm where the pair word at [pair+0] is 1 with
  [pair+8] == 0): a pure pass-through -- the
  selector moves its own (rdx, rcx) to (rsi, rdx)
  at 0x5ce0187/0x5ce018a and tail-jumps with
  rdi = [pair+0x10] + 0x10.
- Call 0x5cfdfa5 (forwarder 0x5cfdd00, the arm
  where the resolver flag for the context's
  +0x58 wheel state is clear): a pure pass-through
  of the forwarder's own entry pair ([rsp] secs
  saved at 0x5cfdd49, ebp nanos saved at
  0x5cfdd1e) to the payload at [pair+8] + 0x10.
- Call 0x5cfdeab (forwarder, resolver flag set):
  the one genuinely computed value in the graph.
  The forwarder resolves the context's wheel state
  at +0x58 through wheel_resolve 0x5cf6390
  (present flag + a millisecond budget), computes
  the elapsed time since the base timestamp stored
  as a (secs, nanos) pair at ctx+0x88/+0x90 with
  instant_sub 0x5c84210 and the clock body
  0x5c842e0, converts to milliseconds with
  saturation, and takes remaining = budget -
  elapsed (saturating).  It calls park_timeout
  with min(remaining, caller pair) compared
  lexicographically on (secs, nanos) -- except
  that a caller nanos equal to the sentinel skips
  the min and passes the full remaining.  A zero
  remaining takes the consume-notification arm at
  0x5cfdeb5 instead of calling park_timeout.
- Call 0x5cf29c8 (loop_body 0x5cf27c0): the
  remaining time to the body's own deadline.  The
  body converts its entry pair to an absolute
  deadline at entry (clock call 0x5cf283f, checked
  add of the pair at 0x5cf2847) and, each time its
  poll helper reports the pending status, calls
  park_timeout with deadline - now recomputed by
  instant_sub (call 0x5cf298a), saturating at
  zero.

Supply census (who feeds the graph): the two
selectors are called only by wrapper_state
0x5ce2fd0 and registration_a 0x5cfb780;
wrapper_state is called only by registration_b
0x5cec8b0.  Both registration bodies hardwire
secs = 0 (registration_a at its selector calls,
registration_b at 0x5cec9d4) and forward a bare
nanos word.  All six registration call sites
supply nanos in {0, 0x3b9aca00} only: xor-zeroed
at 0x5cece57, 0x5ced565 (into registration_b) and
0x5cfb67d, 0x5cfba81 (into registration_a), the
sentinel constant at 0x5ced788 and 0x5cfbbed.
A sentinel nanos is diverted to selector_park by
both registration paths, so the values that
actually reach selector_timeout are (0, 0); the
forwarder's cap is the only route by which a
nonzero finite duration (the time left in the
context's current wheel period, against a
sentinel caller) reaches park_timeout.

The loop body's chain is finite in form but
unreached in fact: loop_body is called only by
dispatch 0x5cf6a90, dispatch only by park_wrap
0x5cf3fe0 (a register pass-through of its own
(rsi, rdx) pair), and park_wrap's only three
callers (0x15deec0, 0x2abbaf0, 0x5cf8640) each load
edx = 0x3b9aca00 immediately before the call
(0x15deec8, 0x2abbaf8, 0x5cf8648), so dispatch
always takes its park arm and the loop body never
runs.  The .rela.dyn/.rela.plt addend census over
all nineteen bodies finds exactly two pointer
references: the slots at 0x64e1790/0x64e1798,
inside a larger function-pointer table, hold
top_reg_a1 0x5cfb610 and top_reg_a2 0x5cfb920.
Both bodies hardwire their registration_a
supplies (xor-zeroed / sentinel) in their own
code no matter how they are invoked, and no body
that receives a duration has any pointer
reference, so no indirect route injects a
different value into the graph.

Identities, from the artifact's own panic
Locations: the selectors' panic arms reference
/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/
runtime/io/driver.rs (selector_timeout line 165
col 32, selector_park line 160 col 32, both with
the "IO is disabled" message), and the forwarder's
reference .../runtime/time/mod.rs (line 214 col 32
with the "timers are disabled" message, fired at
entry when the nanos word of the base pair at
[ctx+0x90] equals the sentinel; line 217 col 9
with "assertion failed: !handle.is_shutdown()",
fired when the byte at [ctx+0x80] is set).

Method: ten bodies are exported in full (the two
selectors, wrapper_state, dispatch, the forwarder,
the loop body, the two registration bodies and
the two arithmetic helpers); every other body is
extent/digest pinned.  Censuses: whole-.text rel32
call/jump scans for all ten graph bodies, every
hit boundary-verified against its containing FDE
body's own disassembly; .rela.dyn/.rela.plt addend
census for pointer references; instruction byte
pins at every load-bearing site.  Section mapping
via the section table (tools/elf_index).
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

TARGET = ROOT / 'artifacts' / 'node' / '115' / 'hl-node'
TARGET_SIZE = 105896032
TARGET_SHA256 = ('a6e2897cd051213d004802deca416e8eca62b7a8278'
                 'fa39f249e98c3867b5301')
WORK_ITEM = 'RE-005-node115-park-timeout-provenance'
OUT = ROOT / 'research' / 'work-items' / WORK_ITEM
SNAPSHOT = '<authenticated-node115>'
SENTINEL = 0x3B9ACA00

OWNERS = {
    'selector_timeout': (0x5CE0160, 0x5CE01E9),
    'selector_park': (0x5CE0850, 0x5CE08DC),
    'wrapper_state': (0x5CE2FD0, 0x5CE30C7),
    'dispatch': (0x5CF6A90, 0x5CF6BAE),
    'forwarder': (0x5CFDD00, 0x5CFE0E9),
    'loop_body': (0x5CF27C0, 0x5CF2AAB),
    'registration_a': (0x5CFB780, 0x5CFB919),
    'registration_b': (0x5CEC8B0, 0x5CECC58),
    'wheel_resolve': (0x5CF6390, 0x5CF647D),
    'instant_sub': (0x5C84210, 0x5C842D6),
}
EXPORTED = list(OWNERS)

PINNED_BODIES = {
    'park_timeout': (0x5CFD9A0, 0x5CFDB8D),
    'park_wrap': (0x5CF3FE0, 0x5CF4536),
    'park_wrapper_a': (0x15DEEC0, 0x15DEFCC),
    'park_wrapper_b': (0x2ABBAF0, 0x2ABBBFC),
    'park_wrapper_c': (0x5CF8640, 0x5CF874C),
    'top_reg_a1': (0x5CFB610, 0x5CFB77A),
    'top_reg_a2': (0x5CFB920, 0x5CFBDDB),
    'top_reg_b': (0x5CECC60, 0x5CEDD12),
    'clock': (0x5C842E0, 0x5C843A9),
}

BODY_SHA256 = {
    'selector_timeout': 'f0eb5ff4372093ba8f617e6f52555f35e6f4e776'
                '59dc9928372825790444357b',
    'selector_park': 'b0882248d77cea8ba4ee9d4fae1b1f50c69bb5cb'
                'a4e7dcd01ddd777981a6caa9',
    'wrapper_state': '17d62a55fe9d639eee5e5d26f3694a090f7f07e6'
                '29ca729d11bc66c31d3e0e37',
    'dispatch': 'b9c059a5c99fa902f6da2f0fdb1d755a40aebc68'
                '9ea3d1b7b04f1fb31482f490',
    'forwarder': '2d8ea94341d17a31bd755de9d3226f6911a337d3'
                'a6c97134ed1721c6a097c647',
    'loop_body': 'f363c9d5c5ec098149dd574324e0d36bd46f131d'
                '752b940deee59b8094ce3de1',
    'registration_a': '3be383ace482e644674d7916cca63e4a37988f50'
                'c0ce1478256c16df4dfb4139',
    'registration_b': 'e732e6851f0a42f5bbf4bcb63d5a44f8e1a030d7'
                '428404c514f5af8f92103a77',
    'wheel_resolve': '7f576d12868e201a625c9ff780d4816c77d80f50'
                'd55c1666485a8f5c957bd1ac',
    'instant_sub': 'f9d8d8a41505bf8c9552d4a34ac4e190a6d0665c'
                '245595be11f2848e1a333a4a',
    'park_timeout': '411cc42aff700d68883fd2371a63226cf62e426c'
                '5530e188ed619f6fb98cbef5',
    'park_wrap': '187d899dd8e0dd2ffb90181036a90c1585f25a24'
                'f21f40fe56e402f9c65f1bb0',
    'park_wrapper_a': 'fbd4ce213b851d908b361a85c8102dbae27fc933'
                'a6a5eea0530205bac4835122',
    'park_wrapper_b': 'fa5894378be92837762c666e1c7404fcc59c689f'
                '0bb010e27f620ebf1bb958b5',
    'park_wrapper_c': 'd09d8a23c4fad4fc9a30e8b1fc5b89bfffedc6e4'
                '8153ad9f1eba5035bec9fbf5',
    'top_reg_a1': 'a8c6ab86806fc95db1800ecd0dbe1879ad987c51'
                'ff7361aadbcedc5f80cc8640',
    'top_reg_a2': 'c0182c69f7564a102b726d9fc4a38df8418bf923'
                'f073d16e92e0ecbede1b344c',
    'top_reg_b': '6daa4de9236c851758d6f62ee795cdd95d9450cb'
                '932fe723046dd5218d53604d',
    'clock': '3efe331bdc612bff27ad3c487fbff92d57a2e097'
                '820c38f87506703794918f30',
}
ALL_BODIES = dict(OWNERS)
ALL_BODIES.update(PINNED_BODIES)

# Instruction byte pins at every load-bearing site.
PINS = {
    # park_timeout entry: (rsi, edx) is the duration pair.
    0x5CFD9BC: '89d5', 0x5CFD9BE: '4989f7', 0x5CFD9C1: '4885f6',
    # selector_timeout: pass-through moves + the two tail jumps.
    0x5CE0187: '4889d6', 0x5CE018A: '89ca',
    0x5CE0193: 'e908d80100', 0x5CE019F: 'e95cdb0100',
    # selector_park: sentinel load + tail jumps.
    0x5CE0881: 'b900ca9a3b', 0x5CE088D: 'e96ed40100',
    0x5CE087C: 'e90fd30100',
    # forwarder: entry sentinel check on [ctx+0x90], saved pair,
    # wheel field, base-pair reads, sentinel compare, calls.
    0x5CFDD0E: '81be9000000000', 0x5CFDD1E: '89cd',
    0x5CFDD49: '48891424', 0x5CFDD4D: '498d7658',
    0x5CFDDAC: '498b8e88000000', 0x5CFDDB3: '418bb690000000',
    0x5CFDE70: '81fd00ca9a3b', 0x5CFDEAB: 'e8f0faffff',
    0x5CFDF8B: 'e800fcffff', 0x5CFDFA5: 'e8f6f9ffff',
    # loop body: entry pair saved, clock call, deadline add,
    # remaining recompute, the park_timeout call.
    0x5CF27D1: '4189cf', 0x5CF27D4: '4989d4',
    0x5CF283F: 'e89c1af9ff', 0x5CF2847: '4d01e6',
    0x5CF298A: 'e88118f9ff', 0x5CF29C8: 'e8d3af0000',
    # dispatch: the sentinel compare + the loop call.
    0x5CF6A9A: '81fa00ca9a3b', 0x5CF6B60: 'e85bbcffff',
    # wrapper_state: the three selector calls + sentinel cmp.
    0x5CE2FF3: 'e868d1ffff', 0x5CE3019: '4181f800ca9a3b',
    0x5CE3022: 'e829d8ffff', 0x5CE3045: 'e816d1ffff',
    # registration_a: sentinel cmp, selector calls, secs = 0.
    0x5CFB7EE: '81fd00ca9a3b', 0x5CFB7F6: 'e85550feff',
    0x5CFB7FD: '31d2', 0x5CFB7FF: '89e9',
    0x5CFB801: 'e85a49feff',
    # registration_b: sentinel cmp, selector_park call,
    # secs = 0 / nanos forward into wrapper_state.
    0x5CEC938: '4181ff00ca9a3b', 0x5CEC986: 'e8c53effff',
    0x5CEC9D4: '31c9', 0x5CEC9D6: '4589f8',
    0x5CEC9D9: 'e8f265ffff',
    # park_wrap: entry pair saved + the dispatch call.
    0x5CF3FF1: '89d5', 0x5CF3FF3: '4989f6',
    0x5CF414E: 'e83d290000',
    # top-level supplies: sentinel constants.
    0x15DEEC8: 'ba00ca9a3b', 0x2ABBAF8: 'ba00ca9a3b',
    0x5CF8648: 'ba00ca9a3b', 0x5CED788: 'ba00ca9a3b',
    0x5CFBBED: '41b800ca9a3b',
    # top-level supplies: xor-zeroed nanos.
    0x5CECE57: '31d2', 0x5CED565: '31d2',
    0x5CFB67D: '4531c0', 0x5CFBA81: '4531c0',
}

EXPECTED_RELA_HITS = [
    {'offset': '0x64e1790', 'addend': '0x5cfb610'},
    {'offset': '0x64e1798', 'addend': '0x5cfb920'},
]

CENSUS_EXPECT = {
    'park_timeout': {'calls': ['0x5cf29c8', '0x5cfdeab',
                               '0x5cfdfa5'],
                     'jmps': ['0x5ce0193']},
    'forwarder': {'calls': [], 'jmps': ['0x5ce019f', '0x5ce088d']},
    'selector_timeout': {'calls': ['0x5ce2ff3', '0x5ce3045',
                                   '0x5cfb801'],
                         'jmps': []},
    'selector_park': {'calls': ['0x5ce3022', '0x5cec986',
                                '0x5cfb7f6'],
                      'jmps': []},
    'wrapper_state': {'calls': ['0x5cec9d9'], 'jmps': []},
    'registration_a': {'calls': ['0x5cfb680', '0x5cfba84',
                                 '0x5cfbbf3'],
                       'jmps': []},
    'registration_b': {'calls': ['0x5cece59', '0x5ced567',
                                 '0x5ced78d'],
                       'jmps': []},
    'dispatch': {'calls': ['0x5cf414e'], 'jmps': []},
    'loop_body': {'calls': ['0x5cf6b60'], 'jmps': []},
    'park_wrap': {'calls': ['0x15deecd', '0x2abbafd', '0x5cf864d'],
                  'jmps': []},
}

IO_RS = ('/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/'
         'src/runtime/io/driver.rs')
TIME_RS = ('/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/'
           'src/runtime/time/mod.rs')
LOCATIONS = {
    'selector_timeout': (0x64C64B0, 0x44281E, 68, 165, 32),
    'selector_park': (0x64C64C8, 0x44281E, 68, 160, 32),
    'forwarder_time': (0x64C6F78, 0x43E4FE, 67, 214, 32),
    'forwarder_shutdown': (0x64C6F90, 0x43E4FE, 67, 217, 9),
}
MESSAGES = {
    'io_disabled': (
        0x94CA03,
        'A Tokio 1.x context was found, but IO is disabled. '
        'Call `enable_io` on the runtime builder to enable IO.'),
    'timers_disabled': (
        0x94CA6B,
        'A Tokio 1.x context was found, but timers are '
        'disabled. Call `enable_time` on the runtime builder '
        'to enable timers.'),
    'is_shutdown': (0x94DC50,
                    'assertion failed: !handle.is_shutdown()'),
}

FINDINGS = {
    'question': (
        'Open edge 3 of '
        'research/work-items/RE-005-node115-tls-value-object, '
        'answered against the same artifact: park_timeout '
        '0x5cfd9a0 (three calls, one tail jump, recorded '
        'there) left the timeout values untraced; this '
        'packet fixes the provenance of the duration '
        'argument at every reference, and the complete '
        'supply above it.'),
    'representation': (
        'SETTLED. Every layer passes the timeout as a '
        '(secs u64, nanos u32) register pair; at '
        'park_timeout the pair arrives as (rsi, rdx) and is '
        'saved at 0x5cfd9be (rsi -> r15) and 0x5cfd9bc '
        '(edx -> ebp), with a zero pair returning right '
        'after the entry consume CAS. The nanos word is '
        'the infinity sentinel: nanos == 0x3b9aca00 '
        '(1_000_000_000) means no timeout, and every '
        'consumer tests the nanos word alone -- dispatch '
        'cmp at 0x5cf6a9a, wrapper_state cmp at 0x5ce3019, '
        'registration_a cmp at 0x5cfb7ee, registration_b '
        'cmp at 0x5cec938, forwarder cmp at 0x5cfde70, '
        'forwarder entry check on the base pair nanos at '
        '0x5cfdd0e ([ctx+0x90]). The secs word is a '
        "don't-care whenever nanos is the sentinel."),
    'site_tail_jump': (
        'SETTLED, pass-through. 0x5ce0193 is the tail jump '
        'in selector_timeout 0x5ce0160 (panic Location '
        'io/driver.rs line 165 col 32): taken when the '
        'pair word at [pair+0] is 1 and [pair+8] is 0, it '
        'moves its own (rdx, rcx) to (rsi, rdx) at '
        '0x5ce0187/0x5ce018a and tail-jumps with '
        'rdi = [pair+0x10] + 0x10. Nothing is computed; '
        'the value is whatever the selector was given.'),
    'site_forwarder_passthrough': (
        'SETTLED, pass-through. Call 0x5cfdfa5 in '
        'forwarder 0x5cfdd00 is the arm where the flag '
        'returned by wheel_resolve 0x5cf6390 for the '
        "context's wheel state at +0x58 is clear: it "
        'forwards the entry pair unchanged (secs saved '
        'to [rsp] at 0x5cfdd49, nanos saved to ebp at '
        '0x5cfdd1e) to the payload at [pair+8] + 0x10.'),
    'site_forwarder_capped': (
        'SETTLED, computed and capped -- the only '
        'genuinely computed timeout in the graph. With '
        'the resolver flag set, the forwarder takes the '
        'millisecond budget from wheel_resolve (the '
        "wheel state read at ctx+0x58, lea pin "
        '0x5cfdd4d), computes elapsed = clock now '
        '(clock body 0x5c842e0) minus the base timestamp '
        'stored as a (secs, nanos) pair at ctx+0x88/'
        '+0x90 (reads pinned at 0x5cfddac/0x5cfddb3) via '
        'instant_sub 0x5c84210, converts to milliseconds '
        'with saturation, and forms remaining = budget - '
        'elapsed (saturating). The call at 0x5cfdeab '
        'passes min(remaining, caller pair) compared '
        'lexicographically on (secs, nanos), except a '
        'caller nanos equal to the sentinel (cmp pin '
        '0x5cfde70) skips the min and passes the full '
        'remaining. A zero remaining instead takes the '
        'consume-notification arm at 0x5cfdeb5. The '
        'adjusted budget is also stored back to '
        'ctx+0x78.'),
    'site_loop_body': (
        'SETTLED, computed but unreached. Call 0x5cf29c8 '
        'in loop_body 0x5cf27c0 passes the remaining '
        'time to the body\'s own deadline: the entry '
        'pair (rdx, rcx; saved at 0x5cf27d4/0x5cf27d1) '
        'becomes an absolute deadline at entry (clock '
        'call 0x5cf283f, checked add 0x5cf2847 with an '
        'overflow panic), and each pending poll '
        'recomputes deadline - now through instant_sub '
        '(call 0x5cf298a), saturating at zero. The chain '
        'above it can only supply the sentinel: loop_body '
        'is called only by dispatch 0x5cf6a90 (call pin '
        '0x5cf6b60; dispatch diverts on the sentinel cmp '
        '0x5cf6a9a and returns on a zero pair), dispatch '
        'only by park_wrap 0x5cf3fe0 (a register '
        'pass-through of its own (rsi, rdx), pins '
        '0x5cf3ff1/0x5cf3ff3/0x5cf414e), and '
        "park_wrap's only three callers each load "
        'edx = 0x3b9aca00 immediately before the call '
        '(pins 0x15deec8, 0x2abbaf8, 0x5cf8648). The '
        'finite arm of this chain therefore never '
        'executes in this artifact.'),
    'supply_census': (
        'SETTLED. Above the selectors: '
        'selector_timeout/selector_park are called only '
        'by wrapper_state 0x5ce2fd0 (0x5ce3022, '
        '0x5ce3045, zero-duration arm 0x5ce2ff3) and '
        'registration_a 0x5cfb780 (0x5cfb7f6, 0x5cfb801); '
        'wrapper_state is called only by registration_b '
        '0x5cec8b0 (0x5cec9d9). Both registration bodies '
        'hardwire secs = 0 (registration_a xor pin '
        '0x5cfb7fd; registration_b xor pin 0x5cec9d4 with '
        'the nanos forwarded at 0x5cec9d6) and forward a '
        'bare nanos word. All six registration call '
        'sites supply nanos in {0, 0x3b9aca00} only: '
        'xor-zeroed at 0x5cece57 and 0x5ced565 (into '
        'registration_b, from top_reg_b 0x5cecc60) and '
        'at 0x5cfb67d and 0x5cfba81 (into '
        'registration_a, from top_reg_a1/top_reg_a2), '
        'the sentinel constant at 0x5ced788 and '
        '0x5cfbbed. A sentinel nanos is diverted to '
        'selector_park on both paths, so the pair that '
        'actually reaches selector_timeout from this '
        'graph is (0, 0). The rela addend census over '
        'all nineteen bodies finds exactly two pointer '
        'references -- slots 0x64e1790/0x64e1798 of a '
        'larger function-pointer table hold top_reg_a1 '
        '0x5cfb610 and top_reg_a2 0x5cfb920 -- and both '
        'of those bodies hardwire the supplies above '
        'in their own code regardless of how they are '
        'invoked; no body that receives a duration has '
        'any pointer reference, so no indirect route '
        'injects a different value.'),
    'forwarder_identity': (
        'The selectors\' panic arms reference '
        'io/driver.rs -- selector_timeout line 165 col '
        '32, selector_park line 160 col 32, both with '
        'the io_disabled message -- and the '
        "forwarder's reference time/mod.rs: line 214 "
        'col 32 carries the timers_disabled message and '
        'fires at entry when the nanos word of the base '
        'pair at [ctx+0x90] equals the sentinel; line '
        '217 col 9 carries '
        '"assertion failed: !handle.is_shutdown()" and '
        'fires when the byte at [ctx+0x80] is set. The '
        'two files\' path strings are recovered from '
        '.rela.dyn RELATIVE addends (0x44281e and '
        '0x43e4fe), not from bytes at the Location '
        'statics.'),
}

OPEN_EDGES = [
    'What selects the direct arm: the pair word at '
    '[pair+0] takes values beyond 0 and 1 in this '
    'graph (the selectors test only == 0 / == 1 and '
    'fall to a slow path through 0x5ceed20, 0x5ce7380 '
    'and 0x5cee650 otherwise). Who writes the pair '
    'word and the payloads at [pair+8]/[pair+0x10] is '
    'not traced here; that is open edge 2 of the '
    'TLS value-object packet and stays open.',
    'The writers of the time context fields the '
    'forwarder reads -- the wheel state at ctx+0x58, '
    'the base pair at ctx+0x88/+0x90, the shutdown '
    'byte at ctx+0x80, and the adjusted budget stored '
    'to ctx+0x78 -- and the forwarder exit path\'s '
    'call through 0x5ceaa20, which recomputes the '
    'remaining period itself, are not traced. The '
    'cap rule is pinned; the state lifecycle is not.',
    'The contention fallback registration_b calls '
    'when its byte claim at [entry+8] fails (body '
    '0x5ce30d0, listed as beyond-boundary in the TLS '
    'value-object packet) is not traced here; by '
    'the censuses above it cannot reach park_timeout '
    'except through the same chains.',
    'Open edges 1 (the parking-layer consume '
    'bit/counter protocol), 2 (the pair onward '
    'fields) and 4 (the park_timeout owner type '
    'name) of the TLS value-object packet are '
    'untouched by this packet and remain open.',
    'Whether the loop-body chain\'s finite arm is '
    'dead in every build or only unreached from the '
    'three sentinel wrappers found here is a census '
    'statement about this artifact only; a future '
    'artifact could revive it without changing any '
    'body pinned here.',
]


def _exact_int(value, label, maximum=(1 << 64) - 1, minimum=0):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("%s must be an exact integer in range" % label)
    return value


def _exact_data(data):
    if type(data) is not bytes:
        raise ValueError("data must be exact bytes")
    return data


def _exact_str(value, label):
    if type(value) is not str:
        raise ValueError("%s must be exact text" % label)
    return value


def _exact_bytes(value, label):
    if type(value) is not bytes:
        raise ValueError("%s must be exact bytes" % label)
    return value


def _exact_bool(value, label):
    if type(value) is not bool:
        raise ValueError("%s must be an exact bool" % label)
    return value


def _exact_float(value, label):
    if type(value) is not float:
        raise ValueError("%s must be an exact float" % label)
    return value


def _exact_list(value, label):
    if type(value) is not list:
        raise ValueError("%s must be an exact list" % label)
    return value


def _exact_tuple(value, label, length=None):
    if type(value) is not tuple or (length is not None and len(value) != length):
        raise ValueError("%s must be an exact tuple" % label)
    return value


def _exact_dict(value, label):
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % label)
    return value


def _exact_set(value, label):
    if type(value) is not set:
        raise ValueError("%s must be an exact set" % label)
    return value


def _exact_hex_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, expect in table.items():
        _exact_int(va, label + " address")
        if type(expect) is not str or not expect or len(expect) % 2:
            raise ValueError("%s values must be exact hex text" % label)
        bytes.fromhex(expect)
    return table


def _exact_int_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, target in table.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target")
    return table


def _exact_calls(calls, label="calls"):
    _exact_tuple(calls, label)
    if not calls:
        raise ValueError("%s must be nonempty" % label)
    for call in calls:
        _exact_tuple(call, label + " entry", 2)
        _exact_int(call[0], label + " address")
        _exact_int(call[1], label + " target")
    return calls


def _exact_references(references):
    _exact_tuple(references, "references")
    if not references:
        raise ValueError("references must be nonempty")
    for reference in references:
        _exact_tuple(reference, "reference", 4)
        va, prefix, length, target = reference
        _exact_int(va, "reference address")
        if type(prefix) is not bytes or not prefix:
            raise ValueError("reference prefix must be exact nonempty bytes")
        _exact_int(length, "reference length", 64)
        if length <= len(prefix):
            raise ValueError("reference length must exceed its prefix")
        _exact_int(target, "reference target")
    return references


def _exact_spans(spans, label="spans"):
    _exact_tuple(spans, label)
    if not spans:
        raise ValueError("%s must be nonempty" % label)
    for span in spans:
        _exact_tuple(span, label + " entry", 2)
        _exact_int(span[0], label + " start")
        _exact_int(span[1], label + " end")
        if span[1] <= span[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return spans


def _exact_fdes(fdes):
    _exact_list(fdes, "fdes")
    if not fdes:
        raise ValueError("fdes must be nonempty")
    starts = set()
    for fde in fdes:
        _exact_dict(fde, "fde")
        start = _exact_int(fde.get("start"), "fde start")
        end = _exact_int(fde.get("end"), "fde end")
        if end <= start or start in starts:
            raise ValueError("fde extents must be nonempty and unique")
        starts.add(start)
    return fdes


def _exact_result(value, label="result"):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("%s keys must be exact text" % label)
            _exact_result(item, label)
    elif type(value) is list:
        for item in value:
            _exact_result(item, label)
    elif type(value) not in (str, int, float, bool, type(None)):
        raise ValueError("%s values must be exact JSON values" % label)
    return value


def _exact_path(value, label):
    from pathlib import Path as _Path
    if type(value) not in (_Path, type(_Path())):
        raise ValueError("%s must be an exact Path" % label)
    return value


def _exact_path_or_text(value, label):
    if type(value) is str:
        return value
    return _exact_path(value, label)


def _exact_argv(argv):
    if argv is not None and (type(argv) is not list or any(
            type(arg) is not str for arg in argv)):
        raise ValueError("argv must be an exact list of exact text")
    return argv


def _exact_rel(rel, label="relocations"):
    _exact_dict(rel, label)
    for va, target in rel.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target", (1 << 64) - 1, -(1 << 63))
    return rel



def _exact_value(value, label):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple):
                raise ValueError("%s keys must be exact" % label)
            _exact_value(key, label)
            _exact_value(item, label)
    elif type(value) in (list, tuple, set, frozenset):
        for item in value:
            _exact_value(item, label)
    elif type(value) not in (str, bytes, int, float, bool, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_data_mutable(data):
    if type(data) not in (bytes, bytearray):
        raise ValueError("data must be exact bytes or bytearray")
    return data


def _exact_sections(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_rows(rows, label="rows"):
    _exact_dict(rows, label)
    for va, row in rows.items():
        _exact_int(va, label + " address")
        _exact_tuple(row, label + " entry", 2)
        if type(row[0]) is not str or not row[0] or len(row[0]) % 2:
            raise ValueError("%s bytes must be exact hex text" % label)
        bytes.fromhex(row[0])
        _exact_str(row[1], label + " text")
    return rows


def _exact_range(entry, label):
    _exact_tuple(entry, label, 2)
    _exact_int(entry[0], label + " start")
    _exact_int(entry[1], label + " end")
    if entry[1] <= entry[0]:
        raise ValueError("%s end must exceed start" % label)
    return entry

def _exact_pinned(value, label, allow_bool=False, allow_float=False):
    if type(value) is dict:
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple, float, bool):
                raise ValueError("%s keys must be exact" % label)
            _exact_pinned(key, label, allow_bool, allow_float)
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) in (list, tuple, set, frozenset):
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for item in value:
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) is bool:
        if not allow_bool:
            raise ValueError("%s values must not be bool" % label)
    elif type(value) is float:
        if not allow_float:
            raise ValueError("%s values must not be float" % label)
    elif type(value) is int:
        if not -(1 << 63) <= value <= (1 << 64):
            raise ValueError("%s values must be in range" % label)
    elif type(value) not in (str, bytes, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_hex_text(value, label):
    _exact_str(value, label)
    if not value or len(value) % 2:
        raise ValueError("%s must be exact hex text" % label)
    bytes.fromhex(value)
    return value




def _exact_callable(value, label):
    if not callable(value):
        raise ValueError("%s must be callable" % label)
    return value


def _exact_out_int(value, label):
    _exact_list(value, label)
    if len(value) != 1:
        raise ValueError("%s must hold one value" % label)
    _exact_int(value[0], label + " value")
    return value


def _exact_out_result(value):
    _exact_list(value, "result")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not bytes):
        raise ValueError("result must hold exact bytes or None")
    return value


def _exact_out_fragment(value):
    if value is None:
        return value
    _exact_list(value, "fragment checksum")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not int):
        raise ValueError("fragment checksum must hold an exact integer or None")
    return value


def _exact_param(param):
    _exact_dict(param, "param")
    _exact_value(param, "param")
    return param


def _exact_case(case):
    _exact_dict(case, "case")
    for field in ("group", "scenario", "param", "expected"):
        _exact_str(case.get(field), "case " + field)
    if "id" in case:
        _exact_str(case["id"], "case id")
    return case


def _exact_script(script, label="script"):
    _exact_list(script, label)
    for entry in script:
        _exact_dict(entry, label + " entry")
        _exact_value(entry, label + " entry")
    return script


def _exact_secs(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        for field in ("type", "address", "offset", "size"):
            _exact_int(sec.get(field), "section " + field)
        if "name" in sec:
            _exact_str(sec["name"], "section name")
        if "flags" in sec:
            _exact_int(sec["flags"], "section flags")
    return secs


def _exact_extents(extents, label="extents"):
    if type(extents) not in (list, set, tuple) or not extents:
        raise ValueError("%s must be an exact nonempty container" % label)
    for extent in extents:
        _exact_tuple(extent, label + " entry", 2)
        _exact_int(extent[0], label + " start")
        _exact_int(extent[1], label + " end")
        if extent[1] <= extent[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return extents


def _exact_roles(roles):
    _exact_list(roles, "roles")
    if not roles or any(type(role) is not str for role in roles):
        raise ValueError("roles must be exact text")
    return roles



def _exact_by_offset(by_offset):
    _exact_dict(by_offset, "relocations")
    for va, entry in by_offset.items():
        _exact_int(va, "relocation address")
        _exact_tuple(entry, "relocation entry", 2)
        _exact_str(entry[0], "relocation kind")
        if type(entry[1]) is int:
            _exact_int(entry[1], "relocation target", 1 << 64, -(1 << 63))
        else:
            _exact_str(entry[1], "relocation target")
    return by_offset


def _exact_targets(targets):
    if type(targets) not in (list, tuple, set) or not targets:
        raise ValueError("targets must be an exact nonempty container")
    for target in targets:
        _exact_int(target, "target")
    return targets


def _exact_handle(handle):
    _exact_dict(handle, "handle")
    if set(handle) != {"root", "height", "size"}:
        raise ValueError("handle keys must be exact")
    for field in ("root", "height", "size"):
        _exact_int(handle[field], "handle " + field)
    return handle


def _exact_pin_table(table, hex_text=False):
    _exact_dict(table, "pin table")
    for label, entry in table.items():
        _exact_str(label, "pin label")
        _exact_tuple(entry, "pin entry", 2)
        _exact_int(entry[0], "pin site")
        if hex_text:
            _exact_hex_text(entry[1], "pin bytes")
        elif type(entry[1]) is not bytes or not entry[1]:
            raise ValueError("pin bytes must be exact nonempty bytes")
    return table


def _exact_secs_map(secs):
    _exact_dict(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for name, sec in secs.items():
        _exact_str(name, "section name")
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_starts(starts, by_start):
    _exact_list(starts, "starts")
    if not starts:
        raise ValueError("starts must be nonempty")
    for start in starts:
        _exact_int(start, "start")
    _exact_dict(by_start, "bodies")
    for start, body in by_start.items():
        _exact_int(start, "body start")
        _exact_dict(body, "body")
        _exact_int(body.get("start"), "body start")
        _exact_int(body.get("end"), "body end")
        if body["end"] <= body["start"]:
            raise ValueError("body extents must be nonempty")
    return starts



def _exact_image_data(value, label="data"):
    if type(value) in (bytes, bytearray):
        return value
    if type(value).__name__ == "mmap" and type(value).__module__ == "mmap":
        return value
    raise ValueError("%s must be exact bytes, bytearray or mmap" % label)


def _exact_spec(spec):
    _exact_dict(spec, "spec")
    for key in spec:
        _exact_str(key, "spec key")
    _exact_value(spec, "spec")
    return spec


def _exact_image(image):
    if type(image) in (str, bytes, bytearray, int, float, bool, list, tuple,
                       dict, set, frozenset, type(None)):
        raise ValueError("image must be an exact image object")
    if not (callable(getattr(image, "read", None)) or
            callable(getattr(image, "offset", None))):
        raise ValueError("image must be an exact image object")
    return image


def _exact_secs(secs):
    _exact_list(secs, "sections")
    for sec in secs:
        _exact_dict(sec, "section")
        for key, value in sec.items():
            _exact_str(key, "section key")
            if key == "name":
                _exact_str(value, "section name")
            else:
                _exact_int(value, "section " + key, 1 << 64, -(1 << 63))
    return secs


def _exact_fde(fde):
    _exact_dict(fde, "fde")
    for key, value in fde.items():
        _exact_str(key, "fde key")
        if value is not None:
            _exact_int(value, "fde " + key)
    return fde


def _exact_condition(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    return condition


def _exact_secs_any(secs, label="sections"):
    if type(secs) is dict:
        rows = list(secs.values())
        for key in secs:
            _exact_str(key, label + " key")
    elif type(secs) is list:
        rows = secs
    else:
        raise ValueError("%s must be an exact list or dict" % label)
    if not rows:
        raise ValueError("%s must be nonempty" % label)
    for sec in rows:
        _exact_dict(sec, label + " entry")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec.get(field), label + " " + field)
        _exact_str(sec.get("name"), label + " name")
    return secs


def _exact_segs(segs):
    _exact_list(segs, "segments")
    if not segs:
        raise ValueError("segments must be nonempty")
    for seg in segs:
        _exact_tuple(seg, "segment", 3)
        for value in seg:
            _exact_int(value, "segment field")
    return segs


def _exact_obj(value, label):
    if type(value) in (str, bytes, bytearray, int, float, bool, list,
                       tuple, dict, set, frozenset, type(None)):
        raise ValueError("%s must be an exact object" % label)
    return value


def _exact_schedule(schedule):
    if schedule is None:
        return schedule
    if type(schedule) not in (list, tuple):
        raise ValueError("schedule must be an exact list or tuple")
    for entry in schedule:
        if entry is not None:
            _exact_int(entry, "schedule entry")
    return schedule


def _exact_feat(feat):
    _exact_dict(feat, "features")
    for key, value in feat.items():
        _exact_str(key, "feature name")
        _exact_bool(value, "feature " + key)
    return feat


def _exact_params(parameters):
    _exact_dict(parameters, "parameters")
    if not parameters:
        raise ValueError("parameters must be nonempty")
    for key, value in parameters.items():
        _exact_str(key, "parameter name")
        _exact_int(value, "parameter " + key, 1 << 128, -(1 << 128))
    return parameters


def _exact_int_dict(value, label):
    _exact_dict(value, label)
    for key, item in value.items():
        _exact_int(key, label + " key", 1 << 128, -(1 << 128))
        _exact_int(item, label + " value", 1 << 128, -(1 << 128))
    return value



def _exact_tables():
    _exact_dict(ALL_BODIES, "all bodies")
    _exact_pinned(ALL_BODIES, "all bodies")
    _exact_dict(BODY_SHA256, "body sha256")
    _exact_pinned(BODY_SHA256, "body sha256")
    _exact_dict(CENSUS_EXPECT, "census expect")
    _exact_list(EXPECTED_RELA_HITS, "expected rela hits")
    _exact_pinned(EXPECTED_RELA_HITS, "expected rela hits")
    _exact_list(EXPORTED, "exported")
    _exact_pinned(EXPORTED, "exported")
    _exact_dict(FINDINGS, "findings")
    _exact_pinned(FINDINGS, "findings")
    _exact_str(IO_RS, "io rs")
    _exact_dict(LOCATIONS, "locations")
    _exact_pinned(LOCATIONS, "locations")
    _exact_dict(MESSAGES, "messages")
    _exact_pinned(MESSAGES, "messages")
    _exact_list(OPEN_EDGES, "open edges")
    _exact_pinned(OPEN_EDGES, "open edges")
    _exact_path(OUT, "out")
    _exact_dict(OWNERS, "owners")
    _exact_pinned(OWNERS, "owners")
    _exact_dict(PINNED_BODIES, "pinned bodies")
    _exact_pinned(PINNED_BODIES, "pinned bodies")
    _exact_dict(PINS, "pins")
    _exact_pinned(PINS, "pins")
    _exact_path(ROOT, "root")
    _exact_int(SENTINEL, "sentinel", 1 << 64, -(1 << 63))
    _exact_str(SNAPSHOT, "snapshot")
    _exact_path(TARGET, "target")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(TARGET_SIZE, "target size", 1 << 64, -(1 << 63))
    _exact_str(TIME_RS, "time rs")
    _exact_str(WORK_ITEM, "work item")

def read(data, va, size):
    _exact_data(data)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_int(size, "size", 1 << 128, -(1 << 128))
    for section in sections(data):
        start = section['address']
        if start <= va < start + section['size']:
            off = section['offset'] + va - start
            return data[off:off + size]
    raise KeyError(hex(va))


def fde_extents():
    _exact_tables()
    text = subprocess.run(
        ['readelf', '-wf', str(TARGET)], check=True,
        capture_output=True, text=True).stdout
    extents = []
    for line in text.splitlines():
        if 'pc=' not in line:
            continue
        needle = line.split('pc=')[1].split()[0]
        lo, hi = needle.split('..')
        if int(lo, 16):
            extents.append((int(lo, 16), int(hi, 16)))
    return extents


def body_record(data, extents, extent, expect):
    _exact_data(data)
    _exact_extents(extents)
    _exact_tuple(extent, "extent", 2)
    _exact_int(extent[0], "extent start", 1 << 128, -(1 << 128))
    _exact_int(extent[1], "extent end", 1 << 128, -(1 << 128))
    _exact_hex_text(expect, "expect")
    start, end = extent
    if (start, end) not in extents:
        raise AssertionError(
            f'no FDE extent for {start:#x}..{end:#x}')
    digest = hashlib.sha256(read(data, start, end - start)
                            ).hexdigest()
    if digest != expect:
        raise AssertionError(f'body digest drift at {start:#x}')
    return {'start': hex(start), 'end': hex(end),
            'bytes': end - start, 'sha256': digest}


def disasm_rows(data, start, end):
    _exact_data(data)
    _exact_int(start, "start", 1 << 128, -(1 << 128))
    _exact_int(end, "end", 1 << 128, -(1 << 128))
    text = subprocess.run(
        ['objdump', '-d', '--start-address', hex(start),
         '--stop-address', hex(end), str(TARGET)], check=True,
        capture_output=True, text=True).stdout
    rows = {}
    pattern = re.compile(
        r'^\s+([0-9a-f]+):\t((?:[0-9a-f]{2} )+)\s*\t(.*)$')
    for line in text.splitlines():
        match = pattern.match(line)
        if match:
            va = int(match.group(1), 16)
            raw = bytes.fromhex(match.group(2))
            rows[va] = (raw, match.group(3).strip())
    return rows


def _verified_sites(data, extents, sites, kind_mask):
    """Re-derive each candidate site's containing body and
    confirm, from that body's own disassembly, that the
    site is exactly one instruction there (call/jump kind
    per kind_mask bit 0 = call, bit 1 = jmp)."""
    _exact_data(data)
    _exact_extents(extents)
    if type(sites) not in (list, set, tuple):
        raise ValueError("sites must be an exact container")
    for _s in sites:
        _exact_int(_s, "site", 1 << 128, -(1 << 128))
    _exact_int(kind_mask, "kind_mask", 1 << 128, -(1 << 128))
    owners = {}
    for start, end in extents:
        for va in sites:
            if start <= va < end:
                owners.setdefault(va, (start, end))
    cache = {}
    out = set()
    for va in sites:
        extent = owners.get(va)
        if extent is None:
            continue
        if extent not in cache:
            cache[extent] = disasm_rows(data, *extent)
        row = cache[extent].get(va)
        if row is None:
            continue
        raw, text = row
        if raw[0] == 0xE8 and kind_mask & 1 and \
                text.startswith('call'):
            out.add(va)
        elif raw[0] == 0xE9 and kind_mask & 2 and \
                text.startswith('jmp'):
            out.add(va)
    return out


# rel32 census spans.  A raw scan of the whole .text is
# necessary because an incomplete candidate list would
# understate the graph; the boundary verification is
# what keeps the inflated raw hits honest.
def rel32_census(data, extents, target):
    _exact_data(data)
    _exact_extents(extents)
    _exact_int(target, "target", 1 << 128, -(1 << 128))
    found = {'call': set(), 'jmp': set()}
    for section in sections(data):
        if section['name'] != '.text':
            continue
        base = section['address']
        blob = data[section['offset']:section['offset']
                    + section['size']]
        for kind, opcode in (('call', 0xE8), ('jmp', 0xE9)):
            pos = 0
            while True:
                idx = blob.find(bytes([opcode]), pos)
                if idx < 0:
                    break
                pos = idx + 1
                if idx + 5 > len(blob):
                    continue
                disp = struct.unpack_from('<i', blob, idx + 1)[0]
                if base + idx + 5 + disp == target:
                    found[kind].add(base + idx)
    calls = _verified_sites(data, extents, found['call'], 1)
    jmps = _verified_sites(data, extents, found['jmp'], 2)
    return {'calls': [hex(v) for v in sorted(calls)],
            'jmps': [hex(v) for v in sorted(jmps)]}


def parse_rela(data):
    _exact_data(data)
    secs = {s['name']: s for s in sections(data)}
    entries = []
    for name in ('.rela.dyn', '.rela.plt'):
        sec = secs.get(name)
        if not sec:
            continue
        for off in range(sec['offset'], sec['offset']
                         + sec['size'], 24):
            r_off, r_info, r_add = struct.unpack_from(
                '<QQq', data, off)
            entries.append((r_off, r_info & 0xFFFFFFFF, r_add))
    return entries


def rela_refs(data, va):
    _exact_data(data)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    return [{'offset': hex(off), 'type': typ}
            for off, typ, add in parse_rela(data)
            if add == va]


def chain_rela_hits(data):
    _exact_data(data)
    _exact_tables()
    starts = {start for start, _ in ALL_BODIES.values()}
    hits = []
    for off, typ, add in parse_rela(data):
        if typ == 8 and add in starts:
            hits.append({'offset': hex(off),
                         'addend': hex(add)})
    return hits


def location_record(data, static_va, path_addend, flen,
                    line, col):
    _exact_data(data)
    _exact_int(static_va, "static_va", 1 << 128, -(1 << 128))
    _exact_int(path_addend, "path_addend", 1 << 128, -(1 << 128))
    _exact_int(flen, "flen", 1 << 128, -(1 << 128))
    _exact_int(line, "line", 1 << 128, -(1 << 128))
    _exact_int(col, "col", 1 << 128, -(1 << 128))
    addends = [off for off, typ, add in parse_rela(data)
               if add == path_addend and typ == 8]
    if not addends:
        raise AssertionError('path addend missing')
    path = read(data, path_addend, flen).decode()
    raw = read(data, static_va, 24)
    fields = struct.unpack_from('<QII', raw, 8)
    if fields != (flen, line, col):
        raise AssertionError(
            f'Location drift at {static_va:#x}: {fields}')
    return {'location_static': hex(static_va), 'file': path,
            'file_len_via_rela_addend': flen, 'line': line,
            'col': col,
            'path_rela_offsets': [hex(o) for o in addends]}


def message_record(data, text_va, expect):
    _exact_data(data)
    _exact_int(text_va, "text_va", 1 << 128, -(1 << 128))
    _exact_str(expect, "expect")
    blob = read(data, text_va, len(expect)).decode()
    if blob != expect:
        raise AssertionError(f'message drift at {text_va:#x}')
    return {'text_va': hex(text_va), 'len': len(expect),
            'text': expect}


def analyze(data):
    _exact_data(data)
    _exact_tables()
    if len(data) != TARGET_SIZE:
        raise AssertionError('artifact size drift')
    if hashlib.sha256(data).hexdigest() != TARGET_SHA256:
        raise AssertionError('artifact sha256 drift')
    extents = fde_extents()
    owners = {role: body_record(data, extents, extent,
                                BODY_SHA256[role])
              for role, extent in OWNERS.items()}
    pinned = {role: body_record(data, extents, extent,
                                BODY_SHA256[role])
              for role, extent in PINNED_BODIES.items()}
    census = {}
    for role, target in CENSUS_EXPECT.items():
        got = rel32_census(data, extents,
                           ALL_BODIES[role][0])
        if got != target:
            raise AssertionError(
                f'census drift for {role}: {got}')
        census[role] = got
    locations = {role: location_record(data, *spec)
                 for role, spec in LOCATIONS.items()}
    messages = {role: message_record(data, *spec)
                for role, spec in MESSAGES.items()}
    hits = chain_rela_hits(data)
    if hits != EXPECTED_RELA_HITS:
        raise AssertionError(
            f'pointer census drift: {hits}')
    for va, expect_hex in PINS.items():
        raw = read(data, va, len(bytes.fromhex(expect_hex)))
        if raw.hex() != expect_hex:
            raise AssertionError(f'pin drift at {va:#x}')
    return {
        'artifact': {'snapshot': SNAPSHOT, 'size': len(data),
                     'sha256': TARGET_SHA256},
        'work_item': WORK_ITEM,
        'owners': owners,
        'pinned_bodies': pinned,
        'call_census': census,
        'rela_refs': {
            'chain_bodies': [hex(s) for s in sorted(
                start for start, _ in ALL_BODIES.values())],
            'relative_addend_hits': hits,
        },
        'locations': locations,
        'messages': messages,
        'pins': {hex(va): expect for va, expect in
                 sorted(PINS.items())},
        'findings': FINDINGS,
        'open_edges': OPEN_EDGES,
    }


def exports(data, start, end):
    _exact_data(data)
    _exact_int(start, "start", 1 << 128, -(1 << 128))
    _exact_int(end, "end", 1 << 128, -(1 << 128))
    return subprocess.run(
        ['objdump', '-d', '-M', 'intel',
         '--start-address', hex(start),
         '--stop-address', hex(end), str(TARGET)],
        check=True, capture_output=True, text=True).stdout


def frame_lines(spans):
    _exact_extents(spans, "spans")
    text = subprocess.run(
        ['readelf', '-wf', str(TARGET)], check=True,
        capture_output=True, text=True).stdout
    lines = []
    for line in text.splitlines():
        if 'pc=' not in line:
            continue
        needle = line.split('pc=')[1].split()[0]
        lo, hi = needle.split('..')
        if (int(lo, 16), int(hi, 16)) in spans:
            lines.append(line)
    return lines


def generate():
    _exact_tables()
    data = TARGET.read_bytes()
    records = analyze(data)
    OUT.mkdir(parents=True, exist_ok=True)
    for role in EXPORTED:
        (OUT / f'{role}.objdump.txt').write_text(
            exports(data, *OWNERS[role]))
    (OUT / 'records.json').write_text(
        json.dumps(records, indent=2) + '\n')
    spans = set(ALL_BODIES.values())
    (OUT / 'frames.txt').write_text(
        '\n'.join(frame_lines(spans)) + '\n')
    names = sorted(p.name for p in OUT.iterdir()
                   if p.name != 'MANIFEST.sha256')
    lines = []
    for name in names:
        digest = hashlib.sha256(
            (OUT / name).read_bytes()).hexdigest()
        lines.append(f'{digest}  {name}')
    (OUT / 'MANIFEST.sha256').write_text(
        '\n'.join(lines) + '\n')
    return records


def main():
    _exact_tables()
    if '--generate' in sys.argv:
        generate()
        print('generated', OUT)
        return
    data = TARGET.read_bytes()
    records = analyze(data)
    on_disk = json.loads((OUT / 'records.json').read_text())
    print(json.dumps({'matches': records == on_disk},
                     indent=2))


if __name__ == '__main__':
    main()
