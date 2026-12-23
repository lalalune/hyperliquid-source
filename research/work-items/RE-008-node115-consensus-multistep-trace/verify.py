#!/usr/bin/env python3
"""RE-008 #3926: multi-step consensus traces on node #115 bytes.

Target: Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured binary is never executed: tools/x86_115.py interprets its
instruction bytes. One interpreter memory carries one consensus state through
every step of a trace, so each step starts from the bytes the previous step
left. Executed as target code: the QC consumer 0x2e08750, the certified-hash
check 0x2e1fe30, the ring search 0x24c5f50, the FIFO upsert 0x2cacdb0 with its
map helpers, round advancement 0x2e19920 with its three date helpers, the
local timeout 0x2e154e0, the vote 0x2e07a00 and (trace E) block registration
0x2e1da10 with its pending-map helpers, the commit 0x2e157c0 (trace F) and,
in trace G, all of them on TC-justified blocks. Stubs stand in for the allocator, memcpy,
the conflict diagnostic, proposer selection, the round event sink, the counter,
timers, the clock, timeout signing, TC clone/drop, the signature-map drop step,
the new-block channel send, the event-log liner, hash strings and a lazy Once.

The default mode re-derives facts.tsv, trace.tsv and controls.tsv and fails on
any difference; --write regenerates them.
"""
from __future__ import annotations

import argparse
import hashlib
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

U64 = (1 << 64) - 1
NICHE = 1 << 63
NONE_TAG = NICHE | 1
LIMIT = 0x186A0  # constructor 0x2e1b6b0 at 0x2e1c11d (RE-008-node115-certified-fifo-emulation)

PROCESS_QC, RECORD, SEARCH, UPSERT = 0x2E08750, 0x2E1FE30, 0x24C5F50, 0x2CACDB0
ADVANCE, LOCAL_TIMEOUT = 0x2E19920, 0x2E154E0
DATE_HELPERS = (0x15ED960, 0x162A9A0, 0x16290D0)
FIFO_HELPERS = (0x2DB9A40, 0x24BD820, 0x2DCB4B0, 0x24DEE50, 0x26D4800, 0x1C80650, 0x243DA90, 0x1D5EC30,
                0x1D595D0, 0x2380870, 0x2444FA0, 0x23B9860, 0x2347BA0, 0x1CE9D70, 0x4F44D30, 0x4FA47B0,
                0x1CBBA40, 0x1CCEC40, 0x1CC54F0, 0x58002B0, 0x5962380, 0x58007D0, 0x5962770, 0x5963650)
# The vote 0x2e07a00 and the helpers RE-008-node115-vote-time-emulation executes for the ring
# form: drift 0x1567ba0 with 0x162a290, time addition 0x1570f30, vote data 0x59608b0, ancestor
# walk 0x2e20b00, block clone 0x2e32e60, signed vote 0x2786530, queue push 0x2e223f0 and the
# pending ring search 0x24c5ba0.
VOTE = 0x2E07A00
VOTE_HELPERS = (0x1567BA0, 0x162A290, 0x1570F30, 0x59608B0, 0x2E20B00, 0x2E32E60, 0x2786530, 0x2E223F0,
                0x24C5BA0)
# Block registration 0x2e1da10 (node/src/consensus/mempool.rs; RE-008-node115-hotstuff-commit-and-quorum
# names its stale and duplicate guards) and the helpers it reaches for blocks without
# transactions: transaction-hash filter 0x2383660, ring -> BTreeMap conversion 0x23b6fe0 with
# 0x235c5b0 and 0x2500990, tree insertion 0x26d97e0 with 0x1cb0890, tree iteration 0x238f9a0,
# tree removal 0x243dd70 with 0x26e0f10, 0x1d64900 and 0x1d4a750, and 0x2e210f0 (after a
# displacement; it returns at once while the collection at state+0x2a0 is empty). The vote reaches
# the tree search 0x243cbb0 once the pending map is a tree.
REGISTER = 0x2E1DA10
REGISTER_HELPERS = (0x2383660, 0x23B6FE0, 0x235C5B0, 0x2500990, 0x26D97E0, 0x1CB0890, 0x238F9A0, 0x243CBB0,
                    0x243DD70, 0x26E0F10, 0x1D64900, 0x1D4A750, 0x2E210F0)
# The commit 0x2e157c0 (16,437 B, trace F; node/src/consensus/mempool.rs) and the helpers it reaches
# on blocks without transactions: committed-block Arc 0x4faffd0 with the block clone 0x4fb4830,
# Vec growth 0x5962620, 0x5962540 and 0x5962b60, pending-map pruning 0x22bc9a0 with 0x22b3f00,
# 0x24c3050, 0x239ad30, 0x1d61d30 and 0x1d53d10, the jailed-set difference 0x23168c0 with
# 0x22bfdb0, 0x22b3b10 and 0x2387b20, the stake-row search 0x57f54e0, the heartbeat
# initialisation 0x5a71aa0, the B-tree step 0x2447f90, the outbound extension 0x2317460 with
# 0x2827540, and the proposal attempt 0x2e13ea0 (it returns after the proposer query unless
# this node leads the round). The commit also calls the vote 0x2e07a00.
COMMIT = 0x2E157C0
COMMIT_HELPERS = (0x4FAFFD0, 0x4FB4830, 0x5962620, 0x5962540, 0x5962B60, 0x22BC9A0, 0x22B3F00, 0x24C3050,
                  0x239AD30, 0x1D61D30, 0x1D53D10, 0x23168C0, 0x22BFDB0, 0x22B3B10, 0x2387B20, 0x57F54E0,
                  0x5A71AA0, 0x2447F90, 0x2317460, 0x2827540, 0x2E13EA0, 0x2328280)
# Trace H (blocks with transactions): the batch check 0x2e1f740 with its ring searches 0x24c87d0
# (map at state+0x280) and 0x24c4f90 (map at state+0x2a0), as RE-008-node115-vote-time-emulation
# executes them (the unknown-hash filter 0x2383660 of registration calls it per hash); the ring
# search 0x24c58a0 of the hash set at state+0xd8; the B-tree set insertion 0x1c89780 of the
# ancestor walk 0x2e20b00; and the vote's second batch loop 0x2e080b6..0x2e082ea: the ring search
# 0x24c9aa0 or tree search 0x243cac0 of the (broadcaster, nonce) map at state+0x128, the broadcaster
# check 0x57bbfd0 (slot 0x64e8688) on state+0x300 and the tree search 0x243c7c0 of the ancestor set.
TX_HELPERS = (0x2E1F740, 0x24C87D0, 0x24C4F90, 0x24C58A0, 0x1C89780, 0x24C9AA0, 0x243C7C0, 0x243CAC0, 0x57BBFD0,
              # The commit's transaction path: removal from the first map 0x2dcc970 (with 0x24e3a70) and
              # from the second (ring 0x24dbcf0, tree 0x2dfd4b0), the upserts 0x2cad330 (committed hashes,
              # state+0xb8; with 0x2dbcdb0, 0x24bcf80, 0x24dce70) and 0x2cad030 ((broadcaster, nonce) ->
              # hash, state+0x108; with 0x2db54f0, 0x24bb270, 0x24e3cb0), VecDeque growth reached through
              # TX_SLOTS (0x57ff740, 0x57fed30, 0x57ff9b0, 0x57fe270, 0x5962b60, 0x5962d20, 0x59624d0),
              # 0x2e1f9b0 with 0x23669d0, and the pending-map pruning's Vec growth 0x231e050/0x231dc90,
              # 0x26d28e0 and 0x1cfa2a0, the expired-batch removal 0x24b45f0 (from 0x24c3050) with the
              # Vec growth behind slot 0x64e5128, 0x2dd4310 (from 0x23669d0) and 0x24c1880 (from 0x2e210f0).
              0x24B45F0, 0x5962460, 0x2DD4310, 0x24C1880,
              0x2DCC970, 0x24E3A70, 0x24DBCF0, 0x2DFD4B0, 0x2CAD330, 0x2DBCDB0, 0x24BCF80, 0x24DCE70,
              0x2CAD030, 0x2DB54F0, 0x24BB270, 0x24E3CB0, 0x57FF740, 0x57FED30, 0x57FF9B0, 0x57FE270,
              0x5962D20, 0x59624D0, 0x2E1F9B0, 0x23669D0, 0x231E050, 0x231DC90, 0x26D28E0, 0x1CFA2A0)
# RELATIVE slots of the executed VecDeque growth on the transaction path (targets executed).
TX_SLOTS = (0x64E5DB0, 0x64EBEC8, 0x64E5F48, 0x64E5CE0, 0x64EBEE0, 0x64E5F50, 0x64EBE28, 0x64E5128)
ARC_DROP_BATCH = 0x5A8E7C0  # Arc::drop_slow of a batch's backing (slot 0x64e4cb8; stub, recorded)
# Trace I (transaction admission): add_tx 0x2e1a120 (5,247 B; its event-log record is labelled
# "add_tx" at .rodata 0x6172e3) with the Keccak-256 sponge update 0x5cda910, finalize 0x5cdad40 and
# permutation 0x5cda380 (slots 0x64e0148, 0x64e0150, 0x64ecb70), the batch builder 0x2e215f0 with
# the per-action weight 0x36c5a80 (slot 0x64e4f20), and the first-map representation and insertion
# helpers 0x234cae0, 0x247d530, 0x23b39d0, 0x24fb270, 0x24252e0, 0x2424d90 and 0x2425560.
ADD_TX = 0x2E1A120
ADD_TX_HELPERS = (0x5CDA910, 0x5CDAD40, 0x5CDA380, 0x2E215F0, 0x36C5A80, 0x234CAE0, 0x247D530, 0x23B39D0,
                  0x24FB270, 0x24252E0, 0x2424D90, 0x2425560,
                  0x24BE210, 0x57FF100, 0x59632D0,  # VecDeque growth of the first map (from 0x2424d90)
                  0x2309B80)  # drop of one action (from the batch drop 0x2dfd4b0)
# RELATIVE slots of executed growth on the add_tx path (targets executed).
ADD_TX_SLOTS = (0x64E5E38, 0x64EBEA0)
DECODE = 0x36ABB10  # slot 0x64e87f0: the transaction decoder 0x2e215f0 calls (stub, harness table)
DROP_DECODE_ERROR = 0x2DF6730  # direct call in 0x2e215f0: drop of the decoder's error (stub, recorded)
DECODE_OK = 0x1A2  # 0x2e21659: the decoder's u16 result word that 0x2e215f0 accepts
# Action kinds the trace uses (qword at action +0x10; adjusted A = kind - 0x86, or 0x14 below 0x86,
# as 0x36c5a80, 0x57bbfd0 and the action drop 0x2309b80 compute it): 0x86 (A 0: weight 1, drop
# nothing), 0xdc (A 0x56: weight 1, drop nothing, the broadcaster check's fast path) and 0x88
# (A 2: weight max(Vec length, 1), drop frees the Vec).
VEC_ACTION = 0x88
ACTION = 0x168  # action stride (0x2e216ac; 0x57bbff8)
SOURCE = x.HEAP_BASE + 0x63000  # add_tx's third argument: 20 bytes copied into its event-log record
# Trace J (more than 64 transactions): the representation changes into the B-tree forms and the tree
# insertions and removals they lead to (direct callers in parentheses; each extent is its FDE).
J_HELPERS = (
    # First map state+0x280, ring -> tree at its 65th insertion (0x2e1b026: cmp $0x3f, length):
    # 0x23b39d0 with 0x237e3b0, the sort 0x4f42210 -> 0x4f870d0 (slot 0x64e57d8) and the bulk build
    # 0x1cfdaf0 -> 0x2825770, 0x1cc1140; tree insertion 0x2424d90 -> 0x26d7800 -> 0x1c862c0; tree
    # removal 0x2dcc970 -> 0x26e06a0 -> 0x1d5fa50 -> 0x1d4cab0 -> 0x1c61c30, 0x1ccb3e0, 0x1cc1df0;
    # 0x244ba90 (from 0x234cae0 and 0x247d530).
    0x237E3B0, 0x4F42210, 0x4F870D0, 0x1CFDAF0, 0x2825770, 0x1CC1140, 0x26D7800, 0x1C862C0, 0x26E06A0,
    0x1D5FA50, 0x1D4CAB0, 0x1C61C30, 0x1CCB3E0, 0x1CC1DF0, 0x244BA90,
    # Committed-hash set state+0xd8 (upsert 0x2dbcdb0, cmp $0x3f at 0x2dbceff): 0x23b6620 with
    # 0x2374d40, the sort 0x4f38080 -> 0x4f848d0 (slot 0x64e58b0), the bulk build 0x1cec4a0 ->
    # 0x1cba850; tree insertion 0x26d96c0 (from 0x2cad330) -> 0x1c6b630.
    0x23B6620, 0x2374D40, 0x4F38080, 0x4F848D0, 0x1CEC4A0, 0x1CBA850, 0x26D96C0, 0x1C6B630,
    # (broadcaster, nonce) map state+0x128 (upsert 0x2db54f0, cmp $0x3f at 0x2db5683): 0x23a99d0
    # with 0x235b270, the sort 0x4f398c0 -> 0x4f59330 (slot 0x64e54c0), the bulk build 0x1d19e60 ->
    # 0x266d260, 0x1cbd3f0; tree insertion 0x26dd170 (from 0x2cad030) -> 0x1c70010.
    0x23A99D0, 0x235B270, 0x4F398C0, 0x4F59330, 0x1D19E60, 0x266D260, 0x1CBD3F0, 0x26DD170, 0x1C70010,
    # The pruning 0x22bc9a0's sort through slot 0x64e4e20 (0x4f3ffb0 -> 0x4f56a50 -> 0x4e6c470,
    # recursive, with 0x4e68d20 and 0x5421cd0 through slot 0x64eb330), reached once 65 hashes commit.
    0x4F3FFB0, 0x4F56A50, 0x4E6C470, 0x4E68D20, 0x5421CD0,
)
# RELATIVE slots of the trace J calls above (targets executed).
J_SLOTS = (0x64E57D8, 0x64E58B0, 0x64E54C0, 0x64E4E20, 0x64EB330)
ENTRIES = (PROCESS_QC, ADVANCE, LOCAL_TIMEOUT, VOTE, REGISTER, COMMIT, ADD_TX)
REAL = frozenset((PROCESS_QC, RECORD, SEARCH, UPSERT, ADVANCE, LOCAL_TIMEOUT, VOTE, REGISTER, COMMIT, ADD_TX)
                 + DATE_HELPERS + FIFO_HELPERS + VOTE_HELPERS + REGISTER_HELPERS + COMMIT_HELPERS + TX_HELPERS
                 + ADD_TX_HELPERS + J_HELPERS)

# Direct-call stubs.
DYING_NEXT, DROP_TC, DROP_TIMEOUTS, NOW = 0x2448AA0, 0x2DF8F70, 0x2DFBD90, 0x5C842E0
SIGN_TIMEOUT, CLONE_TC = 0x2786260, 0x2E30150
# RELATIVE slots read by the executed code (slot -> expected target).
SLOTS = {
    0x64E0B18: 0x150B310,  # conflict diagnostic
    0x64E87E0: 0x457CEE0, 0x64E87E8: 0x5BB78F0,  # formatter functions passed to it
    0x64DF4A0: 0x635DE30,  # free
    0x64E86F0: 0x595CB30,  # proposer for (schedule, round, history round)
    0x64E7508: 0x4ECA000,  # round event sink
    0x64E5B78: 0x57E7100,  # counter under the lock at [state+0xad8]
    0x64E0F70: 0x15ED960, 0x64E0F78: 0x162A9A0, 0x64E0AA0: 0x16290D0,  # executed date helpers
    0x64E0840: 0x5CF1FC0,  # timer reset
    0x64DF830: 0x1680C10,  # panic
    0x64E01F8: 0x5BB59D0, 0x64E0F38: 0x5BB5650,  # lock slow paths
    # Read by the vote path (as in RE-008-node115-vote-time-emulation).
    0x64E1278: 0x1567BA0, 0x64E0FC0: 0x162A290, 0x64E1018: 0x1570F30,  # executed time helpers
    0x64E86E0: 0x59608B0,  # vote data (executed)
    0x64E64B0: 0x595E5C0,  # stake set for a round
    0x64E86E8: 0x4D3E310,  # membership in a stake set
    0x64E1390: 0x1588750,  # sign the vote hash
    0x64E0B20: 0x1560A40,  # lazy static read on the membership and timeout exits
    0x64DF848: 0x1681E40,  # panic in 0x162a290
    # Read by block registration.
    0x64E0990: 0x1629690,  # Utc::now for the event-log record
    0x64E0F80: 0x1546570,  # event-log liner: path for the record's date and hour
    0x64E8768: 0x57E8870,  # to_string of a block's hash (conflict and eviction texts)
    0x64DF9F0: 0x5C87D50,  # Once::call slow path for the lazy static at 0x64f01c0 (0x2e20b00)
    0x64DF4C0: 0x1680CAB,  # panic in a cleanup
    0x64E58E0: 0x4F3E700,  # driftsort for 21 or more pending blocks
    # Read by the commit (trace F).
    0x64E87A8: 0x4FAFFD0,  # committed-block Arc (executed)
    0x64E87B0: 0x5962620, 0x64E87B8: 0x5962540, 0x64E5108: 0x5962B60, 0x64E4FE8: 0x5962B60,  # Vec growth
    0x64E5028: 0x5962770,  # Vec growth (transaction rows; executed, not reached without transactions)
    0x64E87C0: 0x5A71AA0,  # heartbeat initialisation for added validators (executed)
    0x64E8738: 0x595C3A0,  # jailed-validator history for a round (stub)
    0x64E8728: 0x57E73D0,  # histogram observation under the lock at [state+0xad0] (stub)
    0x64E4F98: 0x5A8D7C0, 0x64E4FA0: 0x5A8B3E0,  # Arc::drop_slow of a committed block and its transactions (stubs)
    # Trace H.
    0x64E8688: 0x57BBFD0,  # broadcaster check of a batch (executed)
    0x64E4CB8: 0x5A8E7C0,  # Arc::drop_slow of a batch's backing (stub)
    # Trace I.
    0x64E0148: 0x5CDA910, 0x64E0150: 0x5CDAD40, 0x64ECB70: 0x5CDA380,  # Keccak-256 (executed)
    0x64E4F20: 0x36C5A80,  # per-action weight (executed)
    0x64E87F0: 0x36ABB10,  # transaction decoder (stub)
}
# Direct-call stub of block registration: the unbounded channel send at state+0x340.
SEND = 0x2CEDF60
# The send's third argument is a panic Location (file "node/src/consensus/mempool.rs", line, column;
# read in static_facts), not a vtable as the name says: 809:14 for registration, 338:32 for add_tx.
SEND_VTABLE = 0x6451BE8
SEND_LOCATION_ADD_TX = 0x6451C00
LINER_SITES = {0x2E1DD5B: "register_block", 0x2E1E6A4: "store_block_unknown_tx_hashes",
               0x2E1EE2D: "evicting_displaced_block",  # labels at 0x6171ad, 0x61715d, 0x617207
               # The commit: 0x61717a, 0x617198, 0x6172ae, 0x6171bb.
               0x2E16E78: "committed", 0x2E1722E: "committed_block_sizes", 0x2E188E4: "dropping_txs",
               0x2E18C94: "dropping_blocks",
               # add_tx: the record ("add_tx", hash, source, "ok") or ("add_tx", "err", hash, source, &error).
               0x2E1A58D: "add_tx_ok", 0x2E1A7F5: "add_tx_err"}
ONCE_STATE = 0x64F01D8  # Once of the lazy static at 0x64f01c0; the image holds 3 (incomplete)
# Direct-call stubs of the vote path.
HASH, REQUEST, DROP_SET, DROP_JUSTIFICATION, DROP_ERROR = 0x57E8D40, 0x2E20050, 0x246FA80, 0x2DFC290, 0x2DFA490
BATCH_CHECK = 0x2E1F740  # per-transaction check (executed; trace H)
# Batch maps of 0x2e1f740 (trace H; layouts of RE-008-node115-vote-time-emulation): state offset,
# ring element size (32-byte key, then the value) and the offset of the 0x48-byte batch value
# 0x2e1f740 returns inside the element's value (+0x38 the backing Arc, +0x40 the auxiliary word).
BATCH_MAPS = {"first": (0x280, 0x78, 0x10), "second": (0x2A0, 0x68, 0x0)}
# Trace J: B-tree node layouts (key size, value offset, value size, length offset, edge offset).
FIRST_TREE = (32, 0x168, 0x58, 0x532, 0x538)  # first map state+0x280: hash -> 0x58-byte batch
COMMITTED_TREE = (32, 0x160, 0, 0x16A, 0x170)  # committed-hash set state+0xd8: hash -> ()
NONCE_TREE = (32, 0x160, 32, 0x2CA, 0x2D0)  # state+0x128: (broadcaster, pad, nonce) -> hash
TX_MAP_FORMS = (("first", 0x280), ("second", 0x2A0), ("committed", 0xD8), ("nonces", 0x128))
BATCH_HEADERS = (0x280, 0x2C0)  # both map headers; written by the `batch` step and the commit
# Broadcaster addresses of the batches (value +0x20) and the harness-written set of state+0x300
# that 0x57bbfd0 searches first (B-tree of 20-byte keys at node+0x8, length u16 +0xe6).
BROADCASTERS = {"p": bytes([0x70] * 20), "q": bytes([0x71] * 20)}
ALLOWED = 0x300  # state offset
TX_FIFOS = (0xB8, 0x158)  # the two FIFOs before the certified one; written by the commit (trace H)
MEMCMP_SLOT, MEMCMP_MARK = 0x64DFB50, x.MARK_BASE + 0xB50
VOTE_PROPOSER_SITE = 0x2E08507  # the vote's proposer query (QC round + 2, set round)
DRIFT_CMP = 0x2E0849C  # ucomisd .rodata 0x459518 (3.5), xmm0
CVT32_SITES = {0x1567BCD, 0x2E16A0E, 0x2E16A6A, 0x2E17A95}  # then the commit's interval histograms and its transaction-age histogram (trace H)
FIFO_SLOTS = (0x64DF480, 0x64DF488, 0x64DF490, 0x64DF498, 0x64DF4C0, 0x64DF580, 0x64DF588, 0x64DF590,
              0x64DF6B8, 0x64DF730, 0x64DF770, 0x64E59A8, 0x64E5DF0, 0x64E5F58, 0x64E6AB8, 0x64EBF28,
              0x64DF570)
GROW_SLOT = 0x64E86D8  # outbound Vec growth in 0x2e154e0 (never reached: capacity is ample)
MALLOC, REALLOC, FREE, LOG = 0x6355830, 0x635A7A0, 0x635DE30, 0x150B310
MEMCPY_SLOT, MEMMOVE_SLOT = 0x64DF508, 0x64DF568
MEMCPY_MARK, MEMMOVE_MARK = x.MARK_BASE + 0x508, x.MARK_BASE + 0x568
UNEXPECTED = (0x1680C10, 0x5BB59D0, 0x5BB5650, 0x1681E40, 0x1680CAB, 0x4F3E700)

STATE = x.HEAP_BASE + 0x10000
STATE_SIZE = 0x1000
OBJ, FIFO = STATE + 0xB8, STATE + 0x158
QCBUF = x.HEAP_BASE + 0x20000
TCBUF = x.HEAP_BASE + 0x2F000
METRIC_LOCK, CELL_LOCK = x.HEAP_BASE + 0x30000, x.HEAP_BASE + 0x31000
TIMER_PRIMARY, TIMER_LEADER = x.HEAP_BASE + 0x32000, x.HEAP_BASE + 0x33000
OUTBUF, OUTCAP = x.HEAP_BASE + 0x40000, 64
REG_OUT, REG_BLOCK, REG_HASH = x.HEAP_BASE + 0x60000, x.HEAP_BASE + 0x61000, x.HEAP_BASE + 0x62000
STAKE_SET = x.HEAP_BASE + 0x34000
JAILED_SET = x.HEAP_BASE + 0x36000
ARC_DROP_BLOCK, ARC_DROP_TXS = 0x5A8D7C0, 0x5A8B3E0
COMMIT_LOCK, INTERVAL_LOCK = x.HEAP_BASE + 0x35000, x.HEAP_BASE + 0x37000  # [state+0x378], [state+0xad0]
TX_LOCK = x.HEAP_BASE + 0x38000  # [state+0x370]: Arc'd lock of the committed-transaction histogram (trace H)
PENDING, PENDING_CAP, ELEMENT = x.HEAP_BASE + 0x50000, 16, 0x198  # pending-block ring at +0x2c0
ARENA, ARENA_END = x.HEAP_BASE + 0x100000, x.HEAP_BASE + x.HEAP_SIZE

SELF = bytes(range(0x31, 0x31 + 20))
OTHER = bytes([0x61] * 20)
NOW_SECS, NOW_NANOS = 5000, 250_000_000
EPOCH = (0xF6401A, 0, 0)  # constructor value of +0xb90 and +0xb9c (1970-01-01 00:00:00)
DATE_2026_12_16 = 2026 << 13 | 350 << 4 | 0o12

# Named state fields; a write outside them fails the run.
FIELDS = {
    "outbound": (0x3C0, 0x18), "fifo": (0x158, 0x50), "highest_qc": (0x720, 0x68), "timeouts": (0x818, 0x20),
    "last_tc": (0x838, 0x90), "counter": (0x8C8, 8), "flags": (0x8D0, 2), "primary": (0xAA0, 1),
    "leader": (0xAC0, 1), "round": (0xAE0, 8), "voted": (0xAE8, 8), "min_vote": (0xB90, 12),
}
PENDING_HEADER = (0x2C0, 0x20)  # written only by the harness `block` step and by 0x2e1da10
COMMITTED = 0x380  # written by the commit 0x2e157c0 (trace F) and by the harness `committed` step (trace E)
COMMIT_TIMES = (0xBA8, 0xBC0)  # written only by the commit


class Mismatch(Exception):
    pass


def require(cond, what):
    if not cond:
        raise Mismatch(what)


def h(label):
    """32-byte stand-in block hash; every byte depends on the label (mirrored in the Rust test)."""
    raw = label.encode()
    return bytes(((i * 0x1D) ^ raw[i % len(raw)]) & 0xFF for i in range(32))


KECCAK_RC = (0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
             0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
             0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
             0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
             0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
             0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008)
KECCAK_ROT = ((0, 36, 3, 41, 18), (1, 44, 10, 45, 2), (62, 6, 43, 15, 61), (28, 55, 25, 21, 56),
              (27, 20, 39, 8, 14))


def keccak256(data):
    """Keccak-256 (rate 136, delimiter 0x01) written from the specification, used only to label
    the hash add_tx computes with the target's own sponge (0x5cda910/0x5cdad40/0x5cda380); a
    label lookup that misses fails the trace."""
    rol = lambda v, n: ((v << n) | (v >> (64 - n))) & U64 if n else v
    msg = bytearray(data) + b"\x01"
    msg += bytes(-len(msg) % 136)
    msg[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(msg), 136):
        for k in range(17):
            a[k % 5][k // 5] ^= struct.unpack_from("<Q", msg, off + 8 * k)[0]
        for rc in KECCAK_RC:
            c = [a[i][0] ^ a[i][1] ^ a[i][2] ^ a[i][3] ^ a[i][4] for i in range(5)]
            d = [c[(i - 1) % 5] ^ rol(c[(i + 1) % 5], 1) for i in range(5)]
            b = [[0] * 5 for _ in range(5)]
            for i in range(5):
                for j in range(5):
                    b[j][(2 * i + 3 * j) % 5] = rol(a[i][j] ^ d[i], KECCAK_ROT[i][j])
            a = [[b[i][j] ^ (~b[(i + 1) % 5][j] & b[(i + 2) % 5][j]) for j in range(5)] for i in range(5)]
            a[0][0] ^= rc
    return b"".join(struct.pack("<Q", a[k % 5][k // 5]) for k in range(4))


def tx_bytes(label, size):
    """Bytes of a transaction: the label, then '/' up to `size` (the decoder is a stub)."""
    raw = label.encode()
    require(size >= len(raw), "transaction size")
    return raw + b"/" * (size - len(raw))


def qc_record(round_, label):
    """0x68-byte QC as 0x2e08750 reads it: empty tree signature map (+0x00..+0x20), words at
    +0x20/+0x28, round +0x30, +0x38, the history word +0x40 read by 0x2e19920 through
    state+0x760, and the block hash +0x48."""
    return struct.pack("<4Q", NICHE, 0, 0, 0) + struct.pack("<5Q", 0x51, 0x52, round_, 0x53, 1000 + round_) + h(label)


def tc_record(round_, high_qc):
    """0x90-byte TC (layout of RE-008-node115-block-rules-and-tc-verify, the same as a block's TC
    at +0x18): the 0x68-byte high QC, an empty tree signature map at +0x68, the round at +0x88.
    The `tc` step passes the state's highest QC as the high QC; the proposal attempt 0x2e13ea0
    compares its round (+0x30, state +0x868) with the highest QC's (state +0x750)."""
    return high_qc + struct.pack("<4Q", NICHE, 0, 0, 0) + struct.pack("<Q", round_)


def leader(round_):
    """Proposer schedule of the stub: this node leads every third round."""
    return round_ % 3 == 0


# ---------------------------------------------------------------- local decoding (as in
# RE-008-node115-advance-round-emulation): the shared decoder stops at `lock cmpxchg r/m8, r8`
# and `shld r/m64, r64, cl`; both are re-decoded from the forms it models.
SHARED_DECODE = x.decode
LOCAL_SITES = {}


def decode_local_forms(read, va):
    try:
        return SHARED_DECODE(read, va)
    except x.EvidenceError:
        raw = bytes(read(va, 16))
    lock = raw[0] == 0xF0
    p = 1 if lock else 0
    rex = raw[p] if 0x40 <= raw[p] <= 0x4F else 0
    p += 1 if rex else 0
    if not lock and raw[p] == 0x0F and raw[p + 1] == 0x50 and raw[p + 2] >> 6 == 3 and rex in (0, 0x40, 0x41, 0x44, 0x45):
        # `movmskps r32, xmm` in 0x2e20b00 (as RE-008-node115-vote-time-emulation decodes it).
        reg = (raw[p + 2] >> 3 & 7) | (rex >> 2 & 1) << 3
        rm = (raw[p + 2] & 7) | (rex & 1) << 3
        row = x.Insn(va, p + 3, "movmskps", ("r", reg), ("x", rm), 4)
        LOCAL_SITES[va] = raw[:row.size].hex()
        return row
    byte_cmpxchg = raw[p + 1] == 0xB0 and lock and rex in (0, 0x41)
    shld_cl = raw[p + 1] == 0xA5 and not lock and rex == 0x48
    if raw[p] != 0x0F or not (byte_cmpxchg or shld_cl):
        raise x.EvidenceError("undecodable form at %#x: %s" % (va, raw[:6].hex()))
    sub = raw[:p + 1] + bytes([0xB1 if raw[p + 1] == 0xB0 else 0xAD]) + raw[p + 2:]
    row = SHARED_DECODE(lambda at, count: sub[at - va:at - va + count], va)
    if raw[p + 1] == 0xB0:
        require(row.op == "cmpxchg" and row.b[0] == "r" and row.b[1] < 4, "byte cmpxchg register")
        row.width = 1
    else:
        require(row.op == "shrd" and row.target is None, "shld by cl")
        row.op = "shld"
    LOCAL_SITES[va] = raw[:row.size].hex()
    return row


class local_forms:
    def __enter__(self):
        x.decode = decode_local_forms

    def __exit__(self, *exc):
        x.decode = SHARED_DECODE


def put_qc(mem, qc, qc_rounds, parent):
    """A 0x68-byte QC inside a block: empty tree signature map, the pair, (round, f38, f40) at
    +0x30 and the certified hash at +0x48."""
    w = mem.write
    w(qc + 0x00, 8, NICHE)
    for off in (0x08, 0x10, 0x18):
        w(qc + off, 8, 0)
    mem.put_bytes(qc + 0x20, bytes(range(0xC0, 0xD0)))
    for i, word in enumerate(qc_rounds):
        w(qc + 0x30 + 8 * i, 8, word)
    mem.put_bytes(qc + 0x48, parent)


def qc_words(q):
    return (q, max(q, 1) - 1, 0)


def put_block(mem, block, just, parent, time, high_parent=None, txs=(1, 0)):
    """A 0x178-byte block without transactions; time at +0x110 (layout of
    RE-008-node115-vote-time-emulation). `just` is a QC round q: tag 0x8000000000000001 at +0x18,
    the QC (q, q - 1, 0) at +0x20 whose +0x48 hash is `parent`. Or ("tc", r, qh, extra) (trace G,
    layout of RE-008-node115-block-rules-and-tc-verify): the TC at +0x18 with its high QC
    (qh, qh - 1, 0) at +0x18 certifying `high_parent`, an empty tree signature map at +0x80 and
    the TC round r at +0xa0, then the optional extra QC at +0xa8: None (0x8000000000000001), or
    (extra, extra - 1, 0) certifying `parent`. `txs` is (pointer, count) of the transaction-hash
    Vec at +0x00 (capacity = count), +0x08, +0x10 (32 bytes each; trace H); dangling 1 when empty."""
    w = mem.write
    w(block + 0x00, 8, txs[1])
    w(block + 0x08, 8, txs[0])
    w(block + 0x10, 8, txs[1])
    if isinstance(just, tuple):
        _, tc_round, qh, extra = just
        put_qc(mem, block + 0x18, qc_words(qh), high_parent)
        w(block + 0x80, 8, NICHE)
        for off in (0x88, 0x90, 0x98):
            w(block + off, 8, 0)
        w(block + 0xA0, 8, tc_round)
        if extra is None:
            require(parent == high_parent, "TC block parent is its high QC's block")
            w(block + 0xA8, 8, NONE_TAG)
        else:
            put_qc(mem, block + 0xA8, qc_words(extra), parent)
    else:
        w(block + 0x18, 8, NONE_TAG)
        put_qc(mem, block + 0x20, qc_words(just), parent)
        w(block + 0xA8, 8, NONE_TAG)
    for i, word in enumerate(time):
        w(block + 0x110 + 4 * i, 4, word)
    mem.put_bytes(block + 0x11C, bytes(range(0xE0, 0xF4)))


def block_round(mem, block):
    """Round of a pending block as 0x2e157c0 (0x2e15d06..0x2e15d1f) and 0x59d6b9a derive it: the
    justification round (QC +0x50, or TC +0xa0 when +0x18 is not the QC tag) plus 1."""
    return mem.read(block + (0x50 if mem.read(block + 0x18, 8) == NONE_TAG else 0xA0), 8) + 1


def fmt_just(just):
    """Input column form of a justification: the QC round, or tc<r>/<qh>/<high parent>[/<extra>]."""
    if isinstance(just, tuple):
        _, r, qh, hp, extra = just
        return f"tc{r}/{qh}/{hp}" + ("" if extra is None else f"/{extra}")
    return str(just)


def fmt_time(t):
    return ":".join(f"{v:#x}" if i == 0 else str(v) for i, v in enumerate(t))


# Exits of 0x2e07a00 (RE-008-node115-vote-time-emulation): (label, an address the path must
# reach, an address it must not reach); the first label that fits is the exit.
EXITS = [
    ("pacing", VOTE, 0x2E07A51),
    ("voted", 0x2E07A67, 0x2E07A7B),
    ("committed", 0x2E07A7B, 0x2E07A88),
    ("no_block", 0x2E07A88, 0x2E07D0A),
    ("tx_missing", 0x2E07F8F, None),  # trace H: a hash in neither batch map, request reason 3
    ("parent_missing", 0x2E082A4, 0x2E07F5D),
    ("time_order", 0x2E07D0A, 0x2E07F5D),
    ("ancestors", 0x2E0808B, 0x2E0809A),
    ("batch_refused", 0x2E08617, 0x2E0840D),  # trace H: the second batch loop or its size bound
    ("stake", 0x2E0840D, 0x2E08421),
    ("member", 0x2E0844F, 0x2E0845D),
    ("timed_out", 0x2E0845D, 0x2E0846A),
    ("drift", DRIFT_CMP, 0x2E084AA),
    ("proposer", 0x2E08507, 0x2E0851B),
    ("vote", 0x2E0851B, None),
]


def classify(seen):
    for label, reached, missed in EXITS:
        if reached in seen and missed not in seen:
            return label
    raise Mismatch("unclassified vote exit")


# ---------------------------------------------------------------- machine

class LocalMachine(x.Machine):
    """Executes the two forms the shared machine lacks on the vote path: `movmskps` (sign bit
    of each 32-bit lane) and the 32-bit `cvtsi2sd` at 0x1567bcd; records the drift operand at
    0x2e0849c."""

    def step(self, row):
        self.last_va = row.va
        if row.va == DRIFT_CMP:
            self.drift_bits = self.xmm[0] & x.MASK[8]
        if row.op == "movmskps":
            value = self.xmm[row.b[1]]
            self.put(row.a, 4, sum((value >> (32 * lane + 31) & 1) << lane for lane in range(4)))
            return row.next
        if row.va in CVT32_SITES:
            raw = bytes(self.read_code(row.va, row.size))
            require(raw[:3] == b"\xf2\x0f\x2a" and raw[3] >> 6 == 3, "32-bit cvtsi2sd form")
            src, dst = raw[3] & 7, raw[3] >> 3 & 7
            value = self.regs[src] & 0xFFFFFFFF
            value -= (1 << 32) if value & 0x80000000 else 0
            self.set_low(dst, x.to_bits(float(value)))
            LOCAL_SITES[row.va] = raw.hex()
            return row.next
        return super().step(row)


class Trace:
    def __init__(self, img, patches=None):
        self.img = img
        self.events = []
        self.sizes = {}
        self.brk = ARENA
        self.labels = {}
        self.entry = None
        self.block_tc_clones = 0
        m = LocalMachine(img, patches)
        m.drift_bits = None
        m.step_limit = 3_000_000
        m.real = REAL
        rel = img.relative()
        for slot, target in SLOTS.items():
            require(rel.get(slot) == target, f"slot {slot:#x}")
            m.memory.statics[slot] = target
        for slot in FIFO_SLOTS + TX_SLOTS + ADD_TX_SLOTS + J_SLOTS + (GROW_SLOT,):
            m.memory.statics[slot] = rel[slot]
        m.memory.statics[MEMCPY_SLOT] = MEMCPY_MARK
        m.memory.statics[MEMMOVE_SLOT] = MEMMOVE_MARK
        m.calls[DYING_NEXT] = self.on_dying_next
        m.calls[DROP_TC] = lambda cpu: self.events.append(("drop_tc",))
        m.calls[DROP_TIMEOUTS] = lambda cpu: self.events.append(("drop_timeouts",))
        m.calls[NOW] = self.on_now
        m.calls[SIGN_TIMEOUT] = self.on_sign
        m.calls[CLONE_TC] = self.on_clone_tc
        m.slots[0x595CB30] = self.on_proposer
        m.slots[0x4ECA000] = self.on_event
        m.slots[0x57E7100] = self.on_counter
        m.slots[0x5CF1FC0] = self.on_timer
        m.slots[FREE] = lambda cpu: self.events.append(("free", cpu.regs[x.RSI]))
        m.slots[MALLOC] = self.on_malloc
        m.slots[REALLOC] = self.on_realloc
        m.slots[LOG] = self.on_log
        m.slots[MEMCPY_MARK] = self.on_copy
        m.slots[MEMMOVE_MARK] = self.on_copy
        for target in UNEXPECTED + (rel[GROW_SLOT],):
            m.slots[target] = self.on_unexpected
        # Vote path.
        m.memory.statics[MEMCMP_SLOT] = MEMCMP_MARK
        m.slots[MEMCMP_MARK] = self.on_memcmp
        m.calls[HASH] = self.on_hash
        m.calls[REQUEST] = self.on_request
        m.calls[DROP_SET] = lambda cpu: self.events.append(("drop_set",))
        m.calls[DROP_JUSTIFICATION] = lambda cpu: self.events.append(("drop_justification",))
        m.calls[DROP_ERROR] = lambda cpu: self.events.append(("drop_error", cpu.memory.read(cpu.regs[x.RDI], 1)))
        m.slots[0x595E5C0] = self.on_stake
        m.slots[0x4D3E310] = self.on_member
        m.slots[0x1588750] = self.on_sign_vote
        m.slots[0x1560A40] = lambda cpu: self.events.append(("lazy",))
        # Block registration.
        m.calls[SEND] = self.on_send
        m.slots[0x1629690] = self.on_utc
        m.slots[0x1546570] = self.on_liner
        m.slots[0x57E8870] = self.on_hash_string
        m.slots[0x5C87D50] = self.on_once
        # Commit.
        m.slots[0x595C3A0] = self.on_jailed
        m.slots[0x57E73D0] = self.on_histogram
        m.slots[ARC_DROP_BLOCK] = self.on_drop_committed
        m.slots[ARC_DROP_TXS] = lambda cpu: self.events.append(("drop_committed_txs",))
        m.slots[ARC_DROP_BATCH] = self.on_drop_batch
        # Transaction admission (trace I).
        m.slots[DECODE] = self.on_decode
        m.calls[DROP_DECODE_ERROR] = lambda cpu: self.events.append(("drop_decode_error",))
        self.decoded = {}
        self.tx_keys = {}
        self.tx_arc = None
        self.fingerprints = {}
        self.arcs = {}
        m.memory.reset()
        self.m = m

    # -------------------------------------------------------------- stubs
    def on_unexpected(self, cpu):
        raise x.Panicked("unexpected panic, slow path or growth")

    def take(self, size):
        self.brk = (self.brk + 0xF) & ~0xF
        ptr = self.brk
        self.brk += size
        require(self.brk <= ARENA_END, "arena exhausted")
        self.sizes[ptr] = size
        return ptr

    def on_malloc(self, cpu):
        cpu.regs[x.RAX] = self.take(cpu.regs[x.RDI])

    def on_realloc(self, cpu):
        r = cpu.regs
        old, size = r[x.RDI], r[x.RSI]
        require(old in self.sizes, f"realloc of unknown block {old:#x}")
        new = self.take(size)
        cpu.memory.copy(new, old, min(size, self.sizes[old]))
        cpu.regs[x.RAX] = new

    def on_copy(self, cpu):
        r = cpu.regs
        cpu.memory.copy(r[x.RDI], r[x.RSI], r[x.RDX])
        cpu.regs[x.RAX] = r[x.RDI]

    def on_dying_next(self, cpu):
        # Contract stand-in for the B-tree IntoIter step that drops a replaced or rejected
        # QC's signature map. Every QC here carries an empty map (length word 0): None.
        r, mem = cpu.regs, cpu.memory
        require(mem.read(r[x.RSI] + 0x40, 8) == 0, "non-empty signature map")
        mem.write(r[x.RDI], 8, 0)
        self.events.append(("drop_sigs",))

    def on_log(self, cpu):
        r, mem = cpu.regs, cpu.memory
        data = mem.read(r[x.RDX], 8)
        args = mem.read(data + 8, 8)
        round_ = mem.read(mem.read(args + 16, 8), 8)
        incoming = mem.bytes_at(mem.read(args + 32, 8), 32)
        existing = mem.bytes_at(mem.read(args + 48, 8), 32)
        self.events.append(("conflict", round_, self.name(incoming), self.name(existing)))

    def on_now(self, cpu):
        require(cpu.regs[x.RDI] == 1, "clock id")
        cpu.regs[x.RAX] = NOW_SECS
        cpu.regs[x.RDX] = NOW_NANOS
        cpu.keep_rdx = True

    def on_proposer(self, cpu):
        r, mem = cpu.regs, cpu.memory
        require(r[x.RSI] == STATE + 0x788, "proposer schedule pointer")
        round_ = r[x.RDX]
        # The vote asks for (QC round + 2, set round); the advance passes the history word.
        # (The vote's query is the call at 0x2e08507, also when the commit runs the vote.)
        require(self.m.last_va == VOTE_PROPOSER_SITE or r[x.RCX] == mem.read(STATE + 0x760, 8),
                "history word is state+0x760")
        self.events.append(("proposer", round_, r[x.RCX]))
        mem.write(r[x.RDI], 1, 0x2E)
        mem.put_bytes(r[x.RDI] + 1, SELF if leader(round_) else OTHER)

    def on_event(self, cpu):
        r, mem = cpu.regs, cpu.memory
        require(r[x.RDI] == STATE + 0x3D8, "event sink")
        ev = r[x.RSI]
        has_tc = mem.read(ev, 1)
        kind = mem.read(ev + 1, 1) if has_tc else "-"
        self.events.append(("event", has_tc, kind, mem.read(ev + 0xA0, 8), mem.read(ev + 0xA8, 8)))

    def on_counter(self, cpu):
        r, mem = cpu.regs, cpu.memory
        if r[x.RDI] == COMMIT_LOCK + 0x18:
            # The commit's three gauges under [state+0x378]: 0 committed blocks, 1 committed
            # transactions (capped at i64::MAX), 2 the third sum (transaction bytes; 0 here).
            require(mem.read(COMMIT_LOCK + 0x10, 1) == 1, "commit gauge under lock")
            self.events.append(("gauge", r[x.RSI] & 0xFFFFFFFF, r[x.RDX]))
            return
        require(r[x.RDI] == METRIC_LOCK + 0x18 and mem.read(METRIC_LOCK + 0x10, 1) == 1, "counter under lock")
        self.events.append(("counter", r[x.RSI] & 0xFFFFFFFF))

    def on_histogram(self, cpu):
        # 0x57e73d0(lock+0x18, id, xmm0): ids 0x13 and 0x14 per committed block (seconds since
        # the previous committed block's time at +0xba8, and since the previous commit's clock
        # reading at +0xbb4).
        r, mem = cpu.regs, cpu.memory
        lock = r[x.RDI] - 0x18
        require(lock in (INTERVAL_LOCK, TX_LOCK) and mem.read(lock + 0x10, 1) == 1, "histogram under lock")
        self.events.append(("hist", r[x.RSI] & 0xFFFFFFFF, repr(x.to_float(cpu.xmm[0] & x.MASK[8]))))

    def on_drop_committed(self, cpu):
        # Arc::drop_slow of a committed block 0x4faffd0 built (the commit drops the list when the
        # chain walk fails); the block clone sits at +0x10 of the Arc allocation.
        arc = self.m.memory.read(cpu.regs[x.RDI], 8)
        self.events.append(("drop_committed", self.fingerprints.get(self.fingerprint(arc + 0x10), "?")))

    def on_drop_batch(self, cpu):
        # Arc::drop_slow(&arc) of a batch's backing once its strong count reached 0 (trace H).
        arc = self.m.memory.read(cpu.regs[x.RDI], 8)
        require(self.m.memory.read(arc, 8) == 0, "batch Arc strong count")
        require(arc in self.arcs, "dropped batch Arc")
        self.events.append(("drop_batch", self.arcs[arc]))

    def on_decode(self, cpu):
        """Stand-in for the decoder 0x36abb10(out, bytes, len) that 0x2e215f0 calls (slot
        0x64e87f0): the harness table maps a transaction's bytes to (nonce, broadcaster, actions),
        or None for a decoding failure. Ok is the u16 0x1a2 at out+0, then the 0x38 bytes 0x2e215f0
        copies into the batch value (0x2e21666..0x2e21694): action Vec (+0x08 capacity, +0x10
        pointer, +0x18 length; 0x168-byte actions), nonce +0x20, broadcaster +0x28..+0x3c. An action
        is zero but for its kind (qword +0x10) and the harness words. A failure writes word 0
        (never 0x1a2)."""
        r, mem = cpu.regs, cpu.memory
        data = mem.bytes_at(r[x.RSI], r[x.RDX])
        require(data in self.decoded, "decoder input")
        label, entry = self.decoded[data]
        out = r[x.RDI]
        if entry is None:
            mem.put_bytes(out, bytes(0x70))
            self.events.append(("decode", label, "err"))
            return
        nonce, who, actions = entry
        buf = self.take(ACTION * len(actions)) if actions else 8
        for i, (kind, count) in enumerate(actions):
            at = buf + ACTION * i
            mem.put_bytes(at, bytes(ACTION))
            mem.write(at + 0x10, 8, kind)
            if kind == VEC_ACTION:
                # The Vec at +0x18 (capacity, pointer, length) of 0x50-byte elements that the
                # weight 0x36c5aa8 counts (max(length, 1)) and the drop 0x230a0c7 frees.
                elems = self.take(0x50 * count) if count else 8
                if count:
                    mem.put_bytes(elems, bytes(0x50 * count))
                for off, word in ((0x18, count), (0x20, elems), (0x28, count)):
                    mem.write(at + off, 8, word)
            else:
                require(count == 0 and kind in (0x86, 0xDC), "action kind without fields")
        mem.put_bytes(out, bytes(0x40))
        mem.write(out, 2, DECODE_OK)
        for off, word in ((0x08, len(actions)), (0x10, buf), (0x18, len(actions)), (0x20, nonce)):
            mem.write(out + off, 8, word)
        mem.put_bytes(out + 0x28, BROADCASTERS[who])
        self.events.append(("decode", label, "ok"))

    def on_jailed(self, cpu):
        # 0x595c3a0(out, schedule, round): Ok (0x2e) with the same empty jailed set for every
        # round, so the commit sees no validator-set change.
        r, mem = cpu.regs, cpu.memory
        require(r[x.RSI] == STATE + 0x788, "jailed schedule pointer")
        self.events.append(("jailed", r[x.RDX]))
        mem.write(r[x.RDI], 1, 0x2E)
        mem.write(r[x.RDI] + 8, 8, JAILED_SET)

    def on_timer(self, cpu):
        r = cpu.regs
        self.events.append(("timer", {TIMER_PRIMARY: "primary", TIMER_LEADER: "leader"}[r[x.RDI]]))

    def on_sign(self, cpu):
        # 0x2786260 signs the timeout record built at rsp+0x68: high QC copy at +0x00..+0x68
        # (round +0x30, history word +0x40, hash +0x48), the round at +0x78 and the address at +0x80.
        r, mem = cpu.regs, cpu.memory
        rec = r[x.RSI]
        require(r[x.RDX] == STATE + 0xAF8, "signing key pointer")
        require(mem.bytes_at(rec + 0x80, 20) == SELF, "timeout signer address")
        self.events.append(("sign", mem.read(rec + 0x78, 8), mem.read(rec + 0x30, 8),
                            self.name(mem.bytes_at(rec + 0x48, 32)), mem.read(rec + 0x40, 8)))
        mem.put_bytes(r[x.RDI], b"\x99" * 0xE0)

    def on_clone_tc(self, cpu):
        r, mem = cpu.regs, cpu.memory
        if r[x.RSI] != STATE + 0x838:
            # Trace G: the block clone 0x2e32e60 clones a block's TC (+0x18 of the block). Its
            # high QC and signature map are empty trees, so a byte copy is the clone; not recorded.
            src = r[x.RSI]
            require(mem.read(src, 8) == NICHE and mem.read(src + 0x68, 8) == NICHE
                    and mem.read(src + 0x80, 8) == 0,
                    "block TC clone source")
            self.block_tc_clones += 1
            mem.copy(r[x.RDI], src, 0x90)
            return
        mem.copy(r[x.RDI], r[x.RSI], 0x90)
        self.events.append(("clone_tc", mem.read(r[x.RSI] + 0x88, 8)))

    # -------------------------------------------------------------- vote-path stubs
    def on_memcmp(self, cpu):
        r, mem = cpu.regs, cpu.memory
        a, b = mem.bytes_at(r[x.RDI], r[x.RDX]), mem.bytes_at(r[x.RSI], r[x.RDX])
        cpu.regs[x.RAX] = 0 if a == b else 1 if a > b else U64

    def on_hash(self, cpu):
        # 0x57e8d40(out, input): tag 0 hashes the candidate block, tag 1 the vote data. The
        # stand-in digest is constant per tag (as in RE-008-node115-vote-time-emulation).
        r, mem = cpu.regs, cpu.memory
        tag = mem.read(r[x.RSI], 8)
        require(tag in (0, 1), "hash input tag")
        self.events.append(("hash", tag))
        mem.put_bytes(r[x.RDI], bytes([0xB0 | tag]) * 32)

    def on_stake(self, cpu):
        r, mem = cpu.regs, cpu.memory
        require(r[x.RSI] == STATE + 0x788, "stake schedule pointer")
        self.events.append(("stake", r[x.RDX]))
        mem.write(r[x.RDI], 1, 0x2E)
        mem.write(r[x.RDI] + 8, 8, STAKE_SET)

    def on_member(self, cpu):
        r, mem = cpu.regs, cpu.memory
        require(r[x.RDI] == STAKE_SET and mem.bytes_at(r[x.RSI], 20) == SELF, "membership arguments")
        self.events.append(("member",))
        cpu.regs[x.RAX] = 1

    def on_sign_vote(self, cpu):
        r, mem = cpu.regs, cpu.memory
        require(r[x.RSI] == STATE + 0xAF8 and mem.bytes_at(r[x.RDX], 32) == bytes([0xB1]) * 32, "vote sign arguments")
        self.events.append(("sign_vote",))
        mem.put_bytes(r[x.RDI], bytes([0x5A]) * 0x48)

    def on_request(self, cpu):
        r, mem = cpu.regs, cpu.memory
        require(r[x.RSI] == STATE + 0xB8, "request state pointer")
        self.events.append(("request", r[x.R8] & 0xFF, self.name(mem.bytes_at(r[x.RCX], 32))))
        mem.write(r[x.RDI], 1, 0)

    # -------------------------------------------------------------- registration stubs
    def fingerprint(self, block):
        """A block value is identified by its QC round, parent hash and time (the key is separate);
        a TC-justified block (trace G) by its TC round, both QC rounds, the parent hash and time."""
        mem = self.m.memory
        if mem.read(block + 0x18, 8) == NONE_TAG:
            return mem.bytes_at(block + 0x50, 8) + mem.bytes_at(block + 0x68, 32) + mem.bytes_at(block + 0x110, 12)
        extra = mem.read(block + 0xA8, 8) != NONE_TAG
        return (b"tc" + mem.bytes_at(block + 0xA0, 8) + mem.bytes_at(block + 0x48, 8)
                + (mem.bytes_at(block + 0xD8, 8) + mem.bytes_at(block + 0xF0, 32) if extra
                   else mem.bytes_at(block + 0x60, 32))
                + mem.bytes_at(block + 0x110, 12))

    def on_send(self, cpu):
        # 0x2cedf60(sender, message, vtable): message tag 0, the block hash at +1, the boxed
        # 0x178-byte block at +0x28.
        r, mem = cpu.regs, cpu.memory
        msg = r[x.RSI]
        require(r[x.RDI] == STATE + 0x340 and mem.read(msg, 1) in (0, 1), "send arguments")
        require(r[x.RDX] == (SEND_LOCATION_ADD_TX if mem.read(msg, 1) else SEND_VTABLE), "send location")
        key = mem.bytes_at(msg + 1, 32)
        if mem.read(msg, 1) == 1:
            # add_tx (0x2e1b3c6..0x2e1b3dd): message tag 1, the hash at +1 and the caller's
            # transaction Arc at +0x28 (moved: its strong count is not decremented). The channel is
            # not drained, so that reference stays held.
            require(self.m.last_va == 0x2E1B3DD and mem.read(msg + 0x28, 8) == self.tx_arc, "sent transaction")
            self.events.append(("send_tx", self.name(key)))
            return
        require(self.m.last_va != 0x2E1B3DD, "send site")
        require(self.fingerprints.get(self.fingerprint(mem.read(msg + 0x28, 8))) == self.name(key), "sent block")
        self.events.append(("send", self.name(key)))

    def on_utc(self, cpu):
        r, mem = cpu.regs, cpu.memory
        for i, word in enumerate((DATE_2026_12_16, 777, 0)):
            mem.write(r[x.RDI] + 4 * i, 4, word)

    def on_liner(self, cpu):
        # 0x1546570(out, liner at state+0x1d0, time): the path-reuse sentinel (NICHE at out+8)
        # means no file switch; with the writer at state+0x218 absent nothing is written.
        r, mem = cpu.regs, cpu.memory
        require(r[x.RSI] == STATE + 0x1D0 and mem.read(STATE + 0x218, 8) == NICHE, "liner arguments")
        site = LINER_SITES[self.m.last_va]
        self.events.append(("liner", site))
        if site.startswith("add_tx"):
            self.add_tx_record(site == "add_tx_err", r[x.RDX] - 0xD0)
        mem.write(r[x.RDI] + 8, 8, NICHE)

    def add_tx_record(self, err, frame):
        """add_tx's event-log record in its frame (`frame` = the caller's rsp; the liner gets the
        record's time at rsp+0xd0): +0x1b0 time, +0x1c0 "add_tx", then for "ok" (0x2e1a4f2..)
        hash +0x1d0, source +0x1f0, "ok" +0x208; for "err" (0x2e1a74d..) "err" +0x1d0, hash +0x1e0,
        source +0x200 and &error +0x218. Reading it here is a harness observation (the record is
        written only when the writer at state+0x218 exists). The error: tag byte, then per tag the
        hash at +1 (35, 36, 37), the broadcaster at +1 and the hash at +0x15 (38), or the hash at +1
        and the hash already holding the (broadcaster, nonce) at +0x21 (39)."""
        mem = self.m.memory
        rec = frame + 0x1B0
        text = lambda at: mem.bytes_at(mem.read(at, 8), min(mem.read(at + 8, 8), 16)).decode(errors="replace")
        require(text(rec + 0x10) == "add_tx", "add_tx record label")
        hash_at, source_at = (rec + 0x30, rec + 0x50) if err else (rec + 0x20, rec + 0x40)
        require(text(rec + 0x20 if err else rec + 0x58) == ("err" if err else "ok"), "add_tx record result")
        require(mem.bytes_at(source_at, 20) == mem.bytes_at(SOURCE, 20), "add_tx record source")
        tx = self.name(mem.bytes_at(hash_at, 32))
        if not err:
            self.events.append(("add_tx", "ok", tx))
            return
        e = mem.read(rec + 0x68, 8)
        tag = mem.read(e, 1)
        require(mem.bytes_at(e + (0x15 if tag == 0x26 else 1), 32) == mem.bytes_at(hash_at, 32), "error hash")
        extra = ()
        if tag == 0x26:
            owner = {v: k for k, v in BROADCASTERS.items()}
            who = mem.bytes_at(e + 1, 20)
            require(who in owner, "error broadcaster")
            extra = (owner[who],)
        elif tag == 0x27:
            extra = (self.name(mem.bytes_at(e + 0x21, 32)),)
        else:
            require(tag in (0x23, 0x24, 0x25), f"add_tx error tag {tag:#x}")
        self.events.append(("add_tx", "err", tag, tx) + extra)

    def on_hash_string(self, cpu):
        r, mem = cpu.regs, cpu.memory
        self.events.append(("hash_string", self.fingerprints[self.fingerprint(r[x.RSI])]))
        for i, word in enumerate((0, 1, 0)):  # an empty String
            mem.write(r[x.RDI] + 8 * i, 8, word)

    def on_once(self, cpu):
        # The Once stays incomplete (the init closure 0x1568de0 is not run), so each step that
        # reaches this exit of 0x2e20b00 records it; at runtime only the first call would.
        r = cpu.regs
        require(r[x.RDI] == ONCE_STATE and r[x.RSI] == 1, "once arguments")
        self.events.append(("lazy_once",))

    # -------------------------------------------------------------- state
    def name(self, digest):
        return self.labels.get(bytes(digest), digest.hex()[:16])

    def construct(self, limit):
        """Fields of a freshly constructed state that the executed code reads. FIFO, limit
        and both clocks follow the constructor 0x2e1b6b0; the rest are trace inputs."""
        mem = self.m.memory
        w = mem.write
        mem.put_bytes(STATE, bytes(STATE_SIZE))
        for off, word in zip(range(0, 0x40, 8), (0, 8, 0, 0, 0, 8, 0, 0)):
            w(FIFO + off, 8, word)
        w(FIFO + 0x40, 8, limit)
        # The two FIFOs in front of it, as 0x2e1b6b0 builds them (0x2e1bfca..0x2e1c069) and copies
        # them to mempool+0x00 and +0x50 (0x2e1c351..0x2e1c3e9; mempool = state+0xb8): state+0xb8
        # (32-byte hashes: dangling pointer 1) and state+0x108 (dangling pointer 8), limit 100,000.
        for base, ptr in ((STATE + 0xB8, 1), (STATE + 0x108, 8)):
            for off, word in zip(range(0, 0x48, 8), (0, ptr, 0, 0, 0, ptr, 0, 0, LIMIT)):
                w(base + off, 8, word)
        # Both batch maps (+0x280, +0x2a0) start as empty rings: capacity 0, dangling pointer 8
        # (harness input; trace H's `batch` steps rewrite them).
        for base in (STATE + 0x280, STATE + 0x2A0):
            for i, word in enumerate((0, 8, 0, 0)):
                w(base + 8 * i, 8, word)
        self.labels[h("g0")] = "g0"
        mem.put_bytes(STATE + 0x720, qc_record(0, "g0"))
        w(STATE + 0xAE0, 8, 1)
        w(STATE + 0xAE8, 8, 0)
        mem.put_bytes(STATE + 0xBC0, SELF)
        w(STATE + 0xBD4, 1, 1)
        for off in (0xB90, 0xB9C):
            for i, word in enumerate(EPOCH):
                w(STATE + off + 4 * i, 4, word)
        w(STATE + 0x78, 8, 0)  # seed tag 0 ("other"), meaning not established
        w(STATE + 0x218, 8, NICHE)  # event-log writer absent (harness input)
        for i in range(1, 6):
            w(STATE + 0x78 + 8 * i, 8, 0x1000 + i)
        w(STATE + 0xA8, 8, CELL_LOCK)
        w(CELL_LOCK + 0x10, 1, 0)
        w(CELL_LOCK + 0x18, 8, 2)  # shared cell unset
        w(CELL_LOCK + 0x20, 8, 0)
        w(STATE + 0xAD8, 8, METRIC_LOCK)
        w(METRIC_LOCK + 0x10, 1, 0)
        w(STATE + 0xA98, 8, TIMER_PRIMARY)
        w(STATE + 0xA88, 8, 3)
        w(STATE + 0xA90, 4, 900_000_000)
        w(STATE + 0xAB8, 8, TIMER_LEADER)
        w(STATE + 0xAA8, 8, 1)
        w(STATE + 0xAB0, 4, 100_000_000)
        for i, word in enumerate((0, 8, 0, 0)):
            w(STATE + 0x818 + 8 * i, 8, word)
        w(STATE + 0x838, 8, NONE_TAG)
        mem.put_bytes(STATE + 0x7D8, struct.pack("<QQ", 0x73, 0))
        for i, word in enumerate((OUTCAP, OUTBUF, 0)):
            w(STATE + 0x3C0 + 8 * i, 8, word)
        # Pending-block map at +0x2c0 in its ring form (capacity, buffer, head, length), empty;
        # the capacity and buffer are harness inputs. Committed round +0x380 and zero-hash
        # round +0x388 stay 0.
        for i, word in enumerate((PENDING_CAP, PENDING, 0, 0)):
            w(STATE + 0x2C0 + 8 * i, 8, word)
        # Commit inputs (harness): the gauge lock at +0x378, the interval-histogram lock at
        # +0xad0, an empty stake set (ring form: capacity 0, dangling buffer, head 0, length 0)
        # and an empty jailed set (root 0) returned for every round.
        w(STATE + 0x378, 8, COMMIT_LOCK)
        w(COMMIT_LOCK + 0x10, 1, 0)
        w(STATE + 0xAD0, 8, INTERVAL_LOCK)
        w(INTERVAL_LOCK + 0x10, 1, 0)
        w(STATE + 0x370, 8, TX_LOCK)  # strong count 1, lock byte +0x10 (trace H)
        w(TX_LOCK, 8, 1)
        w(TX_LOCK + 8, 8, 1)
        w(TX_LOCK + 0x10, 1, 0)
        mem.put_bytes(STAKE_SET, struct.pack("<4Q", 0, 8, 0, 0))
        mem.put_bytes(JAILED_SET, bytes(0x18))
        self.pending = {}

    def insert_block(self, label, qc_round, parent, time):
        """Harness input (the node's own insertion, e.g. 0x2e1da10, is not executed): store a
        0x178-byte QC-justified block without transactions under key h(label) and rewrite the
        ring in ascending key order from head 0, as RE-008-node115-vote-time-emulation lays it
        out. The QC is (round qc_round, f38 qc_round - 1, f40 0), so the set round 0x59608b0
        derives is qc_round - 1 (0 for qc_round 0); its +0x48 hash is the parent's key, or zero
        (genesis) when parent is None."""
        mem = self.m.memory
        key = h(label)
        self.labels[key] = label
        parent_hash = bytes(32) if parent is None else h(parent)
        if parent is not None:
            self.labels[parent_hash] = parent
        self.pending[key] = (qc_round, parent_hash, time)
        require(len(self.pending) <= PENDING_CAP, "pending ring capacity")
        for i, k in enumerate(sorted(self.pending)):
            at = PENDING + i * ELEMENT
            mem.put_bytes(at, k)
            q, ph, t = self.pending[k]
            put_block(mem, at + 0x20, q, ph, t)
        mem.write(STATE + 0x2D8, 8, len(self.pending))

    def tree_rows(self, root, height, length, layout):
        """(key address, value address) of a B-tree in key order. `layout` = (key size, value
        offset, value size, length offset, edge offset) of its nodes, as the trace J dumps show."""
        mem = self.m.memory
        ksize, voff, vsize, loff, eoff = layout
        rows = []

        def walk(node, depth):
            size = mem.read(node + loff, 2)
            require(size <= 11, "B-tree node length")
            for i in range(size):
                if depth:
                    walk(mem.read(node + eoff + 8 * i, 8), depth - 1)
                rows.append((node + ksize * i, node + voff + vsize * i))
            if depth:
                walk(mem.read(node + eoff + 8 * size, 8), depth - 1)

        if root:
            walk(root, height)
        require(len(rows) == length, "B-tree length")
        return rows

    def batch_rows(self, which, tree_ok=False):
        """(key, value bytes) of one batch map in ring order, or (trace J) of the first map in its
        B-tree form in key order when `tree_ok` (header +0x00 niche, root +0x08, height +0x10,
        length +0x18; nodes: 11 keys at +0x00, values from +0x168, length u16 +0x532, edges +0x538)."""
        mem = self.m.memory
        off, elem, _ = BATCH_MAPS[which]
        at = STATE + off
        if tree_ok and which == "first" and mem.read(at, 8) == NICHE:
            root, height, length = (mem.read(at + 8 * i, 8) for i in (1, 2, 3))
            return [(mem.bytes_at(k, 32), mem.bytes_at(v, elem - 0x20))
                    for k, v in self.tree_rows(root, height, length, FIRST_TREE)]
        require(mem.read(at, 8) != NICHE, f"{which} batch map in ring form")
        cap, buf, head, count = (mem.read(at + 8 * i, 8) for i in range(4))
        rows = [buf + elem * ((head + i) % cap) for i in range(count)]
        return [(mem.bytes_at(e, 32), mem.bytes_at(e + 0x20, elem - 0x20)) for e in rows]

    def add_batches(self, which, rows, keyed=False):
        """Harness input (the node's own batch insertion is not executed): add batches to one map
        of 0x2e1f740 in its ring form and rewrite the ring sorted from head 0 into a new arena
        buffer, as RE-008-node115-vote-time-emulation lays it out. Each batch value is zero but
        for its backing Arc (+0x38; a fresh arena allocation with strong and weak count 1 and the
        word `count` at +0x20) and the auxiliary word `aux` (+0x40)."""
        mem = self.m.memory
        off, elem, inner = BATCH_MAPS[which]
        entries = dict(self.batch_rows(which))
        for label, size, aux, nonce, broadcaster, *arrival in rows:
            require(bool(arrival) == (which == "first"), "arrival time only in the first map")
            # `txbatch` (trace I): keyed by the Keccak-256 of tx_bytes(label, size), as add_tx keys.
            key = keccak256(tx_bytes(label, size)) if keyed else h(label)
            require(self.labels.get(key, label) == label, "batch label")
            self.labels[key] = label
            if keyed:
                self.tx_keys[label] = key
            arc = self.take(0x30)
            mem.put_bytes(arc, struct.pack("<6Q", 1, 1, 0, 0, size, 0))
            self.arcs[arc] = label
            # Batch value: empty action Vec (+0x00 capacity, +0x08 dangling pointer, +0x10 length),
            # nonce +0x18, broadcaster +0x20..+0x34, backing Arc +0x38, auxiliary word +0x40.
            value = (struct.pack("<4Q", 0, 8, 0, nonce) + BROADCASTERS[broadcaster] + bytes(4)
                     + struct.pack("<QQ", arc, aux))
            # First map: a 16-byte prefix whose packed date-time (+0x00 date, +0x04 second, +0x08
            # nanosecond) the commit subtracts from Utc::now for its histogram (0x2e17a66).
            prefix = struct.pack("<iII4x", *arrival[0]) if arrival else b""
            entries[key] = prefix + value
        cap = max(4, len(entries))
        buf = self.take(cap * elem)
        for i, key in enumerate(sorted(entries)):
            mem.put_bytes(buf + i * elem, key)
            mem.put_bytes(buf + i * elem + 0x20, entries[key])
        for i, word in enumerate((cap, buf, 0, len(entries))):
            mem.write(STATE + off + 8 * i, 8, word)

    def allow(self, names):
        """Harness input: the broadcaster set at state+0x300 (root +0x00, height +0x08, length
        +0x10) as one B-tree leaf holding the named addresses in key order."""
        mem = self.m.memory
        keys = sorted(BROADCASTERS[n] for n in names)
        node = self.take(0xE8)
        mem.put_bytes(node, bytes(0xE8))
        for i, key in enumerate(keys):
            mem.put_bytes(node + 8 + 20 * i, key)
        mem.write(node + 0xE6, 2, len(keys))
        for i, word in enumerate((node, 0, len(keys))):
            mem.write(STATE + ALLOWED + 8 * i, 8, word)

    def set_rows(self, off, elem, ksize, layout):
        """(key address, value address) of the set or map at state+off after a FIFO (the FIFO's
        +0x20): ring form (capacity, buffer, head, length; key, then value, in one element) in
        ring order, or B-tree form (niche, root, height, length) in key order (trace J)."""
        mem = self.m.memory
        at = STATE + off
        if mem.read(at, 8) == NICHE:
            root, height, length = (mem.read(at + 8 * i, 8) for i in (1, 2, 3))
            return self.tree_rows(root, height, length, layout)
        return [(e, e + ksize) for e in self.ring(at, elem)]

    def ring(self, at, elem):
        """Element addresses of a VecDeque header (capacity, buffer, head, length) in ring order."""
        mem = self.m.memory
        cap, buf, head, count = (mem.read(at + 8 * i, 8) for i in range(4))
        return [buf + elem * ((head + i) % cap) for i in range(count)]

    def batch_view(self):
        """`first:<label/strong>,...|second:...` (key order, each backing Arc's strong count), then
        `|committed:<labels>` (the FIFO at state+0xb8 in insertion order; its set at +0xd8 must hold
        the same hashes) and `|nonces:<broadcaster>/<nonce>=<label>,...` (the map at state+0x128 in
        key order; its FIFO at +0x108 must hold the same keys); `-` when all are empty."""
        mem = self.m.memory
        parts = []
        for which, (_, _, inner) in BATCH_MAPS.items():
            rows = self.batch_rows(which, tree_ok=True)
            if rows:
                keys = [k for k, _ in rows]
                require(keys == sorted(set(keys)), f"{which} batch keys not strictly ascending")
                cells = []
                for key, value in rows:
                    arc = struct.unpack_from("<Q", value, inner + 0x38)[0]
                    cells.append(f"{self.name(key)}/{mem.read(arc, 8)}")
                parts.append(f"{which}:" + ",".join(cells))
        order = [mem.bytes_at(e, 32) for e in self.ring(STATE + 0xB8, 32)]
        keys = [mem.bytes_at(e, 32) for e, _ in self.set_rows(0xD8, 32, 32, COMMITTED_TREE)]
        require(keys == sorted(set(order)), "committed-hash set equals its FIFO")
        if order:
            parts.append("committed:" + ",".join(self.name(k) for k in order))
        owner = {v: k for k, v in BROADCASTERS.items()}
        rows = [(mem.bytes_at(k, 20), mem.read(k + 0x18, 8), mem.bytes_at(v, 32))
                for k, v in self.set_rows(0x128, 0x40, 0x20, NONCE_TREE)]
        fifo = sorted((mem.bytes_at(e, 20), mem.read(e + 0x18, 8)) for e in self.ring(STATE + 0x108, 0x20))
        require([(a, n) for a, n, _ in rows] == sorted(set(fifo)), "nonce map equals its FIFO")
        if rows:
            parts.append("nonces:" + ",".join(f"{owner[a]}/{n}={self.name(v)}" for a, n, v in rows))
        return "|".join(parts) or "-"

    def register(self, label, qc_round, parent, time, txs=()):
        """Run 0x2e1da10(out, state+0xb8, &hash, &block) on a 0x178-byte block (the layout of
        insert_block); `txs` labels its transaction hashes (trace H), stored in an arena block the
        registered block owns. Returns the result column."""
        mem = self.m.memory
        tx_vec = (1, 0)
        if txs:
            arr = self.take(32 * len(txs))
            for i, tx in enumerate(txs):
                # A transaction add_tx admitted (trace I) is keyed by the Keccak-256 of its bytes.
                key = self.tx_keys.get(tx, h(tx))
                self.labels[key] = tx
                mem.put_bytes(arr + 32 * i, key)
            tx_vec = (arr, len(txs))
        key = h(label)
        self.labels[key] = label
        parent_hash = bytes(32) if parent is None else h(parent)
        if parent is not None:
            self.labels[parent_hash] = parent
        mem.put_bytes(REG_BLOCK, bytes(0x178))
        high_parent = None
        if isinstance(qc_round, tuple):
            high_parent = h(qc_round[3])
            self.labels[high_parent] = qc_round[3]
            qc_round = ("tc", qc_round[1], qc_round[2], qc_round[4])
        put_block(mem, REG_BLOCK, qc_round, parent_hash, time, high_parent, tx_vec)
        self.fingerprints[self.fingerprint(REG_BLOCK)] = label
        mem.put_bytes(REG_HASH, key)
        mem.put_bytes(REG_OUT, bytes(0x50))
        self.m.run(REGISTER, {x.RDI: REG_OUT, x.RSI: STATE + 0xB8, x.RDX: REG_HASH, x.RCX: REG_BLOCK})
        out = mem.bytes_at(REG_OUT, 0x50)
        if out[0] == 0:
            require(out[1] in (0, 1), "displaced byte")
            return f"ok:{out[1]}"
        if out[0] == 1 and out[8] == 3:
            return "stale:%d:%d" % struct.unpack_from("<QQ", out, 0x10)
        if out[0] == 1 and out[8] == 4:
            require(out[9:41] == key, "not-new hash")
            return "not_new"
        require(out[0] == 2 and out[8] == 0x10, f"register result {out[:9].hex()}")
        return "conflict"

    def record_vote(self, ident, al, queued):
        """After a run that reached the vote: the drift operand, then the vote message, which the
        vote appends after the `queued` messages present before it."""
        mem = self.m.memory
        if self.m.drift_bits is not None:
            self.events.append(("drift", repr(x.to_float(self.m.drift_bits))))
        now = mem.read(STATE + 0x3D0, 8)
        require(now - queued in (0, 1) and (now > queued) == (al == "vote"), f"{ident}: vote queueing")
        if now > queued:
            msg = OUTBUF + 0x178 * queued
            require(mem.read(msg, 8) == NONE_TAG, f"{ident}: vote message tag")
            vote = msg + 8
            require(mem.bytes_at(vote + 0x48, 20) == SELF, f"{ident}: voter")
            recipient = mem.bytes_at(msg + 0xB0, 20)
            self.events.append(("vote", mem.read(vote + 0x30, 8), mem.read(vote + 0x38, 8),
                                mem.read(vote + 0x40, 8), mem.bytes_at(vote, 32)[:1].hex(),
                                "self" if recipient == SELF else "other" if recipient == OTHER
                                else recipient.hex()))

    def commit(self, ident):
        """Run 0x2e157c0(state). Every exit ends with the vote 0x2e07a00 and the proposal attempt
        0x2e13ea0 (0x2e16ba1, 0x2e16ba9); the al column holds the vote's exit (EXITS). Committed
        blocks are queued (tag 0) before the vote runs, so its message, if any, is the last one."""
        mem = self.m.memory
        self.m.drift_bits = None
        seen = self.m.seen
        self.m.seen = set()
        try:
            self.m.run(COMMIT, {x.RDI: STATE})
            require(VOTE in self.m.seen and 0x2E13EA0 in self.m.seen, f"{ident}: vote and proposal attempt")
            al = classify(self.m.seen)
        finally:
            self.m.seen = seen | self.m.seen
        now = mem.read(STATE + 0x3D0, 8)
        self.record_vote(ident, al, now - 1 if al == "vote" else now)
        return al

    def add_tx(self, ident, label, size, decoded):
        """Run 0x2e1a120(state, Arc<Vec<u8>>, &source) on a fresh transaction Arc (strong and weak
        count 1, capacity +0x10, pointer +0x18, length +0x20) holding tx_bytes(label, size).
        `decoded` is the decoder stand-in's answer. add_tx always ends with the commit 0x2e157c0
        (0x2e1ab9e), which runs the vote and the proposal attempt; the al column holds the vote's
        exit. After an "ok" the new first-map element is reported (`inserted`: label, arrival,
        nonce, broadcaster, weight word +0x40, size word through +0x38)."""
        mem = self.m.memory
        data = tx_bytes(label, size)
        key = keccak256(data)
        require(self.labels.get(key, label) == label, "transaction label")
        self.labels[key] = label
        self.tx_keys[label] = key
        self.decoded[data] = (label, decoded)
        buf = self.take(size)
        mem.put_bytes(buf, data)
        arc = self.take(0x28)
        mem.put_bytes(arc, struct.pack("<5Q", 1, 1, size, buf, size))
        self.arcs[arc] = label
        self.tx_arc = arc
        mem.put_bytes(SOURCE, bytes(range(0xA0, 0xB4)))
        self.m.drift_bits = None
        seen = self.m.seen
        self.m.seen = set()
        try:
            self.m.run(ADD_TX, {x.RDI: STATE, x.RSI: arc, x.RDX: SOURCE})
            require(COMMIT in self.m.seen and VOTE in self.m.seen and 0x2E13EA0 in self.m.seen,
                    f"{ident}: commit, vote and proposal attempt")
            al = classify(self.m.seen)
        finally:
            self.m.seen = seen | self.m.seen
        now = mem.read(STATE + 0x3D0, 8)
        self.record_vote(ident, al, now - 1 if al == "vote" else now)
        if ("add_tx", "ok", label) in self.events:
            rows = dict(self.batch_rows("first", tree_ok=True))
            require(key in rows, f"{ident}: inserted into the first map")
            v = rows[key]
            arrival = struct.unpack_from("<iII", v, 0)
            nonce, = struct.unpack_from("<Q", v, 0x10 + 0x18)
            owners = {b: n for n, b in BROADCASTERS.items()}
            require(v[0x10 + 0x20:0x10 + 0x34] in owners, f"{ident}: inserted broadcaster")
            owner = owners[v[0x10 + 0x20:0x10 + 0x34]]
            back, weight = struct.unpack_from("<QQ", v, 0x10 + 0x38)
            require(back == arc and mem.read(arc + 0x20, 8) == size, f"{ident}: backing Arc")
            self.events.append(("inserted", label, fmt_time(arrival), nonce, owner, weight))
        return al

    def pending_view(self):
        mem = self.m.memory
        at = STATE + 0x2C0
        if mem.read(at, 8) != NICHE:
            cap, buf, head, count = (mem.read(at + 8 * i, 8) for i in range(4))
            rows = [buf + ELEMENT * ((head + i) % cap) for i in range(count)]
            pairs = [(mem.bytes_at(e, 32), e + 0x20) for e in rows]
            form = "ring"
        else:
            root, height, length = (mem.read(at + 8 * i, 8) for i in (1, 2, 3))
            pairs = []

            def walk(node, depth):
                size = mem.read(node + 0x1192, 2)
                for i in range(size):
                    if depth:
                        walk(mem.read(node + 0x1198 + 8 * i, 8), depth - 1)
                    pairs.append((mem.bytes_at(node + 32 * i, 32), node + 0x168 + 0x178 * i))
                if depth:
                    walk(mem.read(node + 0x1198 + 8 * size, 8), depth - 1)

            if root:
                walk(root, height)
            require(len(pairs) == length, "pending tree length")
            form = f"tree{height}"
        keys = [k for k, _ in pairs]
        require(keys == sorted(set(keys)), "pending keys not strictly ascending")
        return f"{form}:" + (",".join(f"{self.name(k)}/{block_round(mem, v)}" for k, v in pairs) or "-")

    def fifo_view(self):
        mem = self.m.memory
        cap, buf, head, count = (mem.read(FIFO + o, 8) for o in (0, 8, 0x10, 0x18))
        order = [mem.read(buf + 8 * ((head + i) % cap), 8) for i in range(count)]
        if mem.read(FIFO + 0x20, 8) == NICHE:
            root, height, length = (mem.read(FIFO + o, 8) for o in (0x28, 0x30, 0x38))
            rows = []

            def walk(node, depth):
                size = mem.read(node + 0x1C2, 2)
                for i in range(size):
                    if depth:
                        walk(mem.read(node + 0x1C8 + 8 * i, 8), depth - 1)
                    rows.append((mem.read(node + 0x168 + 8 * i, 8), mem.bytes_at(node + 32 * i, 32)))
                if depth:
                    walk(mem.read(node + 0x1C8 + 8 * size, 8), depth - 1)

            if root:
                walk(root, height)
            require(len(rows) == length, "tree length")
            form = f"tree{height}"
        else:
            mcap, mbuf, mhead, length = (mem.read(FIFO + o, 8) for o in (0x20, 0x28, 0x30, 0x38))
            rows = [(mem.read(mbuf + 40 * ((mhead + i) % mcap), 8), mem.bytes_at(mbuf + 40 * ((mhead + i) % mcap) + 8, 32))
                    for i in range(length)]
            form = "ring"
        keys = [k for k, _ in rows]
        require(keys == sorted(set(keys)), "certified rows not strictly ascending")
        return order, form, rows

    # -------------------------------------------------------------- steps
    def step(self, ident, action, arg):
        mem = self.m.memory
        self.events = []
        self.entry = {"vote": VOTE, "register": REGISTER, "commit": COMMIT, "addtx": ADD_TX}.get(action)
        al = "-"
        if action == "construct":
            self.construct(arg)
            before = after = None
        else:
            before = mem.bytes_at(STATE, STATE_SIZE)
            if action == "qc":
                round_, label = arg
                self.labels[h(label)] = label
                buf = QCBUF + 0x80 * (int(ident[1:]) % 0x1E0)
                mem.put_bytes(buf, qc_record(round_, label))
                al = self.m.run(PROCESS_QC, {x.RDI: STATE, x.RSI: buf}) & 0xFF
            elif action == "tc":
                mem.put_bytes(TCBUF, tc_record(arg, mem.bytes_at(STATE + 0x720, 0x68)))
                al = self.m.run(ADVANCE, {x.RDI: STATE, x.RSI: arg, x.RDX: TCBUF}) & 0xFF
            elif action == "timeout":
                self.m.run(LOCAL_TIMEOUT, {x.RDI: STATE})
            elif action == "block":
                self.insert_block(*arg)
            elif action == "vote":
                self.m.drift_bits = None
                queued = mem.read(STATE + 0x3D0, 8)
                seen = self.m.seen
                self.m.seen = set()
                try:
                    self.m.run(VOTE, {x.RDI: STATE})
                    al = classify(self.m.seen)
                finally:
                    reached, self.m.seen = self.m.seen, seen | self.m.seen
                self.record_vote(ident, al, queued)
            elif action == "clock":
                for i, word in enumerate(arg):
                    mem.write(STATE + 0xB9C + 4 * i, 4, word)
            elif action == "register":
                al = self.register(*arg)
            elif action == "committed":
                mem.write(STATE + COMMITTED, 8, arg)
            elif action == "batch":
                self.add_batches(*arg)
            elif action == "txbatch":
                self.add_batches(*arg, keyed=True)
            elif action == "allow":
                self.allow(arg)
            elif action == "commit":
                al = self.commit(ident)
            elif action == "addtx":
                al = self.add_tx(ident, *arg)
            else:
                raise Mismatch(f"action {action}")
            after = mem.bytes_at(STATE, STATE_SIZE)
            covered = set()
            for off, size in FIELDS.values():
                covered.update(range(off, off + size))
            if action == "clock":
                covered.update(range(0xB9C, 0xBA8))
            if action in ("block", "register"):
                covered = set(range(PENDING_HEADER[0], PENDING_HEADER[0] + PENDING_HEADER[1]))
            if action == "committed":
                covered = set(range(COMMITTED, COMMITTED + 8))
            if action in ("batch", "txbatch"):
                covered = set(range(*BATCH_HEADERS))
            if action == "allow":
                covered = set(range(0x300, 0x318))
            if action in ("commit", "addtx"):
                # The vote's fields, the pending-map header, the committed round and the two
                # times behind the interval histograms (+0xba8 last committed block time, +0xbb4
                # last commit clock reading).
                covered.update(range(PENDING_HEADER[0], PENDING_HEADER[0] + PENDING_HEADER[1]))
                covered.update(range(COMMITTED, COMMITTED + 8))
                covered.update(range(*COMMIT_TIMES))
                covered.update(range(*BATCH_HEADERS))  # the transaction pruning (trace H)
                covered.update(range(*TX_FIFOS))  # committed hashes and (broadcaster, nonce) keys
            stray = [i for i in range(STATE_SIZE) if before[i] != after[i] and i not in covered]
            require(not stray, f"{ident}: untracked state writes at {[hex(i) for i in stray[:4]]}")
        require(mem.read(CELL_LOCK + 0x10, 1) == 0 and mem.read(METRIC_LOCK + 0x10, 1) == 0, f"{ident}: lock held")
        if before is not None:
            # Trace J: a ring <-> B-tree change of a transaction map is an effect `form:<map>:<form>`
            # (tree<height> or ring<capacity>); the model has no representation, like the frees.
            for name, off in TX_MAP_FORMS:
                was = struct.unpack_from("<Q", before, off)[0] == NICHE
                now = mem.read(STATE + off, 8) == NICHE
                if was != now:
                    word = mem.read(STATE + off + (0x10 if now else 0), 8)
                    self.events.append(("form", name, f"tree{word}" if now else f"ring{word}"))
        return self.row(ident, action, arg, al, before, after)

    def out_tag(self, msg):
        """Outbound message tag; a committed block (tag 0, queued by the commit through 0x2317460)
        also names its block, the clone at +0x10 of the Arc at +8 that 0x4faffd0 built."""
        mem = self.m.memory
        tag = mem.read(msg, 8) - NICHE
        if tag:
            return str(tag)
        return "0=" + self.fingerprints.get(self.fingerprint(mem.read(msg + 8, 8) + 0x10), "?")

    def row(self, ident, action, arg, al, before, after):
        mem = self.m.memory
        rd = lambda off: mem.read(STATE + off, 8)
        order, form, rows = self.fifo_view()
        hq = mem.bytes_at(STATE + 0x720, 0x68)
        replaced = "-"
        if before is not None:
            replaced = "yes" if before[0x720:0x788] != after[0x720:0x788] else "no"
        last_tc = mem.read(STATE + 0x838, 8)
        cell_tag, cell_round = mem.read(CELL_LOCK + 0x18, 8), mem.read(CELL_LOCK + 0x20, 8)
        out_len = rd(0x3D0)
        out_tags = ",".join(self.out_tag(OUTBUF + 0x178 * i) for i in range(out_len)) or "-"
        effects = []
        for ev in self.events:
            effects.append(":".join(str(v) for v in ev))
        if action == "construct":
            inp = f"limit={arg}"
        elif action == "qc":
            inp = f"{arg[0]}:{arg[1]}:{h(arg[1]).hex()}"
        elif action == "clock":
            inp = fmt_time(arg)
        elif action in ("block", "register"):
            inp = f"{arg[0]}:{fmt_just(arg[1])}:{arg[2] or 'zero'}:{fmt_time(arg[3])}"
            if len(arg) > 4 and arg[4]:
                inp += ":tx=" + ",".join(arg[4])
        elif action in ("batch", "txbatch"):
            inp = f"{arg[0]}:" + ",".join("/".join(fmt_time(c) if isinstance(c, tuple) else str(c) for c in row)
                                          for row in arg[1])
        elif action == "allow":
            inp = ",".join(arg)
        elif action == "addtx":
            label, size, decoded = arg
            if decoded is None:
                inp = f"{label}/{size}/undecodable"
            else:
                nonce, who, actions = decoded
                inp = f"{label}/{size}/{nonce}/{who}/" + (",".join(
                    f"{kind:#x}" + (f"x{count}" if kind == VEC_ACTION else "") for kind, count in actions) or "-")
        else:
            inp = str(arg) if arg is not None else "-"
        return (
            ident, action, inp, str(al), str(rd(0xAE0)), str(rd(0xAE8)),
            f"{struct.unpack_from('<Q', hq, 0x30)[0]}:{self.name(hq[0x48:])}:{struct.unpack_from('<Q', hq, 0x40)[0]}",
            replaced, ",".join(map(str, order)) or "-",
            f"{form}:" + (",".join(f"{k}={self.name(v)}" for k, v in rows) or "-"),
            f"{mem.read(STATE + 0x8D0, 1)}:{mem.read(STATE + 0x8D1, 1)}", str(rd(0x8C8)),
            "none" if last_tc == NONE_TAG else f"round={mem.read(STATE + 0x8C0, 8)}",
            f"{mem.read(STATE + 0xAA0, 1)}:{mem.read(STATE + 0xAC0, 1)}",
            ":".join(f"{mem.read(STATE + 0xB90 + 4 * i, 4):#x}" if i == 0 else str(mem.read(STATE + 0xB90 + 4 * i, 4))
                     for i in range(3)),
            f"{cell_tag}:{cell_round}", out_tags, ";".join(effects) or "-", self.pending_view(),
            str(rd(COMMITTED)), self.batch_view(),
        )


# ---------------------------------------------------------------- traces

def clock(date, secs, nanos):
    return (date, secs, nanos)


def trace_a():
    """Certificates, timeouts, reordering, equivocation and a restart at the constructor limit."""
    return [
        ("A00", "construct", LIMIT),
        ("A01", "qc", (1, "b1")),          # first certificate: miss, replace, advance 1 -> 2
        ("A02", "qc", (2, "b2")),          # 2 -> 3
        ("A03", "qc", (2, "b2")),          # duplicate certificate: equal, stale
        ("A04", "qc", (2, "b2x")),         # conflicting certificate for a certified round
        ("A05", "qc", (1, "b1x")),         # conflicting certificate for an older round
        ("A06", "timeout", None),          # local timeout in round 3
        ("A07", "timeout", None),          # second local timeout in the same round
        ("A08", "clock", clock(DATE_2026_12_16, 100, 0)),
        ("A09", "tc", 3),                  # TC for the current round: 3 -> 4 with a TC
        ("A10", "timeout", None),          # local timeout in round 4 also sends the last TC
        ("A11", "qc", (6, "b6")),          # skipped rounds: 4 -> 7; the last TC becomes None
        ("A12", "qc", (4, "b4")),          # late certificate for an older round
        ("A13", "qc", (5, "b5")),
        ("A14", "qc", (7, "b7")),          # 7 -> 8
        ("A15", "tc", 5),                  # stale TC
        ("A16", "qc", (4, "b4x")),         # conflict with a late-recorded round
        ("A17", "construct", LIMIT),       # restart: a newly constructed state
        ("A18", "qc", (7, "b7")),          # constructor-style in-place certificate
        ("A19", "qc", (2, "b2x")),         # the pre-restart conflict is not remembered
        ("A20", "qc", (7, "b7x")),         # post-restart conflict
        ("A21", "timeout", None),
    ]


def trace_b():
    """FIFO eviction across steps with limit 3 (the node's constructor stores 100,000;
    this limit only shows the code's eviction order on a short trace)."""
    rows = [("B00", "construct", 3)]
    rows += [(f"B{i:02d}", "qc", (i, f"b{i}")) for i in range(1, 6)]
    rows += [
        ("B06", "qc", (1, "b1x")),   # round 1 was evicted: a conflicting certificate is a miss
        ("B07", "qc", (4, "b4x")),   # round 4 is still held: conflict
        ("B08", "qc", (3, "b3x")),   # round 3 was evicted by B06
        ("B09", "qc", (5, "b5")),
    ]
    return rows


def trace_c():
    """66 certificates move the certified map from the ring to the B-tree form, then the
    tree answers duplicate, conflicting and late certificates."""
    rows = [("C00", "construct", LIMIT)]
    rows += [(f"C{i:02d}", "qc", (i, f"c{i}")) for i in range(1, 67)]
    rows += [
        ("C67", "qc", (10, "c10")),
        ("C68", "qc", (10, "c10x")),
        ("C69", "qc", (64, "c64x")),
        ("C70", "qc", (80, "c80")),
        ("C71", "qc", (70, "c70")),
        ("C72", "qc", (70, "c70x")),
    ]
    return rows


def t(secs, nanos=0):
    return (DATE_2026_12_16, secs, nanos)


def trace_d():
    """Votes on the same persistent state: a vote, a second vote and a conflicting proposal in
    one round, the QC for the voted block, a timeout after and before the vote, a stale proposal
    after a TC, a late QC, a vote over a four-block chain, two candidates in one round (the lower
    key decides either way), a missing parent, a QC for a round this node did not vote in, a
    clock moved back and drift on both sides. Blocks enter the pending ring by the harness."""
    return [
        ("D00", "construct", LIMIT),
        ("D01", "clock", t(100)),
        ("D02", "vote", None),                             # round 1, no pending block
        ("D03", "block", ("b1", 0, None, t(99, 900_000_000))),
        ("D04", "vote", None),                             # votes for b1
        ("D05", "vote", None),                             # again at the same clock
        ("D06", "clock", t(100, 50_000_000)),
        ("D07", "vote", None),                             # again once pacing has elapsed
        ("D08", "block", ("b1y", 0, None, t(99, 950_000_000))),  # conflicting proposal for round 1
        ("D09", "vote", None),
        ("D10", "qc", (1, "b1")),                          # QC for the voted block: 1 -> 2
        ("D11", "block", ("b2", 1, "b1", t(100, 50_000_000))),
        ("D12", "vote", None),                             # votes for b2 over b1 at once
        ("D13", "clock", t(100, 100_000_000)),
        ("D14", "vote", None),                             # again in round 2
        ("D15", "timeout", None),                          # local timeout after the vote
        ("D16", "qc", (2, "b2")),                          # 2 -> 3
        ("D17", "timeout", None),                          # timeout in round 3 before any vote
        ("D18", "block", ("b3", 2, "b2", t(100, 150_000_000))),
        ("D19", "clock", t(100, 150_000_000)),
        ("D20", "vote", None),                             # refused: timed out in this round
        ("D21", "tc", 3),                                  # 3 -> 4 by TC
        ("D22", "vote", None),                             # b3 is a round-3 proposal: stale
        ("D23", "qc", (3, "b3")),                          # late QC for round 3: no advance
        ("D24", "block", ("b4", 3, "b3", t(100, 200_000_000))),
        ("D25", "clock", t(100, 200_000_000)),
        ("D26", "vote", None),                             # votes for b4 over b3, b2, b1
        ("D27", "qc", (4, "b4")),                          # 4 -> 5
        ("D28", "block", ("b5", 4, "b4", t(100, 200_000_000))),  # same time as its parent
        ("D29", "clock", t(100, 300_000_000)),
        ("D30", "vote", None),
        ("D31", "block", ("b5ok", 4, "b4", t(100, 250_000_000))),  # second candidate, lower key
        ("D32", "vote", None),
        ("D33", "qc", (5, "b5ok")),                        # 5 -> 6
        ("D34", "block", ("a6", 5, "b5x", t(100, 300_000_000))),   # parent not pending, lowest key
        ("D35", "clock", t(100, 350_000_000)),
        ("D36", "vote", None),
        ("D37", "block", ("b6", 5, "b5ok", t(100, 300_000_000))),  # valid, higher key than a6
        ("D38", "vote", None),
        ("D39", "qc", (6, "b6")),                          # certified without this vote: 6 -> 7
        ("D40", "block", ("b7", 6, "b6", t(100, 400_000_000))),
        ("D41", "clock", t(103, 900_000_001)),             # block 3.500000001 s in the past
        ("D42", "vote", None),
        ("D43", "clock", t(96, 899_999_999)),              # the clock moves back
        ("D44", "vote", None),
        ("D45", "clock", t(103, 900_000_000)),             # exactly 3.5 s
        ("D46", "vote", None),
        ("D47", "qc", (7, "b7")),                          # 7 -> 8
        ("D48", "block", ("b8", 7, "b7", t(107, 450_000_001))),
        ("D49", "clock", t(103, 950_000_000)),
        ("D50", "vote", None),                             # block 3.500000001 s in the future
    ]


def trace_e():
    """Blocks enter the pending map through 0x2e1da10 on the same persistent state as the
    certificates and votes: the first insertion turns the ring into a B-tree; a duplicate; votes
    read the tree; a second block for a round is refused until a QC certifies it, which then
    displaces the pending one (its child stays, and the vote for that child finds its parent
    missing); a missing parent; and, after a harness-set committed round, a stale block, a
    block in the committed round, two walks that end at or below it and a certified block in
    the committed round."""
    return [
        ("E00", "construct", LIMIT),
        ("E01", "clock", t(100)),
        ("E02", "register", ("b1", 0, None, t(99, 900_000_000))),   # ring -> tree, sent
        ("E03", "register", ("b1", 0, None, t(99, 900_000_000))),   # not new
        ("E04", "vote", None),                                      # votes b1 from the tree
        ("E05", "register", ("b2", 1, "b1", t(100, 50_000_000))),
        ("E06", "register", ("b3c", 2, "b2", t(100, 55_000_000))),
        ("E07", "qc", (1, "b1")),                                   # 1 -> 2
        ("E08", "clock", t(100, 50_000_000)),
        ("E09", "vote", None),                                      # votes b2
        ("E10", "register", ("b2y", 1, "b1", t(100, 60_000_000))),  # round 2 held by b2, uncertified
        ("E11", "qc", (2, "b2y")),                                  # certifies b2y: 2 -> 3
        ("E12", "register", ("b2y", 1, "b1", t(100, 60_000_000))),  # displaces b2; b3c stays
        ("E13", "register", ("b2", 1, "b1", t(100, 50_000_000))),   # b2 again: round 2 is b2y's
        ("E14", "register", ("b3", 2, "b2y", t(100, 70_000_000))),  # round 3 held by b3c
        ("E15", "clock", t(100, 100_000_000)),
        ("E16", "vote", None),                                      # b3c's parent b2 is gone
        ("E17", "qc", (3, "b3")),                                   # certifies b3: 3 -> 4
        ("E18", "register", ("b3", 2, "b2y", t(100, 70_000_000))),  # displaces b3c
        ("E19", "register", ("b4", 3, "b3", t(100, 80_000_000))),
        ("E20", "clock", t(100, 150_000_000)),
        ("E21", "vote", None),                                      # votes b4 over b3, b2y, b1
        ("E22", "register", ("b5", 4, "zz", t(100, 90_000_000))),   # parent never seen
        ("E23", "register", ("b6", 5, "b5", t(100, 95_000_000))),   # its ancestor zz is missing
        ("E24", "committed", 2),                                    # harness: committed round 2
        ("E25", "register", ("b1z", 0, None, t(99, 950_000_000))),  # round 1 < 2: stale
        ("E26", "register", ("b2z", 1, "b1", t(100, 65_000_000))),  # round 2 = committed, b2y holds it
        ("E27", "register", ("b7", 6, "b6", t(100, 99_000_000))),
        ("E28", "register", ("b8", 7, "b4", t(100, 99_500_000))),   # walk ends at b2y, the committed round
        ("E29", "register", ("c9", 8, "b1", t(100, 99_600_000))),   # walk meets b1 below the committed round
        ("E30", "qc", (9, "c9x")),                                  # certifies c9x for round 9: 4 -> 10
        ("E31", "committed", 9),                                    # harness: committed round 9
        ("E32", "register", ("c9x", 8, "b1", t(100, 99_700_000))),  # certified, but not above committed
    ]


def trace_f():
    """Commits through 0x2e157c0 on the same persistent state as registrations, certificates and
    votes. Commit steps run only in rounds this node does not lead, so 0x2e13ea0 returns after
    its proposer query."""
    return [
        ("F00", "construct", LIMIT),
        ("F01", "clock", t(100)),
        ("F02", "commit", None),                                    # highest QC g0 is not pending
        ("F03", "register", ("b1", 0, None, t(99, 900_000_000))),
        ("F04", "qc", (1, "b1")),                                   # 1 -> 2
        ("F05", "commit", None),                                    # b1's parent is the zero hash
        ("F06", "register", ("b2", 1, "b1", t(100, 50_000_000))),
        ("F07", "clock", t(100, 50_000_000)),
        ("F08", "commit", None),                                    # nothing to commit; votes b2
        ("F09", "qc", (2, "b2")),                                   # 2 -> 3
        ("F10", "register", ("b3", 2, "b2", t(100, 100_000_000))),
        ("F11", "qc", (3, "b3")),                                   # 3 -> 4
        ("F12", "commit", None),                                    # two-chain b2 <- b3: commits b2, b1
        ("F13", "commit", None),                                    # again: nothing new
        ("F14", "register", ("b4", 3, "b3", t(100, 150_000_000))),
        ("F15", "register", ("b5", 4, "b4", t(100, 200_000_000))),
        ("F16", "qc", (4, "b4")),                                   # 4 -> 5
        ("F17", "qc", (5, "b5")),                                   # 5 -> 6 (this node leads 6)
        ("F18", "register", ("b6", 5, "b5", t(100, 250_000_000))),
        ("F19", "qc", (6, "b6")),                                   # 6 -> 7
        ("F20", "commit", None),                                    # commits b5, b4, b3; prunes below 5
        ("F21", "register", ("b7", 6, "b6z", t(100, 300_000_000))), # its parent b6z was never seen
        ("F22", "qc", (7, "b7")),                                   # 7 -> 8
        ("F23", "commit", None),                                    # B = b7, its parent is missing
        ("F24", "register", ("b8", 7, "b7", t(100, 350_000_000))),
        ("F25", "register", ("b9", 8, "b8", t(100, 400_000_000))),
        ("F26", "qc", (8, "b8")),                                   # 8 -> 9
        ("F27", "qc", (9, "b9")),                                   # 9 -> 10
        ("F28", "commit", None),                                    # chain b8, b7, then b6z is missing
    ]


def trace_g():
    """TC-justified blocks (layout of RE-008-node115-block-rules-and-tc-verify) through
    registration, votes and commits on one persistent state. A block's round is its TC's round + 1,
    and its parent is the TC's high QC's block, or the extra QC's block when the block carries one.
    Commits run only in rounds this node does not lead."""
    return [
        ("G00", "construct", LIMIT),
        ("G01", "clock", t(100)),
        ("G02", "register", ("b1", 0, None, t(99, 900_000_000))),
        ("G03", "qc", (1, "b1")),                                   # 1 -> 2
        ("G04", "register", ("b2", 1, "b1", t(100, 50_000_000))),
        ("G05", "qc", (2, "b2")),                                   # 2 -> 3
        ("G06", "tc", 3),                                           # round 3 times out: 3 -> 4
        ("G07", "register", ("b4t", ("tc", 3, 2, "b2", None), "b2", t(100, 100_000_000))),
        ("G08", "register", ("b4t", ("tc", 3, 2, "b2", None), "b2", t(100, 100_000_000))),  # not new
        ("G09", "clock", t(100, 100_000_000)),
        ("G10", "vote", None),                                      # round 4: b4t over b2
        ("G11", "qc", (4, "b4t")),                                  # 4 -> 5
        ("G12", "commit", None),                                    # b2 <- b4t skips round 3
        ("G13", "register", ("b5", 4, "b4t", t(100, 150_000_000))),
        ("G14", "qc", (5, "b5")),                                   # 5 -> 6
        ("G15", "tc", 6),                                           # 6 -> 7
        ("G16", "commit", None),                                    # b4t <- b5: commits b1, b2, b4t
        ("G17", "register", ("b3t", ("tc", 2, 1, "b1", None), "b1", t(100, 60_000_000))),  # stale
        ("G18", "register", ("b6", 5, "b5", t(100, 200_000_000))),
        ("G19", "qc", (6, "b6")),                                   # late: replaces the highest QC
        ("G20", "tc", 7),                                           # 7 -> 8
        ("G21", "register", ("b8x", ("tc", 7, 5, "b5", 6), "b6", t(100, 250_000_000))),  # extra QC
        ("G22", "clock", t(100, 250_000_000)),
        ("G23", "vote", None),                                      # round 8: b8x over b6
        ("G24", "qc", (8, "b8x")),                                  # 8 -> 9
        ("G25", "tc", 9),                                           # 9 -> 10
        ("G26", "commit", None),                                    # b6 <- b8x skips round 7
        ("G27", "register", ("b9", 8, "b8x", t(100, 300_000_000))),
        ("G28", "qc", (9, "b9")),                                   # late: replaces the highest QC
        ("G29", "commit", None),                                    # b8x <- b9: commits b5, b6, b8x
    ]


def trace_h():
    """Blocks with transactions (trace H): batches enter the two maps of 0x2e1f740 and the
    broadcaster set at state+0x300 by the harness (a batch row is label/size/aux/nonce/broadcaster,
    plus the arrival time in the first map; a repeated label replaces the batch). Registration with
    known and unknown hashes; votes stopped by a hash in neither map, a disallowed broadcaster, a used
    (broadcaster, nonce), a committed hash, a hash of an uncommitted ancestor and the 5,000,000 size
    bound; commits that look up and remove every committed batch, record the committed hashes and
    nonces and drop expired batches; and a commit stopped by a committed block's missing batch.
    Commits run only in rounds this node does not lead."""
    return [
        ("H00", "construct", LIMIT),
        ("H01", "clock", t(100)),
        ("H02", "allow", ("p",)),
        ("H03", "batch", ("first", (("t1", 200, 100, 1, "p", t(90)), ("t2", 300, 150, 2, "p", t(95, 500_000_000)),
                                    ("x1", 10, 1, 7, "p", t(50)), ("x2", 10, 1, 8, "p", t(85)),
                                    ("x3", 10, 1, 9, "p", t(50))))),
        ("H04", "batch", ("second", (("t3", 100, 70, 3, "p"),))),
        ("H05", "register", ("b1", 0, None, t(99, 900_000_000), ("t1", "t3"))),
        ("H06", "register", ("b2", 1, "b1", t(100, 50_000_000), ("t2", "u1"))),   # u1 in neither map
        ("H07", "vote", None),                                                     # votes b1
        ("H08", "qc", (1, "b1")),                                                  # 1 -> 2
        ("H09", "clock", t(100, 50_000_000)),
        ("H10", "vote", None),                                                     # b2: u1 missing
        ("H11", "batch", ("second", (("u1", 400, 40, 4, "p"),))),
        ("H12", "vote", None),                                                     # votes b2
        ("H13", "qc", (2, "b2")),                                                  # 2 -> 3
        ("H14", "register", ("b3", 2, "b2", t(100, 100_000_000), ("u2", "x3"))),   # u2 in neither map
        ("H15", "qc", (3, "b3")),                                                  # 3 -> 4
        ("H16", "commit", None),                                                   # commits b1, b2
        ("H17", "register", ("b4", 3, "b3", t(100, 150_000_000))),
        ("H18", "qc", (4, "b4")),                                                  # 4 -> 5
        ("H19", "commit", None),                                                   # P = b3: u2 missing
        ("H20", "batch", ("first", (("u2", 500, 500, 5, "p", t(700)),))),
        ("H21", "commit", None),                                                   # commits b3
        ("H22", "register", ("b5", 4, "b4", t(100, 200_000_000), ("w1", "t1"))),   # t1 is committed
        ("H23", "clock", t(100, 200_000_000)),
        ("H24", "vote", None),                                                     # w1 missing
        ("H25", "batch", ("second", (("w1", 1000, 1, 10, "q"),))),
        ("H26", "batch", ("first", (("t1", 200, 100, 11, "p", t(99)),))),          # t1 again, new nonce
        ("H27", "vote", None),                                                     # w1: broadcaster q
        ("H28", "batch", ("second", (("w1", 1000, 1, 2, "p"),))),
        ("H29", "vote", None),                                                     # w1: nonce 2 is t2's
        ("H30", "batch", ("second", (("w1", 1000, 1, 10, "p"),))),
        ("H31", "vote", None),                                                     # t1 is committed
        ("H32", "qc", (5, "b5")),                                                  # 5 -> 6
        ("H33", "register", ("b6", 5, "b5", t(100, 250_000_000), ("w2",))),
        ("H34", "batch", ("second", (("w2", 5_000_001, 1, 12, "p"),))),
        ("H35", "clock", t(100, 250_000_000)),
        ("H36", "vote", None),                                                     # 5,000,001 bytes
        ("H37", "batch", ("second", (("w2", 5_000_000, 1, 12, "p"),))),
        ("H38", "vote", None),                                                     # 5,000,000: votes b6
        ("H39", "qc", (6, "b6")),                                                  # 6 -> 7
        ("H40", "register", ("b7", 6, "b6", t(100, 300_000_000), ("w1",))),        # w1 is in b5
        ("H41", "clock", t(100, 300_000_000)),
        ("H42", "vote", None),                                                     # uncommitted ancestor's hash
        ("H43", "commit", None),                                                   # commits b4, b5
    ]


def trace_i():
    """Transaction admission (trace I): add_tx 0x2e1a120 builds every batch (no `batch` step). An
    `addtx` row is label/size/nonce/broadcaster/actions, or label/size/undecodable; the actions
    are kind[+offset=word]. Accepted, duplicate, undecodable, refused-broadcaster and fast-path
    transactions, action weights, then blocks carrying them through vote and commit (run by
    add_tx's own trailing commit), and the committed and (broadcaster, nonce) refusals after it."""
    return [
        ("I00", "construct", LIMIT),
        ("I01", "clock", t(100)),
        ("I02", "allow", ("p",)),
        ("I03", "addtx", ("t1", 200, (1, "p", ()))),
        ("I04", "addtx", ("t1", 200, (1, "p", ()))),                                 # same bytes: 35
        ("I05", "addtx", ("t2", 300, (2, "p", ((0x88, 7),)))),                        # weight 7
        ("I06", "addtx", ("z1", 90, None)),                                          # undecodable: 37
        ("I07", "addtx", ("v1", 100, (3, "q", ()))),                                 # q not allowed: 38
        ("I08", "addtx", ("v2", 110, (4, "q", ((0xDC, 0),)))),                       # action fast path
        ("I09", "addtx", ("t3", 120, (5, "p", ((0x88, 0), (0x86, 0))))),              # weight 1 + 1
        ("I10", "register", ("b1", 0, None, t(99, 900_000_000), ("t1", "t2"))),
        ("I11", "vote", None),                                                       # votes b1
        ("I12", "qc", (1, "b1")),                                                    # 1 -> 2
        ("I13", "clock", t(100, 50_000_000)),
        ("I14", "register", ("b2", 1, "b1", t(100, 50_000_000), ("v2", "t3"))),
        ("I15", "vote", None),                                                       # v2 passes by its action
        ("I16", "qc", (2, "b2")),                                                    # 2 -> 3
        ("I17", "register", ("b3", 2, "b2", t(100, 100_000_000))),
        ("I18", "qc", (3, "b3")),                                                    # 3 -> 4
        ("I19", "addtx", ("t4", 150, (6, "p", ()))),                                 # then commits b1, b2
        ("I20", "addtx", ("t1", 200, (1, "p", ()))),                                 # committed: 36
        ("I21", "addtx", ("t5", 130, (1, "p", ()))),                                 # p/1 is t1's: 39
        ("I22", "addtx", ("t6", 140, (4, "q", ((0xDC, 0),)))),                       # q/4 is v2's: 39
        ("I23", "clock", t(125)),
        ("I24", "register", ("b4", 3, "b3", t(100, 150_000_000))),
        ("I25", "qc", (4, "b4")),                                                    # 4 -> 5
        ("I26", "addtx", ("t7", 160, (7, "p", ()))),                                 # commits b3; t4 expires
        ("I27", "txbatch", ("second", (("w1", 170, 1, 8, "p"),))),
        ("I28", "addtx", ("w1", 170, (8, "p", ()))),                                 # second map not consulted
    ]


def trace_j():
    """More than 64 transactions (trace J): 65 admissions from one broadcaster move the first map
    from its ring to its B-tree form; a duplicate is then found in the tree; a block carrying all
    65 is registered, voted, certified and committed (by add_tx's trailing commit), which moves the
    committed-hash set and the (broadcaster, nonce) map to their tree forms; the committed and
    (broadcaster, nonce) refusals and the vote's second batch loop then search those trees."""
    n = 65
    labels = [f"n{i}" for i in range(1, n + 1)]
    rows = [("J00", "construct", LIMIT), ("J01", "clock", t(100)), ("J02", "allow", ("p",))]
    rows += [(f"J{i + 2:02d}", "addtx", (lab, 100, (i, "p", ()))) for i, lab in enumerate(labels, 1)]
    k = n + 3
    def nxt():
        nonlocal k
        k += 1
        return f"J{k - 1:02d}"
    rows += [
        (nxt(), "addtx", ("n65", 100, (65, "p", ()))),                             # duplicate: 35 (tree)
        (nxt(), "register", ("b1", 0, None, t(99, 900_000_000), tuple(labels))),
        (nxt(), "vote", None),                                                     # votes b1
        (nxt(), "qc", (1, "b1")),                                                  # 1 -> 2
        (nxt(), "clock", t(100, 50_000_000)),
        (nxt(), "register", ("b2", 1, "b1", t(100, 50_000_000))),
        (nxt(), "qc", (2, "b2")),                                                  # 2 -> 3
        (nxt(), "register", ("b3", 2, "b2", t(100, 100_000_000))),
        (nxt(), "qc", (3, "b3")),                                                  # 3 -> 4
        (nxt(), "addtx", ("m1", 100, (100, "p", ()))),                             # then commits b1, b2
        (nxt(), "addtx", ("n7", 100, (7, "p", ()))),                               # committed: 36 (tree)
        (nxt(), "addtx", ("m2", 100, (40, "p", ()))),                              # p/40 is n40's: 39 (tree)
        (nxt(), "addtx", ("m3", 100, (101, "p", ()))),
        (nxt(), "register", ("b4", 3, "b3", t(100, 150_000_000), ("m1", "m3"))),
        (nxt(), "clock", t(100, 150_000_000)),
        (nxt(), "vote", None),                                                     # votes b4
        (nxt(), "qc", (4, "b4")),                                                  # 4 -> 5
        (nxt(), "txbatch", ("second", (("w1", 100, 1, 30, "p"), ("n9", 100, 1, 201, "p")))),  # p/30 is n30's
        (nxt(), "register", ("b5", 4, "b4", t(100, 200_000_000), ("w1", "n9"))),
        (nxt(), "clock", t(100, 200_000_000)),
        (nxt(), "vote", None),                                                     # w1: 39 (tree)
        (nxt(), "txbatch", ("second", (("w1", 100, 1, 200, "p"),))),
        (nxt(), "vote", None),                                                     # n9 is committed (tree)
    ]
    return rows


TRACES = (trace_a, trace_b, trace_c, trace_d, trace_e, trace_f, trace_g, trace_h, trace_i, trace_j)
COLUMNS = ("id", "step", "input", "al", "round", "voted", "highest", "replaced", "fifo", "certified",
           "flags", "counter", "last_tc", "timers", "min_vote", "cell", "outbound", "effects", "pending",
           "committed", "batches")


def run_traces(img, patches=None):
    table = []
    seen = set()
    for make in TRACES:
        t = Trace(img, patches)
        for ident, action, arg in make():
            try:
                table.append(t.step(ident, action, arg))
            except (x.Halt, x.Panicked, x.EvidenceError, Mismatch) as exc:
                table.append((ident, action, "-", "halt") + ("-",) * (len(COLUMNS) - 5)
                             + (type(exc).__name__ + ":" + str(exc)[:60].replace(" ", "_"),))
                break
        seen |= t.m.seen
    return table, seen


# ---------------------------------------------------------------- controls

CONTROLS = [
    ("K01", 0x2E087A2, "76", "72", "jbe->jb: an equal-round certificate replaces the highest QC"),
    ("K02", 0x2E1FF63, "84", "85", "je->jne after the 32-byte hash comparison"),
    ("K03", 0x2CACF97, "7662", "7262", "FIFO insertion trim at length == limit"),
    ("K04", 0x2DB9BAC, "49837f183f", "49837f183e", "ring->tree threshold 63 -> 62"),
    ("K05", 0x2E1994B, "72", "76", "jb->jbe: an equal certificate round is stale"),
    ("K06", 0x2E19DF8, "0000", "0100", "advance leaves the timed-out flag set"),
    ("K07", 0x2E15691, "c683d008000001", "c683d008000000", "local timeout stores 0 in the timed-out flag"),
    ("K08", 0x2E156F3, "483983380800", "483983400800", "local timeout tests +0x840 for the last TC"),
    # Vote path (trace D).
    ("K09", 0x2E07A42, "73", "77", "jae->ja: a clock equal to the earliest vote time no longer votes"),
    ("K10", 0x2E07A75, "0f86", "0f82", "jbe->jb: a round equal to the last voted round votes again"),
    ("K11", 0x2E084A4, "0f87", "0f83", "ja->jae: a drift of exactly 3.5 s is rejected"),
    ("K12", 0x2E08463, "00", "01", "vote tests the timed-out byte against 1"),
    ("K13", 0x2E07F2F, "77", "73", "ja->jae: a block time equal to its parent's passes"),
    ("K14", 0x2E07EAD, "0f85", "0f84", "the pending ring search result read inverted"),
    ("K15", 0x2E084E8, "02", "01", "vote recipient is the proposer of QC round + 1"),
    ("K16", 0x2E19C52, "0f84", "0f85", "je->jne: advance moves the earliest vote time only for the last voted round"),
    # Block registration (trace E).
    ("K17", 0x2E1DA7E, "0f82", "0f86", "jb->jbe: a block in the committed round is stale"),
    ("K18", 0x2E1E043, "0f84", "0f85", "je->jne: the same-round scan takes the first block of another round"),
    ("K19", 0x2E1EB5A, "0f84", "0f85", "je->jne: a certified hash no longer displaces, any other one does"),
    ("K20", 0x2E1F47C, "b001", "b000", "a displacement reports 0 at out+1"),
    ("K21", 0x2E1DB5F, "7469", "7569", "the pending-map duplicate search result read inverted"),
    ("K22", 0x2E1E1BF, "0f86", "0f82", "jbe->jb: a certified block in the committed round displaces"),
    # Commit (trace F).
    ("K23", 0x2E15D4A, "0f85", "0f84", "jne->je: the two-chain rule inverted"),
    ("K24", 0x2E15E53, "0f86", "0f82", "jbe->jb: a parent at the committed round commits again"),
    ("K25", 0x239AE03, "0f82", "0f86", "jb->jbe: pruning also removes the block at the committed round"),
    ("K26", 0x2E165A1, "0f86", "0f82", "jbe->jb: the walk also commits the block at the committed round"),
    ("K27", 0x2E15BB7, "0f84", "0f85", "je->jne: the zero-parent test inverted"),
    # TC-justified blocks (trace G).
    ("K28", 0x2E15D4A, "0f85da080000", "909090909090", "the two-chain rule removed"),
    ("K29", 0x2E1DA59, "480f45c8", "90909090", "registration takes a TC block's round from the QC field +0x50"),
    ("K30", 0x59608F7, "4d0f45c8", "90909090", "vote data takes a TC block's round from the QC field +0x50"),
    ("K31", 0x59608DC, "480f44f0", "480f45f0", "vote data takes the extra QC slot when it is None, the high QC when not"),
    # Transactions (trace H).
    ("K32", 0x2E082EA, "0f87", "0f83", "ja->jae: a candidate of exactly 5,000,000 size words is refused"),
    ("K33", 0x2E081D0, "750d", "740d", "jne->je: the (broadcaster, nonce) ring search result read inverted"),
    ("K34", 0x2E08207, "0f85", "0f84", "jne->je: the broadcaster check's result read inverted"),
    ("K35", 0x2E08222, "0f85", "0f84", "jne->je: the ancestor-set search result read inverted"),
    ("K36", 0x2E08277, "0f83", "0f82", "jae->jb: the committed-hash ring search's index bound inverted"),
    ("K37", 0x2E15FCC, "0f84", "0f85", "je->jne: the commit's batch lookup result read inverted"),
    ("K38", 0x24C3272, "0f85", "0f84", "jne->je: the expiry comparison's decision inverted"),
    ("K39", 0x2E1E628, "0f84", "0f85", "je->jne: registration records when no hash is unknown"),
    # Transaction admission (trace I).
    ("K40", 0x2E1A37D, "0f84", "0f85", "je->jne: add_tx's first-map lookup result read inverted"),
    ("K41", 0x2E1A46B, "0f85", "0f84", "jne->je: add_tx's committed-hash ring search result read inverted"),
    ("K42", 0x2E1AD31, "75", "74", "jne->je: add_tx's (broadcaster, nonce) ring search result read inverted"),
    ("K43", 0x2E1AD99, "0f85", "0f84", "jne->je: add_tx's broadcaster check result read inverted"),
    ("K44", 0x2E1AB9E, "e81dacffff", "9090909090", "add_tx no longer runs the commit 0x2e157c0"),
    ("K45", 0x2E21660, "0f85", "0f84", "jne->je: the decoder's result word read inverted"),
    ("K46", 0x2E216D6, "4901c7", "4989c7", "add->mov: the batch weight is the last action's, not the sum"),
    ("K47", 0x2E21109, "0f84", "0f85", "je->jne: 0x2e210f0 returns at once for a non-empty second map"),
    ("K48", 0x2E17B6F, "e83c7e0000", "9090909090", "call->nop: 0x2e1f9b0 does not run after the committed-hash loop"),
    # More than 64 transactions (trace J).
    ("K49", 0x2E081BA, "7423", "7523", "je->jne: the vote's (broadcaster, nonce) tree search 0x243cac0 result read inverted"),
    ("K50", 0x2E1A429, "7458", "7558", "je->jne: add_tx's inline committed-set tree search takes a smaller key as found"),
    ("K51", 0x2E1B026, "4983bf980200003f", "4983bf980200003e", "first-map ring->tree threshold 63 -> 62"),
    ("K52", 0x2DBCEFF, "49837f183f", "49837f183e", "committed-hash set ring->tree threshold 63 -> 62"),
    ("K53", 0x2DB5683, "49837f183f", "49837f183e", "(broadcaster, nonce) map ring->tree threshold 63 -> 62"),
    ("K54", 0x2DCCBFE, "4883f820", "4883f800", "first-map removal never returns a tree below 32 entries to the ring form"),
]


def control_table(img, base):
    rows = []
    for ident, va, old, new, label in CONTROLS:
        got = bytes(img.blob[img.offset(va):img.offset(va) + len(old) // 2]).hex()
        require(got == old, f"{ident}: original bytes at {va:#x} are {got}")
        patches = {va + i: b for i, b in enumerate(bytes.fromhex(new))}
        table, _ = run_traces(img, patches)
        changed = [a[0] for a, b in zip(base, table) if a != b]
        if len(table) != len(base):
            changed.append(f"rows={len(table)}")
        require(changed, f"{ident}: mutation not detected")
        rows.append((ident, f"{va:#x}", old, new, label, str(len(changed)), ",".join(changed[:12])
                     + (",..." if len(changed) > 12 else "")))
    return rows


# ---------------------------------------------------------------- facts

def static_facts(img, seen):
    rows = []
    for start in sorted(REAL):
        s, e = img.exact_fde(start)
        require(s == start, f"FDE at {start:#x}")
        body = bytes(img.blob[img.offset(s):img.offset(e)])
        hit = sum(1 for va in seen if s <= va < e)
        rows.append(("fde", f"{s:#x}", f"{e:#x}", f"{e - s}:{hit}", hashlib.sha256(body).hexdigest()))
    spans = [img.exact_fde(s) for s in REAL]
    outside = sorted(va for va in seen if not any(s <= va < e for s, e in spans))
    require(not outside, f"executed outside the listed FDEs: {[hex(v) for v in outside[:3]]}")
    rel = img.relative()
    for slot, target in sorted(SLOTS.items()):
        rows.append(("slot", f"{slot:#x}", f"{target:#x}", "R_X86_64_RELATIVE", "-"))
    rows.append(("slot", f"{GROW_SLOT:#x}", f"{rel[GROW_SLOT]:#x}", "R_X86_64_RELATIVE", "outbound growth"))
    for slot in TX_SLOTS:
        require(rel[slot] in REAL, f"{slot:#x} target executed")
        rows.append(("slot", f"{slot:#x}", f"{rel[slot]:#x}", "R_X86_64_RELATIVE", "transaction-path growth"))
    for slot in ADD_TX_SLOTS:
        require(rel[slot] in REAL, f"{slot:#x} target executed")
        rows.append(("slot", f"{slot:#x}", f"{rel[slot]:#x}", "R_X86_64_RELATIVE", "add_tx growth"))
    for slot in J_SLOTS:
        require(rel[slot] in REAL, f"{slot:#x} target executed")
        rows.append(("slot", f"{slot:#x}", f"{rel[slot]:#x}", "R_X86_64_RELATIVE", "trace J tree path"))
    for slot in (MEMCPY_SLOT, MEMMOVE_SLOT, MEMCMP_SLOT):
        require(slot not in rel, f"{slot:#x} is an import")
    for va in (SEND_VTABLE, SEND_LOCATION_ADD_TX):
        ptr, size, line, col = struct.unpack("<QQII", bytes(img.blob[img.offset(va):img.offset(va) + 0x18]))
        ptr = rel.get(va, ptr)
        text = bytes(img.blob[img.offset(ptr):img.offset(ptr) + size]).decode()
        rows.append(("location", f"{va:#x}", text, f"{line}:{col}", "send of 0x2cedf60"))
    for va, raw in sorted(LOCAL_SITES.items()):
        rows.append(("local_decode", f"{va:#x}", raw, "-", "-"))
    return rows


FILES = {
    "facts.tsv": ("kind", "a", "b", "c", "d"),
    "trace.tsv": COLUMNS,
    "controls.tsv": ("id", "va", "original", "patched", "mutation", "changed_steps", "step_ids"),
}


def render(header, rows):
    return "\n".join("\t".join(r) for r in [header, *rows]) + "\n"


def derive(img, controls=True):
    LOCAL_SITES.clear()
    with local_forms():
        table, seen = run_traces(img)
        for row in table:
            require(row[3] != "halt", f"{row[0]} halted: {row[-1]}")
        tables = {"facts.tsv": static_facts(img, seen), "trace.tsv": table}
        if controls:
            tables["controls.tsv"] = control_table(img, table)
    return {name: render(FILES[name], rows) for name, rows in tables.items()}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true", help="regenerate the retained TSV files")
    ap.add_argument("--no-controls", action="store_true", help="skip the mutation controls")
    args = ap.parse_args()
    texts = derive(x.load_image(), controls=not args.no_controls)
    status = 0
    for name, text in texts.items():
        path = HERE / name
        if args.write:
            path.write_text(text, encoding="utf-8")
        elif not path.exists() or path.read_text(encoding="utf-8") != text:
            print(f"MISMATCH {name}")
            status = 1
    print(f"trace steps {len(texts['trace.tsv'].splitlines()) - 1}"
          + (f"; controls {len(texts['controls.tsv'].splitlines()) - 1} detected" if "controls.tsv" in texts else ""))
    print("OK" if status == 0 else "FAILED")
    return status


if __name__ == "__main__":
    sys.exit(main())
