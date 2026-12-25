"""Scope of component foundation (issue #3906) for the inventory of node #115: files, types and other marks, each with its reason.

FILES   research/components.json gives `base/*` to foundation. The crate has 33 source files in the panic Locations of #115; --check recounts them.
BLOCK   the part of .text that the linker filled from the base crate. Every first-party Location in it names a file of base/src.
TYPES   types that code of the component reads or writes. The type table is RE-001-node115-function-owners/type-owners.tsv; `file`: the table
        gives the source file; `reviewed`, `split`, `layer`: basis in that table.
ALIEN   types that the table gives to foundation or to nobody and that are not counted here, with the owner and the reason.
"""
ME = 'foundation'
FILES = r'base/src/'
FILE_COUNT = 33
UTILITY = r'(?:base/|global_constants/|l1/src/qtys/|l1/src/asset/|l1/src/wire_qty)'
BLOCK = 0x14C2A40, 0x15ED290 + 1732
TYPES = {
    'ApiSecrets': 'file base/src/api_secrets.rs', 'BucketGuard': 'file base/src/bucket_guard.rs', 'Time': 'file base/src/time.rs',
    'Address': 'reviewed; newtype over 20 bytes', 'BucketCounter': 'reviewed; held by guards of many components', 'BucketLimits': 'reviewed; field of BucketGuard',
    'Date': 'reviewed; calendar date of base/src/time.rs readers', 'DeterministicEma': 'reviewed; read by three components',
    'LatestValue': 'reviewed; held by MedianStreamTracker', 'RawHash': 'reviewed; 32 bytes', 'Signature': 'reviewed; r, s, v', 'User': 'reviewed; newtype over Address',
    'Unvalidated': 'reviewed; wrapper of action fields', 'UnvalidatedCollection': 'reviewed; same family', 'UnvalidatedMap': 'reviewed; same family',
    'UnvalidatedSet': 'reviewed; same family', 'UnvalidatedString': 'reviewed; same family', 'UnvalidatedVec': 'reviewed; same family',
    'MedianStreamTracker': 'split (foundation, dex-registry); holds LatestValue and has several holders, so no single component above base',
    'ErrDurGuard': 'layer; decoded from l1 types, so the node crate cannot hold it (README of RE-001-node115-function-owners)',
    'BugAlertAck': 'split; its writers 0x15095d0 and 0x1509820 and its reader 0x1596860 are in BLOCK', 'Ignore': 'split; its writer 0x1508f20 is in BLOCK',
    'SignedIndexedUpload': 'split; its reader 0x1573090 has only callers in BLOCK',
}
ALIEN = {
    'UniqueKeyState': ('l1-shared', 'held by RawSignatureTracker only (RE-001-node115-l1-shared-binary-inventory counts it)'),
    'ValueState': ('l1-shared', 'held by UniqueKeyState only (same packet)'),
    'Range': ('l1-shared', 'held by Hyperliquidity only (same packet)'), 'Point': ('l1-shared', 'held by Range only (same packet)'),
    **{t: ('undecided', 'split in the type table between foundation and node-runtime: the code is in BLOCK, the use is the node download path')
       for t in ('HotfixArgs', 'HotfixMetadata', 'IndexedArtifactSerde', 'NodeArtifact', 'NodeMetadata', 'PublisherBinaryMetadata', 'VisorMetadata')},
    **{t: ('undecided', 'several types have this name; the type table calls it ambiguous') for t in ('UserState', 'UserStates')},
}
