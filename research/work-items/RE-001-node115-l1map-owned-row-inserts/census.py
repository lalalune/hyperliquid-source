"""RE-001. Static #115 L1Map comparison, from the repository root. MIT."""
import importlib.util
import io
import json
import struct
import sys
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
BASE = HERE.parent / 'RE-001-node115-l1map-payload-inserts'
spec = importlib.util.spec_from_file_location('payload', BASE / 'census.py')
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)
sha, run, rel, SHA = c.sha, c.run, c.rel, c.SHA
MEMCMP, RESUME = c.MEMCMP, c.RESUME
WINDOW_PREFIX = 'node115-foundation-owned-row-insert-'
TARGETS = {
    0x3cdb2a0: ('tag', 'owned byte key and seven-tag value', 1141, [(0x44c0660, 0x44c1331)]),
    0x3cdfee0: ('key', 'owned byte key and 32-byte niche record', 1288,
                [(0x38b9f40, 0x38ba1fd), (0x38b9f40, 0x38ba30e), (0x38b9f40, 0x38ba41f)]),
    0x4dd1000: ('value', '20-byte key and owned byte value', 1242,
                [(0x560d4f0, 0x560d7f5), (0x560d850, 0x560db55)]),
    0x4dcfa90: ('tree', '20-byte key and 24-byte owned tree value', 1442,
                [(0x523d6b0, 0x523e238), (0x523e710, 0x523f298)]),
}
SLOTS = {
    0x6465038: 0x4344f8,
    0x6465068: 0x430444,
    0x6465080: 0x4344f8,
    0x6465098: 0x4344f8,
    0x64650b0: 0x4344f8,
    0x64650c8: 0x4344f8,
    0x6465110: 0x4344f8,
    0x6465128: 0x4344f8,
    0x6465140: 0x4344f8,
    0x6465158: 0x4344f8,
    0x64651a0: 0x4344f8,
    0x646ebc0: 0x43a956,
    0x646ec38: 0x43a956,
    0x647dc88: 0x4402cd,
    0x64840d0: 0x440d59,
    0x64840e8: 0x440d59,
    0x648f368: 0x44f0e9,
    0x649a498: 0x430444,
    0x649a4b0: 0x4344f8,
    0x649a4c8: 0x4344f8,
    0x649a4e0: 0x4344f8,
    0x649a4f8: 0x4344f8,
    0x649a540: 0x4344f8,
    0x649a558: 0x4344f8,
    0x649a570: 0x4344f8,
    0x649a588: 0x4344f8,
    0x649cc08: 0x4402cd,
    0x64a36e8: 0x43a956,
    0x64a37a8: 0x43a956,
    0x64b0cf0: 0x44f0e9,
    0x64df480: 0x6355830,
    0x64df490: 0x141e251,
    0x64df498: 0x141e264,
    0x64df4a0: 0x635de30,
    0x64df4c0: 0x1680cab,
    0x64df570: 0x16817e0,
    0x64df580: 0x635a790,
    0x64df588: 0x635a7a0,
    0x64df590: 0x63577f0,
    0x64df6b8: 0x1680e80,
    0x64df730: 0x1680e60,
    0x64df770: 0x1680bd0,
    0x64df830: 0x1680c10,
    0x64dfb58: 0x1686060,
    0x64e5648: 0x4f41dc0,
    0x64e5e00: 0x57fe8d0,
    0x64e5ed8: 0x57fee70,
    0x64e67b8: 0x43bc3d0,
    0x64e67c8: 0x43bbe20,
    0x64e9298: 0x36f36d0,
    0x64e9338: 0x36f8100,
    0x64e9be0: 0x42ceec0,
    0x64e9be8: 0x4277400,
    0x64ea788: 0x43bbe90,
    0x64eaba0: 0x4560880,
    0x64eabc8: 0x455f8d0,
    0x64eb838: 0x4eaff90,
    0x64ebe88: 0x5962540,
    0x64efa28: 0x5cad7b0,
}
DATA = {
    0x4585c0, 0x6465038, 0x6465068, 0x6465080, 0x6465098, 0x64650b0, 0x64650c8, 0x6465110,
    0x6465128, 0x6465140, 0x6465158, 0x64651a0, 0x646ebc0, 0x646ec38, 0x647dc88, 0x64840d0,
    0x64840e8, 0x648f368, 0x649a498, 0x649a4b0, 0x649a4c8, 0x649a4e0, 0x649a4f8, 0x649a540,
    0x649a558, 0x649a570, 0x649a588, 0x649cc08, 0x64a36e8, 0x64a37a8, 0x64b0cf0, 0x797cfc,
    0x797d67, 0x797df5, 0x797e1d, 0x797ed4, 0x7c624d, 0x7c95f1, 0x7d3dad, 0x9133ab,
    0x913439, 0x913461, 0x9171a2, 0x9364bb,
}
ROLES = c.ROLES | dict.fromkeys(DATA, 'anon.') | {
    0x5ba3130: 'spec_from_iter', 0x5253450: 'drop_in_place', 0x57f37d0: 'binary_search_by',
    0x5154070: '9from_iter', 0x57efbb0: 'insert_mut', 0x585e980: 'vec_deque',
    0x51f4100: 'insert_entry', 0x5242320: 'BTreeMap', 0x51e1590: 'dying_next',
    0x4c3e400: 'insert_recursing', 0x51c7ed0: 'drop_in_place', 0x5812fd0: 'wrap_copy',
    0x64e5ed8: '4grow', 0x64ebe88: 'grow_one',
    0x64df9f8: 'bcmp', 0x64dfb58: 'panic_on_ord_violation',
    0x43bd910: 'do_reserve_and_handle', 0x435cd80: 'median3_rec', 0x4368c90: 'sort4_stable',
    0x4387d80: 'small_sort_general_with_scratch',
    **dict.fromkeys((0x64e5648, 0x64e9338), 'driftsort_main'),
    **dict.fromkeys((0x64e9be0, 0x64eb838), 'quicksort'),
    **dict.fromkeys((0x64e5e00, 0x64eaba0), '4grow'),
    **dict.fromkeys((0x64e67b8, 0x64ea788), 'grow_one'),
    **dict.fromkeys((0x39047d0, 0x51dcf80), 'dying_next'),
    **dict.fromkeys((0x3db4350, 0x3dcda40, 0x5b7cf50, 0x5b7d6b0), 'spec_from_iter'),
    **dict.fromkeys((0x3889fa0, 0x51657e0), '9from_iter'),
    **dict.fromkeys((0x3940350, 0x5250560), 'IntoIter'),
    **dict.fromkeys((0x455a720, 0x57f6200), 'binary_search_by'),
    **dict.fromkeys((0x3710d70, 0x51f4470), 'insert_entry'),
    **dict.fromkeys((0x4545e10, 0x57ee570), 'insert_mut'),
    **dict.fromkeys((0x456f170, 0x580fcf0), 'wrap_copy'),
    **dict.fromkeys((0x34d6db0, 0x4c802a0), 'insert_recursing'),
    **dict.fromkeys((0x3555ce0, 0x4cdec40), 'bulk_push'),
    **dict.fromkeys((0x43738a0, 0x53ecb50), 'insertion_sort_shift_left'),
    **dict.fromkeys((0x3e27ed0, 0x4f6bb80), 'drift4sort'),
    **dict.fromkeys((0x34a8ec0, 0x36d0620, 0x38ed1f0, 0x3d84f80, 0x4f35ba0, 0x51c7fe0,
                     0x5b0e950, 0x5b27520), 'drop_in_place'),
    0x3dd9c70: 'spec_from_iter', 0x3904070: 'dying_next', 0x3938a20: 'IntoIter',
    0x4555450: 'binary_search_by', 0x38895b0: '9from_iter', 0x3dbea10: 'spec_from_iter',
    0x35953d0: 'bulk_push', 0x4374640: 'insertion_sort_shift_left', 0x3e286c0: 'drift4sort',
    0x43a61a0: 'small_sort_general_with_scratch', 0x4366180: 'sort4_stable', 0x4359c20: 'median3_rec',
    0x4546580: 'insert_mut', 0x45708b0: 'wrap_copy', 0x370d470: 'insert_entry',
    0x34f7fd0: 'insert_recursing', 0x64e67c8: 'grow_one', 0x64e9298: 'driftsort_main',
    0x64e9be8: 'quicksort', 0x64eabc8: '4grow',
    **dict.fromkeys((0x3d84460, 0x34a8b60, 0x36d00e0, 0x38ecb90), 'drop_in_place'),
}
GAPS = {
    0x3dbea10: (720, 985),
    0x43bbe20: (178, 100),
    0x39047d0: (958, 938),
    0x3dcda40: (752, 1164),
    0x43bbe90: (161, 100),
    0x4cdec40: (2707, 1947),
    0x4eaff90: (1686, 1670),
    0x43bc3d0: (168, 100),
    0x5ba3130: (600, 582),
    0x5154070: (936, 474),
    0x51e1590: (850, 834),
    0x585e980: (1821, 632),
}
# Source section size, LSDA size and #115 operand targets in relocation order.
MATCHES = {
    0x3cdb2a0: (1889, 64, [
        0x3dd9c70, 0x3904070, 0x64df4a0, 0x3904070, 0x4555450, 0x38895b0, 0x4546580, 0x64df4a0,
        0x64df4a0, 0x64df4a0, 0x3904070, 0x64df4a0, 0x3904070, 0x64dfb50, 0x64df4a0, 0x370d470,
        0x64df4a0, 0x7c624d, 0x647dc88, 0x64df770, 0x64df4a0, 0x63f0a50,
    ]),
    0x3dd9c70: (658, 76, [
        0x64df498, 0x64df480, 0x3904070, 0x3904070, 0x64df4a0, 0x3904070, 0x43bd910, 0x3938a20,
        0x64df4c0, 0x3938a20, 0x64df4c0, 0x3d84460, 0x63f0a50, 0x3938a20, 0x63f0a50, 0x64df4c0,
    ]),
    0x43bd910: (142, 0, [0x64df498, 0x43bd550, 0x64df498]),
    0x43bd550: (233, 0, [0x64df580, 0x64df588, 0x64df590, 0x64df480]),
    0x3938a20: (133, 0, [0x3904070, 0x64df4a0, 0x3904070]),
    0x3d84460: (120, 0, [0x64df4a0, 0x64df4a0]),
    0x4555450: (702, 0, [0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64dfb50]),
    0x38895b0: (386, 28, [
        0x3dbea10, 0x64df480, 0x35953d0, 0x64df4a0, 0x4374640, 0x64df490, 0x64e9298, 0x38ecb90,
        0x63f0a50,
    ]),
    0x35953d0: (2229, 52, [
        0x64df9f8, 0x64df4a0, 0x64df480, 0x64df480, 0x64df480, 0x64df4a0, 0x64df4a0, 0x64df568,
        0x64df508, 0x64df568, 0x64df508, 0x64df508, 0x64df490, 0x797cfc, 0x6465038, 0x64df730,
        0x797ed4, 0x64651a0, 0x64df730, 0x64df490, 0x4585c0, 0x64650b0, 0x64df730, 0x64df490,
        0x64650c8, 0x64df830, 0x64df4a0, 0x64df4a0, 0x34a8b60, 0x63f0a50,
    ]),
    0x34a8b60: (159, 0, [0x64df4a0, 0x64df4a0, 0x64df4a0]),
    0x4374640: (300, 0, [0x64dfb50, 0x64dfb50]),
    0x36f36d0: (292, 20, [
        0x64df498, 0x64df480, 0x3e286c0, 0x64df4a0, 0x64df498, 0x36d00e0, 0x63f0a50,
    ]),
    0x3e286c0: (1878, 0, [
        0x64e9be8, 0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64df508, 0x64e9be8, 0x64e9be8, 0x64df508,
        0x64dfb50, 0x64dfb50, 0x64e9be8,
    ]),
    0x4277400: (1710, 0, [
        0x43a61a0, 0x64dfb50, 0x64dfb50, 0x4359c20, 0x64dfb50, 0x64dfb50, 0x64df508, 0x64e9be8,
        0x64dfb50, 0x64dfb50, 0x64df508, 0x64dfb50, 0x3e286c0, 0x7c95f1, 0x64840d0, 0x64df6b8,
        0x64840e8, 0x64df570,
    ]),
    0x43a61a0: (1227, 20, [
        0x4366180, 0x4366180, 0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64dfb58,
        0x64df508, 0x63f0a50,
    ]),
    0x4366180: (449, 0, [0x64dfb50]),
    0x4359c20: (328, 0, [0x4359c20, 0x4359c20, 0x4359c20, 0x64dfb50, 0x64dfb50]),
    0x36d00e0: (120, 0, [0x64df4a0, 0x64df4a0]),
    0x38ecb90: (120, 0, [0x64df4a0, 0x64df4a0]),
    0x4546580: (291, 16, [
        0x64eabc8, 0x45708b0, 0x45708b0, 0x7d3dad, 0x648f368, 0x64df6b8, 0x64df4a0, 0x63f0a50,
    ]),
    0x455f8d0: (152, 0, [0x64e67c8, 0x64df568, 0x64df508]),
    0x45708b0: (627, 0, [
        0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568,
        0x64df568,
    ]),
    0x370d470: (367, 28, [
        0x34f7fd0, 0x64df480, 0x64df490, 0x4585c0, 0x6465080, 0x64df730, 0x64df4a0, 0x63f0a50,
    ]),
    0x34f7fd0: (3214, 84, [
        0x64df568, 0x64df568, 0x64df480, 0x64df508, 0x64df568, 0x64df568, 0x64df480, 0x64df508,
        0x64df508, 0x64df568, 0x64df568, 0x64df480, 0x64df568, 0x6465128, 0x64df570, 0x6465140,
        0x64df570, 0x797e1d, 0x6465158, 0x64df730, 0x64df490, 0x797df5, 0x6465110, 0x64df730,
        0x6465128, 0x64df570, 0x64df490, 0x6465068, 0x64df830, 0x64df490, 0x64650c8, 0x64df830,
        0x6465098, 0x797d67, 0x64650b0, 0x4585c0, 0x64df730, 0x64df4a0, 0x64df4a0, 0x64df4a0,
        0x64df4a0, 0x64df4a0, 0x64df4a0, 0x63f0a50,
    ]),
    0x3cdfee0: (1941, 64, [
        0x3db4350, 0x39047d0, 0x64df4a0, 0x39047d0, 0x455a720, 0x3889fa0, 0x4545e10, 0x64df4a0,
        0x64df4a0, 0x64df4a0, 0x39047d0, 0x64df4a0, 0x39047d0, 0x64dfb50, 0x64df4a0, 0x3710d70,
        0x64df4a0, 0x7c624d, 0x647dc88, 0x64df770, 0x64df4a0, 0x63f0a50,
    ]),
    0x3db4350: (695, 76, [
        0x64df498, 0x64df480, 0x39047d0, 0x39047d0, 0x64df4a0, 0x39047d0, 0x43bd910, 0x3940350,
        0x64df4c0, 0x3940350, 0x64df4c0, 0x3d84f80, 0x63f0a50, 0x3940350, 0x63f0a50, 0x64df4c0,
    ]),
    0x3940350: (138, 0, [0x39047d0, 0x64df4a0, 0x39047d0]),
    0x3d84f80: (120, 0, [0x64df4a0, 0x64df4a0]),
    0x455a720: (698, 0, [0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64dfb50]),
    0x3889fa0: (399, 28, [
        0x3dcda40, 0x64df480, 0x3555ce0, 0x64df4a0, 0x43738a0, 0x64df490, 0x64e9338, 0x38ed1f0,
        0x63f0a50,
    ]),
    0x3555ce0: (2564, 52, [
        0x64df9f8, 0x64df4a0, 0x64df480, 0x64df480, 0x64df480, 0x64df4a0, 0x64df4a0, 0x64df568,
        0x64df568, 0x64df508, 0x64df508, 0x64df568, 0x64df508, 0x64df490, 0x797cfc, 0x6465038,
        0x64df730, 0x797ed4, 0x64651a0, 0x64df730, 0x64df490, 0x4585c0, 0x64650b0, 0x64df730,
        0x64df490, 0x64650c8, 0x64df830, 0x64df4a0, 0x64df4a0, 0x34a8ec0, 0x63f0a50,
    ]),
    0x34a8ec0: (175, 0, [0x64df4a0, 0x64df4a0, 0x64df4a0]),
    0x43738a0: (347, 0, [0x64dfb50, 0x64dfb50]),
    0x36f8100: (266, 20, [
        0x64df498, 0x64df480, 0x3e27ed0, 0x64df4a0, 0x64df498, 0x36d0620, 0x63f0a50,
    ]),
    0x3e27ed0: (2019, 0, [
        0x64e9be0, 0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64df508, 0x64e9be0, 0x64e9be0, 0x64df508,
        0x64dfb50, 0x64dfb50, 0x64e9be0,
    ]),
    0x42ceec0: (1914, 0, [
        0x4387d80, 0x64dfb50, 0x64dfb50, 0x435cd80, 0x64dfb50, 0x64dfb50, 0x64df508, 0x64e9be0,
        0x64dfb50, 0x64dfb50, 0x64df508, 0x64dfb50, 0x3e27ed0, 0x7c95f1, 0x64840d0, 0x64df6b8,
        0x64840e8, 0x64df570,
    ]),
    0x4387d80: (1437, 20, [
        0x4368c90, 0x4368c90, 0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64dfb58,
        0x64df508, 0x63f0a50,
    ]),
    0x4368c90: (538, 0, [0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64dfb50]),
    0x435cd80: (328, 0, [0x435cd80, 0x435cd80, 0x435cd80, 0x64dfb50, 0x64dfb50]),
    0x36d0620: (120, 0, [0x64df4a0, 0x64df4a0]),
    0x38ed1f0: (120, 0, [0x64df4a0, 0x64df4a0]),
    0x4545e10: (302, 16, [
        0x64eaba0, 0x456f170, 0x456f170, 0x7d3dad, 0x648f368, 0x64df6b8, 0x64df4a0, 0x63f0a50,
    ]),
    0x4560880: (144, 0, [0x64ea788, 0x64df568, 0x64df508]),
    0x456f170: (566, 0, [
        0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568,
        0x64df568,
    ]),
    0x3710d70: (399, 28, [
        0x34d6db0, 0x64df480, 0x64df490, 0x4585c0, 0x6465080, 0x64df730, 0x64df4a0, 0x63f0a50,
    ]),
    0x34d6db0: (3733, 84, [
        0x64df568, 0x64df568, 0x64df480, 0x64df508, 0x64df568, 0x64df568, 0x64df480, 0x64df508,
        0x64df508, 0x64df568, 0x64df568, 0x64df568, 0x64df480, 0x64df568, 0x6465128, 0x64df570,
        0x6465140, 0x64df570, 0x797e1d, 0x6465158, 0x64df730, 0x64df490, 0x797df5, 0x6465110,
        0x64df730, 0x6465128, 0x64df570, 0x64df490, 0x6465068, 0x64df830, 0x64df490, 0x64650c8,
        0x64df830, 0x6465098, 0x797d67, 0x64650b0, 0x4585c0, 0x64df730, 0x64df4a0, 0x64df4a0,
        0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df4a0, 0x63f0a50,
    ]),
    0x4dd1000: (1934, 76, [
        0x5b7cf50, 0x51dcf80, 0x64df4a0, 0x51dcf80, 0x57f6200, 0x51657e0, 0x57ee570, 0x64df4a0,
        0x64df4a0, 0x51dcf80, 0x64df4a0, 0x51dcf80, 0x64dfb50, 0x51f4470, 0x64df4a0, 0x9171a2,
        0x649cc08, 0x64df770, 0x9171a2, 0x649cc08, 0x64df770, 0x64df4a0, 0x63f0a50,
    ]),
    0x5b7cf50: (705, 76, [
        0x64df498, 0x64df480, 0x51dcf80, 0x51dcf80, 0x64df4a0, 0x51dcf80, 0x5963a10, 0x5250560,
        0x64df4c0, 0x5250560, 0x64df4c0, 0x5b27520, 0x63f0a50, 0x5250560, 0x63f0a50, 0x64df4c0,
    ]),
    0x5963a10: (142, 0, [0x64df498, 0x5963650, 0x64df498]),
    0x5963650: (233, 0, [0x64df580, 0x64df588, 0x64df590, 0x64df480]),
    0x5250560: (133, 0, [0x51dcf80, 0x64df4a0, 0x51dcf80]),
    0x5b27520: (124, 0, [0x64df4a0, 0x64df4a0]),
    0x57f6200: (509, 0, [0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64dfb50]),
    0x51657e0: (394, 28, [
        0x5b7d6b0, 0x64df480, 0x4cdec40, 0x64df4a0, 0x53ecb50, 0x64df490, 0x64e5648, 0x51c7fe0,
        0x63f0a50,
    ]),
    0x5b7d6b0: (784, 16, [
        0x64df498, 0x64df480, 0x64df4a0, 0x64df4a0, 0x64df4a0, 0x5b0e950, 0x63f0a50,
    ]),
    0x5b0e950: (289, 0, [0x64df4a0, 0x64df4a0, 0x64df4a0]),
    0x53ecb50: (304, 0, [0x64dfb50]),
    0x4f41dc0: (277, 20, [
        0x64df498, 0x64df480, 0x4f6bb80, 0x64df4a0, 0x64df498, 0x4f35ba0, 0x63f0a50,
    ]),
    0x4f6bb80: (1777, 0, [
        0x64eb838, 0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64df508, 0x64eb838, 0x64eb838, 0x64df508,
        0x64dfb50, 0x64dfb50, 0x64eb838,
    ]),
    0x4f35ba0: (124, 0, [0x64df4a0, 0x64df4a0]),
    0x51c7fe0: (124, 0, [0x64df4a0, 0x64df4a0]),
    0x57ee570: (299, 16, [
        0x64e5e00, 0x580fcf0, 0x580fcf0, 0x9364bb, 0x64b0cf0, 0x64df6b8, 0x64df4a0, 0x63f0a50,
    ]),
    0x57fe8d0: (164, 0, [0x64e67b8, 0x64df568, 0x64df508]),
    0x580fcf0: (758, 0, [
        0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568,
        0x64df568,
    ]),
    0x51f4470: (388, 28, [
        0x4c802a0, 0x64df480, 0x64df490, 0x4585c0, 0x649a4b0, 0x64df730, 0x64df4a0, 0x63f0a50,
    ]),
    0x4c802a0: (3802, 84, [
        0x64df568, 0x64df568, 0x64df480, 0x64df508, 0x64df568, 0x64df568, 0x64df480, 0x64df508,
        0x64df508, 0x64df568, 0x64df568, 0x64df568, 0x64df480, 0x64df568, 0x649a558, 0x64df570,
        0x649a570, 0x64df570, 0x913461, 0x649a588, 0x64df730, 0x64df490, 0x913439, 0x649a540,
        0x64df730, 0x649a558, 0x64df570, 0x64df490, 0x649a498, 0x64df830, 0x64df490, 0x649a4f8,
        0x64df830, 0x649a4c8, 0x9133ab, 0x649a4e0, 0x4585c0, 0x64df730, 0x64df4a0, 0x64df4a0,
        0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df4a0, 0x63f0a50,
    ]),
    0x4dcfa90: (1408, 76, [
        0x5ba3130, 0x5253450, 0x57f37d0, 0x5154070, 0x57efbb0, 0x585e980, 0x64df4a0, 0x5253450,
        0x64dfb50, 0x51f4100, 0x9171a2, 0x649cc08, 0x64df770, 0x9171a2, 0x649cc08, 0x64df770,
        0x64df4a0, 0x5242320, 0x64df4c0, 0x5242320, 0x63f0a50, 0x64df4c0,
    ]),
    0x57f37d0: (509, 0, [0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64dfb50]),
    0x57efbb0: (296, 28, [
        0x64e5ed8, 0x5812fd0, 0x5812fd0, 0x9364bb, 0x64b0cf0, 0x64df6b8, 0x5242320, 0x63f0a50,
        0x64df4c0,
    ]),
    0x57fee70: (164, 0, [0x64ebe88, 0x64df568, 0x64df508]),
    0x5812fd0: (758, 0, [
        0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568,
        0x64df568,
    ]),
    0x5242320: (139, 0, [0x51e1590]),
    0x51f4100: (369, 48, [
        0x4c3e400, 0x64df480, 0x64df490, 0x4585c0, 0x649a4b0, 0x64df730, 0x5242320, 0x64df4c0,
        0x51c7ed0, 0x63f0a50, 0x64df4c0,
    ]),
    0x4c3e400: (3703, 132, [
        0x64df568, 0x64df568, 0x64df480, 0x64df508, 0x64df568, 0x64df568, 0x64df480, 0x64df508,
        0x64df508, 0x64df568, 0x64df568, 0x64df568, 0x64df480, 0x64df568, 0x649a558, 0x64df570,
        0x649a570, 0x64df570, 0x913461, 0x649a588, 0x64df730, 0x64df490, 0x913439, 0x649a540,
        0x64df730, 0x649a558, 0x64df570, 0x64df490, 0x649a498, 0x64df830, 0x64df490, 0x649a4f8,
        0x64df830, 0x649a4c8, 0x9133ab, 0x649a4e0, 0x4585c0, 0x64df730, 0x64df4a0, 0x5242320,
        0x64df4c0, 0x5242320, 0x64df4c0, 0x5242320, 0x64df4a0, 0x5242320, 0x64df4c0, 0x64df4c0,
        0x5242320, 0x64df4c0, 0x5242320, 0x64df4a0, 0x5242320, 0x63f0a50, 0x64df4c0, 0x64df4c0,
    ]),
    0x51c7ed0: (139, 0, [0x51e1590]),
    0x5962540: (100, 0, [0x5963650, 0x64df498]),
}

# Isolated import. Reuse the insert packet's checked traversal and registry format.
c.HERE = c.nested.HERE = HERE
c.WINDOW_PREFIX = c.nested.WINDOW_PREFIX = WINDOW_PREFIX
c.MATCHES = c.nested.MATCHES = MATCHES
c.GAPS, c.TARGETS, c.SLOTS, c.DATA, c.ROLES = GAPS, TARGETS, SLOTS | {0x64df9f8: None}, DATA, ROLES
build_delta = c.build_delta


def build(out, cfg, control=False):
    source = HERE / ('rows.rs' if cfg == 'tree' else 'strings.rs')
    out.mkdir()
    rust = ['rustc', '+1.95.0', '--edition=2024', '--target=x86_64-unknown-linux-gnu',
            '-Copt-level=3', '-Coverflow-checks=on', '-Ccodegen-units=16' if control or cfg != 'tree' else '-Ccodegen-units=6',
            '--out-dir', out, '-Csymbol-mangling-version=v0']
    rust += ['--cfg', cfg, '--remap-path-prefix', str(HERE / ".." / BASE.name) + '=base/src/l1_map']
    run(rust + ['--crate-name', 'rows', '--crate-type=lib', '-Clinker-plugin-lto', source])
    link = [] if cfg == 'tree' else ['-Cllvm-args=-inline-threshold=' + ('225' if control else '275')]
    run(rust + link + ['--crate-type=cdylib', '-Clto=thin', '-Csave-temps',
                '--extern', f'rows={out}/librows.rlib', BASE / 'driver.rs'])
    if out.name == 'first':
        run(rust + ['--crate-name', 'rows', '--test', source])
        run([out / 'rows', '--test-threads=1'])
    result = {}
    for path in sorted(out.glob('driver.rows.*.rcgu.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        if not (obj['e_type'] == 'ET_REL' and obj['e_machine'] == 'EM_X86_64'):
            raise AssertionError()
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if not isinstance(sym['st_shndx'], int) or not sym['st_size']:
                continue
            sec = obj.get_section(sym['st_shndx'])
            if sym['st_info']['type'] == 'STT_FUNC':
                if not (sym['st_value'] == 0 and sec.data_size == sym['st_size']):
                    raise AssertionError()
            result.setdefault(sym.name, []).append((obj, sym, sec))
    return result


def compare(objects, frames, read, decoder, text, addr):
    code, record = c.trace(objects, frames, read, decoder, text, addr)
    # This callee has the right size but differs outside the relocation fields.
    if addr == 0x3cdfee0:
        return code, record
    if addr == 0x3cdb2a0:
        callee, count, extent, first = 0x3904070, 4, 938, 23
    elif addr == 0x4dcfa90:
        callee, count, extent, first = 0x5253450, 2, 821, 150
    else:
        callee, count, extent, first = 0x51dcf80, 4, 938, 23
    names = [n.removeprefix('.text.') for n, d in zip(record['symbols'], record['destinations'], strict=True)
             if d == callee]
    if not (len(names) == count and len(set(names)) == 1):
        raise AssertionError()
    symbol = names[0]
    obj, sym, sec = objects[symbol][0]
    if not (len(objects[symbol]) == 1 and 'IntoIter' in symbol):
        raise AssertionError()
    frame = frames[callee]
    size = frame['end'] - frame['start']
    target = read(frame['start'], size)
    body = sec.data()
    if not (size == len(body) == extent):
        raise AssertionError()
    mask = set()
    for r in obj.get_section_by_name('.rela'+sec.name).iter_relocations():
        if not (r['r_info_type'] in (2, 4, 9) and r['r_addend'] == -4):
            raise AssertionError()
        mask.update(range(r['r_offset'], r['r_offset'] + 4))
    diff = [i for i in range(size) if i not in mask and target[i] != body[i]]
    if not (diff[0] == first):
        raise AssertionError()
    print('unmatched', hex(callee), len(diff), 'non-field differences, first at', diff[0])
    record['iterator_gap'] = dict(frame=frame, symbol=sym.name, target_sha256=sha(target),
                                       source_sha256=sha(body), nonfield_differences=diff)
    return code, record


def main():
    if not __debug__:
        raise SystemExit('Assertions required')
    sys.path.insert(0, 'tools')
    from fde_extents import eh_frame_records
    image = Path('artifacts/node/115/hl-node').read_bytes()
    if not (sha(image) == SHA):
        raise AssertionError()
    print('RE-001 #3906 Linux x86-64 node #115', SHA, sys.version.split()[0],
          'capstone', capstone.__version__, 'pyelftools', elftools.__version__)
    run(['rustc', '+1.95.0', '-Vv'])
    elf = ELFFile(io.BytesIO(image))
    text = elf.get_section_by_name('.text')
    frames = {f['start']: f for f in eh_frame_records(image)[1]}

    def read(addr, size):
        offset, = elf.address_offsets(addr, size)
        return image[offset:offset+size]

    dyn = {r['r_offset']: r for sec in ('.rela.dyn', '.rela.plt')
           for r in elf.get_section_by_name(sec).iter_relocations()}
    for slot, addr in SLOTS.items():
        r = dyn[slot]
        if not (r['r_info_type'] == 8 and not r['r_info_sym'] and r['r_addend'] == addr):
            raise AssertionError()
        print('RELATIVE', hex(slot), hex(addr))
    for slot, name in [(0x64df9f8, 'bcmp'), (MEMCMP, 'memcmp'), (0x64df508, 'memcpy'), (0x64df568, 'memmove')]:
        r = dyn[slot]
        if not (r['r_info_type'] == 6 and r['r_addend'] == 0):
            raise AssertionError()
        if not (elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name == name):
            raise AssertionError()
    stub = read(RESUME, 6)
    if not (stub[:2] == b'\xff\x25' and rel(stub, 2, RESUME)+4 == 0x64ee178):
        raise AssertionError()
    r = dyn[0x64ee178]
    if not (r['r_info_type'] == 7 and r['r_addend'] == 0):
        raise AssertionError()
    if not (elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name == '_Unwind_Resume'):
        raise AssertionError()
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    for path in [HERE / 'rows.rs', HERE / 'strings.rs', BASE / 'entry.rs', BASE / 'driver.rs', BASE / 'census.py', c.PRIOR, c.nested.PRIOR]:
        print(path, sha(path.read_bytes()))
    blob, rows = b'', []
    for a, (cfg, _, rejected, _) in TARGETS.items():
        with tempfile.TemporaryDirectory(dir='work') as tmp:
            first, second = [compare(build(Path(tmp) / part, cfg), frames, read, decoder, text, a)
                             for part in ('first', 'second')]
            if not (first == second):
                raise AssertionError()
            control = build(Path(tmp) / 'control', cfg, True)
            bad, = [v[0][2].data() for k, v in control.items() if c.is_root(k, a)]
            print('16-CGU control', cfg, len(bad), sha(bad))
            if not (len(bad) == rejected):
                raise AssertionError()
            if not (not c.prior.equal(a, read(a, len(first[0])), bad, first[1]['relocations'], first[1]['destinations'])):
                raise AssertionError()
            if not (bad != first[0]):
                raise AssertionError()
        code, row = first
        row['source_offset'] = len(blob)
        blob += code
        rows.append(row)
        print('two builds agree', cfg, row['raw_equal'], '/', len(code), 'raw')
    if not (set(MATCHES) == {r['start'] for row in rows for r in [row, *row['helpers']]
                            if r['status'] == 'relocation-qualified'}):
        raise AssertionError()
    if not (set(GAPS) == {r["start"] for row in rows for r in row["helpers"] if r["status"] == "unmatched"}):
        raise AssertionError()
    doc = json.dumps(dict(target_sha256=SHA, records=rows), indent=2)+'\n'
    for name, data in [('census.json', doc.encode()), ('bodies.bin', blob)]:
        if '--write' in sys.argv:
            (HERE / name).write_bytes(data)
        if not (data == (HERE / name).read_bytes()):
            raise AssertionError()
        print(name, sha(data))


if __name__ == '__main__':
    main()
