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
PRIOR = HERE.parent / 'RE-001-node115-l1map-nested-rows/census.py'
spec = importlib.util.spec_from_file_location('nested', PRIOR)
nested = importlib.util.module_from_spec(spec)
spec.loader.exec_module(nested)
prior = nested.prior
sha, run, rel = prior.sha, prior.run, prior.rel
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FREE, RESUME = 0x64df4a0, 0x63f0a50


WINDOW_PREFIX = 'node115-foundation-payload-insert-'
TARGETS = {
    0x4da3b30: ('replace', 'u64 and 112-byte owned record', 475, [(0x55aca20, 0x55b0ba5), (0x55b2720, 0x55b68a5)]),
    0x4dced40: ('payload', 'u64 and 216-byte result', 1009, [(0x58fabd0, 0x58fbe22), (0x58fe4d0, 0x58ff722)]),
    0x4dcf140: ('data', 'u64 and 104-byte buffer record', 1253, [(0x54a9c70, 0x54b1b9a), (0x54b66b0, 0x54be1d8)]),
    0x4dd3310: ('beat', 'u64 and 48-byte nested map record', 1241, [(0x5a718e0, 0x5a71932)]),
}
MEMCMP, COPY, MOVE = 0x64dfb50, 0x64df508, 0x64df568
SLOTS = {
    0x64df580: 0x635a790, 0x64df588: 0x635a7a0, 0x64df590: 0x63577f0,
    0x64e5dd0: 0x57fe000, 0x64e67d8: 0x43bcbb0,
    FREE: 0x635de30, 0x64df4c0: 0x1680cab, 0x64df498: 0x141e264, 0x64efa28: 0x5cad7b0,
    0x64df490: 0x141e251, 0x64df480: 0x6355830, 0x64df730: 0x1680e60, 0x64df830: 0x1680c10,
    0x64df570: 0x16817e0, 0x64df6b8: 0x1680e80, 0x64df770: 0x1680bd0,
    0x64e55d0: 0x4f3ea50, 0x64e56a8: 0x4f37a10, 0x64ebab8: 0x4f3e280, 0x64eb8e0: 0x4eb89a0,
    0x64e5ea8: 0x5800870, 0x64ebd50: 0x57fd5d0, 0x64ebdd8: 0x5962700, 0x64ebf30: 0x59627e0,
    0x649cc08: 0x4402cd, 0x64b0cf0: 0x44f0e9, 0x649a498: 0x430444,
    **dict.fromkeys((0x649a468, 0x649a4b0, 0x649a4c8, 0x649a4e0, 0x649a4f8, 0x649a540,
                     0x649a558, 0x649a570, 0x649a588, 0x649a5d0, 0x649a5e8, 0x649a5b8), 0x4344f8),
}
ROLES = {
    0x64df580: '_rjem_rallocx', 0x64df588: '_rjem_realloc', 0x64df590: '_rjem_mallocx',
    0x43bd550: 'finish_grow',
    0x4d5d7c0: 'DedupSortedIter', 0x4c91f60: 'bulk_steal_left', 0x59d1730: 'IntoIter',
    0x4c2ec30: 'drop_in_place', 0x4c2b090: 'drop_in_place', 0x5b09d90: 'drop_in_place',
    0x51eedd0: 'insert_entry', 0x4c59730: 'insert_recursing', 0x57e9700: 'insert_mut',
    0x64e5dd0: '4grow', 0x64e67d8: 'grow_one', 0x58125b0: 'wrap_copy',
    **dict.fromkeys((0x4df5f80, 0x51c2f60, 0x4c318a0, 0x57e4f20), 'drop_in_place'),
    FREE: '_rjem_sdallocx', RESUME: '_Unwind_Resume', 0x64df4c0: 'panic_in_cleanup',
    MEMCMP: 'memcmp', COPY: 'memcpy', MOVE: 'memmove', 0x64df498: 'handle_error',
    0x64df490: 'handle_alloc_error', 0x64df480: '_rjem_malloc', 0x64df730: 'panic',
    0x64df830: 'unwrap_failed', 0x64df570: 'slice_index_fail', 0x64df6b8: 'panic_fmt',
    0x64df770: 'expect_failed', 0x5963a10: 'do_reserve_and_handle',
    **dict.fromkeys((0x64e55d0, 0x64e56a8, 0x64ebab8), 'driftsort_main'),
    0x64eb8e0: 'quicksort', 0x4f94750: 'drift4sort', 0x5963650: 'finish_grow',
    0x64e5ea8: '4grow', 0x64ebd50: '4grow', 0x64ebdd8: 'grow_one', 0x64ebf30: 'grow_one',
    **dict.fromkeys((0x51dff70, 0x51e78c0, 0x51dab00, 0x51df460), 'dying_next'),
    **dict.fromkeys((0x5b8bb50, 0x5b9d790, 0x5b8b000, 0x5b820b0, 0x5ba3520, 0x5b7dd10), 'spec_from_iter'),
    **dict.fromkeys((0x52490a0, 0x5248dc0, 0x524f190), 'BTreeMap'),
    **dict.fromkeys((0x5254330, 0x5252b60, 0x52522c0, 0x59d2b70), 'IntoIter'),
    **dict.fromkeys((0x57fbf50, 0x57fb4e0, 0x57f8890), 'binary_search_by'),
    **dict.fromkeys((0x5167090, 0x51692b0, 0x515af70), '9from_iter'),
    **dict.fromkeys((0x57eb570, 0x57e9e00, 0x57ed030), 'insert_mut'),
    **dict.fromkeys((0x585df00, 0x5859950), 'vec_deque'),
    **dict.fromkeys((0x5b4d960, 0x5b502e0), '3Vec'),
    **dict.fromkeys((0x51ece30, 0x51f4aa0, 0x51f0040), 'insert_entry'),
    **dict.fromkeys((0x4c6fb10, 0x4c8c5e0, 0x4c5d390), 'insert_recursing'),
    **dict.fromkeys((0x4d10f10, 0x4d08080, 0x4cb0b80), 'bulk_push'),
    **dict.fromkeys((0x53e5910, 0x53ed870, 0x53e8b20), 'insertion_sort_shift_left'),
    **dict.fromkeys((0x580ca90, 0x580da50), 'wrap_copy'),
}
DATA = {0x9171a2, 0x9364bb, 0x4585c0, 0x913338, 0x913518, 0x913461, 0x913439, 0x9133ab, 0x913496, 0x9134e5}
DATA.update(d for d in SLOTS if d < 0x64df000)
ROLES.update(dict.fromkeys(DATA, 'anon.'))

ROLES.update(dict.fromkeys((
    0x4c29830, 0x4c2f930, 0x4c33350, 0x4c35070, 0x4c350b0, 0x4df8ed0, 0x4dfc9c0, 0x4dfce50, 0x4f2dbb0,
    0x51b2380, 0x51b6230, 0x51b6750, 0x51bee50, 0x51c4660, 0x51c7af0, 0x51c7ce0, 0x57d6af0, 0x57d7420,
    0x57d7d20, 0x5947c30, 0x5b0d280, 0x5b0e520, 0x5b11c50, 0x5b123b0, 0x5b143b0, 0x5b15a60, 0x5b16050
), 'drop_in_place'))

GAPS = {
    0x4cb0b80: (2194, 1556),
    0x4d10f10: (2375, 1801),
    0x4eb89a0: (1466, 1450),
    0x4f37a10: (235, 252),
    0x4f3ea50: (238, 258),
    0x51dab00: (958, 938),
    0x51df460: (938, 938),
    0x51dff70: (938, 938),
    0x51e78c0: (938, 938),
    0x524f190: (1049, 1065),
    0x52522c0: (969, 985),
    0x57d7420: (934, 308),
    0x57eb570: (276, 290),
    0x5b502e0: (934, 308),
}

# FDE start: (body size, LSDA size, operand destinations in relocation order).
MATCHES = {
    0x43bcbb0: (100, 0, [0x43bd550, 0x64df498]),
    0x43bd550: (233, 0, [0x64df580, 0x64df588, 0x64df590, 0x64df480]),
    0x5963650: (233, 0, [0x64df580, 0x64df588, 0x64df590, 0x64df480]),
    0x4da3b30: (507, 20, [0x51eedd0, 0x4df5f80, 0x57e9700, 0x9171a2, 0x649cc08, 0x64df770, 0x4df5f80, 0x63f0a50]),
    0x51eedd0: (473, 40, [0x4c59730, 0x64df480, 0x64df490, 0x4585c0, 0x649a4b0, 0x64df730, 0x4c318a0, 0x63f0a50, 0x64df4c0,
                          0x51c2f60, 0x63f0a50]),
    0x4c59730: (5201, 84, [0x64df568, 0x64df480, 0x64df508, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df480, 0x64df508,
                           0x64df508, 0x64df568, 0x64df568, 0x64df568, 0x64df480, 0x913461, 0x649a588, 0x64df730, 0x649a558,
                           0x64df570, 0x649a570, 0x64df570, 0x64df490, 0x913439, 0x649a540, 0x64df730, 0x649a558, 0x64df570,
                           0x64df490, 0x649a498, 0x64df830, 0x64df490, 0x649a4f8, 0x64df830, 0x649a4c8, 0x9133ab, 0x649a4e0,
                           0x4585c0, 0x64df730, 0x64df4a0, 0x4c318a0, 0x63f0a50, 0x4c318a0, 0x63f0a50, 0x4c318a0, 0x64df4a0,
                           0x4c318a0, 0x63f0a50, 0x4c318a0, 0x63f0a50, 0x4c318a0, 0x64df4a0, 0x4c318a0, 0x63f0a50]),
    0x4c318a0: (189, 0, [0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df4a0]),
    0x51c2f60: (189, 0, [0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df4a0]),
    0x4df5f80: (189, 0, [0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df4a0]),
    0x57e9700: (322, 16, [0x64e5dd0, 0x58125b0, 0x58125b0, 0x9364bb, 0x64b0cf0, 0x64df6b8, 0x57e4f20, 0x63f0a50]),
    0x57fe000: (144, 0, [0x64e67d8, 0x64df568, 0x64df508]),
    0x58125b0: (566, 0, [0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568]),
    0x57e4f20: (189, 0, [0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df4a0]),
    0x4dced40: (1009, 56, [0x5b8bb50, 0x52490a0, 0x57fbf50, 0x5167090, 0x52490a0, 0x64df508, 0x57eb570,
                           0x585df00, 0x64df4a0, 0x64df508, 0x64df508, 0x51ece30, 0x9171a2, 0x649cc08,
                           0x64df770, 0x9171a2, 0x649cc08, 0x64df770, 0x64df4a0, 0x4dfc9c0, 0x63f0a50]),
    0x5b8bb50: (581, 68, [0x64df498, 0x64df480, 0x64df508, 0x51dff70, 0x5254330, 0x5963a10, 0x5254330,
                          0x64df4c0, 0x5254330, 0x5b123b0, 0x63f0a50, 0x64df4c0, 0x5254330, 0x63f0a50,
                          0x64df4c0]),
    0x5254330: (194, 0, [0x51dff70, 0x64df4a0, 0x51dff70]),
    0x5963a10: (142, 0, [0x64df498, 0x5963650, 0x64df498]),
    0x5b123b0: (238, 0, [0x64df4a0, 0x64df4a0]),
    0x52490a0: (273, 0, [0x51dff70, 0x64df4a0, 0x51dff70]),
    0x57fbf50: (308, 0, []),
    0x5167090: (423, 48, [0x5b820b0, 0x64df480, 0x4d10f10, 0x64df4a0, 0x53e5910, 0x64df490, 0x64e55d0,
                          0x51b6750, 0x64df4c0, 0x51b6750, 0x63f0a50, 0x64df4c0]),
    0x5b820b0: (645, 44, [0x64df498, 0x64df480, 0x64df508, 0x64df508, 0x585df00, 0x64df4a0, 0x64df4a0,
                          0x5b123b0, 0x63f0a50, 0x5b16050, 0x63f0a50, 0x64df4c0]),
    0x585df00: (333, 0, [0x64df4a0, 0x64df4a0, 0x64df4a0]),
    0x5b16050: (92, 12, [0x585df00, 0x64df4a0, 0x64df4a0, 0x63f0a50]),
    0x53e5910: (256, 0, [0x64df508]),
    0x51b6750: (92, 12, [0x5b4d960, 0x64df4a0, 0x64df4a0, 0x63f0a50]),
    0x5b4d960: (180, 0, [0x64df4a0]),
    0x51ece30: (413, 40, [0x4c6fb10, 0x64df480, 0x64df508, 0x64df508, 0x64df490, 0x4585c0, 0x649a4b0,
                          0x64df730, 0x4c35070, 0x63f0a50, 0x64df4c0, 0x51c7af0, 0x63f0a50]),
    0x4c6fb10: (3725, 84, [0x64df508, 0x64df568, 0x64df508, 0x64df568, 0x64df508, 0x64df480, 0x64df508,
                           0x64df508, 0x64df568, 0x64df508, 0x64df508, 0x64df508, 0x64df508, 0x64df508,
                           0x64df568, 0x64df568, 0x64df508, 0x64df568, 0x64df508, 0x64df480, 0x64df508,
                           0x64df508, 0x64df568, 0x64df568, 0x64df508, 0x64df568, 0x64df508, 0x64df508,
                           0x64df480, 0x64df508, 0x64df508, 0x913461, 0x649a588, 0x64df730, 0x649a558,
                           0x64df570, 0x649a570, 0x64df570, 0x64df490, 0x913439, 0x649a540, 0x64df730,
                           0x649a558, 0x64df570, 0x64df490, 0x649a498, 0x64df830, 0x64df490, 0x649a4f8,
                           0x64df830, 0x649a4c8, 0x9133ab, 0x649a4e0, 0x4585c0, 0x64df730, 0x64df4a0,
                           0x4c35070, 0x63f0a50, 0x4c35070, 0x63f0a50, 0x4c35070, 0x64df4a0, 0x4c35070,
                           0x63f0a50, 0x4c35070, 0x64df4a0, 0x4c35070, 0x63f0a50]),
    0x4c35070: (62, 0, [0x64df4a0, 0x64df4a0]),
    0x51c7af0: (62, 0, [0x64df4a0, 0x64df4a0]),
    0x4dfc9c0: (62, 0, [0x64df4a0, 0x64df4a0]),
    0x4dcf140: (1266, 60, [0x5b9d790, 0x5248dc0, 0x57fb4e0, 0x51692b0, 0x5248dc0, 0x57e9e00, 0x5859950,
                           0x64df4a0, 0x51f4aa0, 0x9171a2, 0x649cc08, 0x64df770, 0x9171a2, 0x649cc08,
                           0x64df770, 0x64df4a0, 0x4dfce50, 0x63f0a50, 0x4dfce50, 0x63f0a50, 0x4dfce50,
                           0x63f0a50]),
    0x5b9d790: (789, 80, [0x64df498, 0x64df480, 0x51e78c0, 0x51e78c0, 0x51c7ce0, 0x51e78c0, 0x5963a10,
                          0x5252b60, 0x64df4c0, 0x5252b60, 0x64df4c0, 0x51bee50, 0x64df4c0, 0x5b11c50,
                          0x63f0a50, 0x5252b60, 0x63f0a50, 0x64df4c0]),
    0x51c7ce0: (189, 0, [0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df4a0]),
    0x5252b60: (95, 0, [0x51e78c0, 0x51c7ce0, 0x51e78c0]),
    0x51bee50: (95, 0, [0x51e78c0, 0x51c7ce0, 0x51e78c0]),
    0x5b11c50: (95, 0, [0x5b0d280, 0x64df4a0]),
    0x5b0d280: (205, 0, [0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df4a0]),
    0x5248dc0: (176, 0, [0x51e78c0, 0x51c7ce0, 0x51e78c0]),
    0x57fb4e0: (283, 0, []),
    0x51692b0: (423, 48, [0x5ba3520, 0x64df480, 0x4d08080, 0x64df4a0, 0x53ed870, 0x64df490, 0x64e56a8,
                          0x51b6230, 0x64df4c0, 0x51b6230, 0x63f0a50, 0x64df4c0]),
    0x5ba3520: (643, 40, [0x64df498, 0x64df480, 0x5859950, 0x64df4a0, 0x64df4a0, 0x5b11c50, 0x63f0a50,
                          0x5b15a60, 0x63f0a50, 0x64df4c0]),
    0x5859950: (160, 0, [0x57d7d20, 0x57d7d20]),
    0x57d7d20: (205, 0, [0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df4a0]),
    0x5b15a60: (86, 12, [0x5859950, 0x64df4a0, 0x64df4a0, 0x63f0a50]),
    0x4d08080: (3323, 64, [0x64df508, 0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df480,
                           0x64df480, 0x64df480, 0x59d2b70, 0x64df568, 0x64df568, 0x64df508, 0x64df568,
                           0x64df508, 0x913338, 0x649a468, 0x64df730, 0x64df490, 0x913518, 0x649a5d0,
                           0x64df730, 0x64df490, 0x4585c0, 0x649a4e0, 0x64df730, 0x64df490, 0x649a4f8,
                           0x64df830, 0x64df4a0, 0x4c350b0, 0x4c2f930, 0x63f0a50, 0x64df4c0]),
    0x59d2b70: (100, 0, [0x5947c30, 0x64df4a0]),
    0x5947c30: (205, 0, [0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df4a0]),
    0x4c350b0: (189, 0, [0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df4a0]),
    0x4c2f930: (85, 12, [0x59d2b70, 0x4c350b0, 0x4c350b0, 0x63f0a50]),
    0x53ed870: (344, 0, []),
    0x51b6230: (172, 28, [0x5b0d280, 0x64df4a0, 0x5b0d280, 0x64df4a0, 0x63f0a50, 0x64df4c0]),
    0x57e9e00: (314, 16, [0x64e5ea8, 0x580ca90, 0x580ca90, 0x9364bb, 0x64b0cf0, 0x64df6b8, 0x57d7d20,
                          0x63f0a50]),
    0x5800870: (144, 0, [0x64ebf30, 0x64df568, 0x64df508]),
    0x59627e0: (100, 0, [0x5963650, 0x64df498]),
    0x580ca90: (566, 0, [0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568,
                         0x64df568, 0x64df568]),
    0x51f4aa0: (480, 40, [0x4c8c5e0, 0x64df480, 0x64df490, 0x4585c0, 0x649a4b0, 0x64df730, 0x4c350b0,
                          0x63f0a50, 0x64df4c0, 0x51c7ce0, 0x63f0a50]),
    0x4c8c5e0: (5098, 84, [0x64df568, 0x64df480, 0x64df508, 0x64df568, 0x64df568, 0x64df568, 0x64df568,
                           0x64df480, 0x64df508, 0x64df508, 0x64df568, 0x64df568, 0x64df568, 0x64df480,
                           0x913461, 0x649a588, 0x64df730, 0x649a558, 0x64df570, 0x649a570, 0x64df570,
                           0x64df490, 0x913439, 0x649a540, 0x64df730, 0x649a558, 0x64df570, 0x64df490,
                           0x649a498, 0x64df830, 0x64df490, 0x649a4f8, 0x64df830, 0x649a4c8, 0x9133ab,
                           0x649a4e0, 0x4585c0, 0x64df730, 0x64df4a0, 0x4c350b0, 0x63f0a50, 0x4c350b0,
                           0x63f0a50, 0x4c350b0, 0x64df4a0, 0x4c350b0, 0x63f0a50, 0x4c350b0, 0x63f0a50,
                           0x4c350b0, 0x64df4a0, 0x4c350b0, 0x63f0a50]),
    0x4dfce50: (189, 0, [0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df4a0]),
    0x4dd3310: (1238, 88, [0x5b8b000, 0x524f190, 0x57f8890, 0x515af70, 0x524f190, 0x57ed030, 0x57d7420,
                           0x57d7420, 0x64df4a0, 0x51f0040, 0x9171a2, 0x649cc08, 0x64df770, 0x9171a2,
                           0x649cc08, 0x64df770, 0x57d7420, 0x64df4a0, 0x64df4c0, 0x4df8ed0, 0x64df4c0,
                           0x4df8ed0, 0x63f0a50, 0x64df4c0]),
    0x5b8b000: (596, 60, [0x64df498, 0x64df480, 0x51dab00, 0x52522c0, 0x5963a10, 0x52522c0, 0x64df4c0,
                          0x52522c0, 0x5b0e520, 0x64df4c0, 0x52522c0, 0x63f0a50, 0x64df4c0]),
    0x5b0e520: (86, 12, [0x5b502e0, 0x64df4a0, 0x64df4a0, 0x63f0a50]),
    0x57f8890: (283, 0, []),
    0x515af70: (472, 56, [0x5b7dd10, 0x64df480, 0x4cb0b80, 0x5b502e0, 0x64df4a0, 0x53e8b20, 0x64df490,
                          0x64ebab8, 0x51b2380, 0x64df4c0, 0x64df4a0, 0x63f0a50, 0x51b2380, 0x63f0a50,
                          0x64df4c0]),
    0x5b7dd10: (628, 48, [0x64df498, 0x64df480, 0x57d7420, 0x57d7420, 0x64df4a0, 0x57d7420, 0x64df4a0,
                          0x5b0e520, 0x64df4c0, 0x5b143b0, 0x63f0a50, 0x64df4c0]),
    0x5b143b0: (203, 32, [0x57d7420, 0x57d7420, 0x64df4a0, 0x57d7420, 0x64df4a0, 0x63f0a50, 0x64df4c0]),
    0x53e8b20: (223, 0, []),
    0x4f3e280: (306, 44, [0x64df498, 0x64df480, 0x4f94750, 0x5b502e0, 0x64df4a0, 0x64df498, 0x64df4a0,
                          0x63f0a50, 0x4f2dbb0, 0x63f0a50, 0x64df4c0]),
    0x4f94750: (1692, 0, [0x64eb8e0, 0x64df508, 0x64eb8e0, 0x64eb8e0, 0x64df508, 0x64eb8e0]),
    0x4f2dbb0: (86, 12, [0x5b502e0, 0x64df4a0, 0x64df4a0, 0x63f0a50]),
    0x51b2380: (86, 12, [0x5b502e0, 0x64df4a0, 0x64df4a0, 0x63f0a50]),
    0x57ed030: (296, 28, [0x64ebd50, 0x580da50, 0x580da50, 0x9364bb, 0x64b0cf0, 0x64df6b8, 0x57d6af0,
                          0x63f0a50, 0x64df4c0]),
    0x57fd5d0: (144, 0, [0x64ebdd8, 0x64df568, 0x64df508]),
    0x5962700: (100, 0, [0x5963650, 0x64df498]),
    0x580da50: (566, 0, [0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568,
                         0x64df568, 0x64df568]),
    0x57d6af0: (155, 0, [0x64df4a0, 0x51df460]),
    0x51f0040: (380, 48, [0x4c5d390, 0x64df480, 0x64df490, 0x4585c0, 0x649a4b0, 0x64df730, 0x4c33350,
                          0x64df4c0, 0x51c4660, 0x63f0a50, 0x64df4c0]),
    0x4c5d390: (4181, 132, [0x64df568, 0x64df568, 0x64df480, 0x64df508, 0x64df568, 0x64df568, 0x64df568,
                            0x64df568, 0x64df480, 0x64df508, 0x64df508, 0x64df568, 0x64df568, 0x64df480,
                            0x913461, 0x649a588, 0x64df730, 0x649a558, 0x64df570, 0x649a570, 0x64df570,
                            0x64df490, 0x913439, 0x649a540, 0x64df730, 0x649a558, 0x64df570, 0x64df490,
                            0x649a498, 0x64df830, 0x64df490, 0x649a4f8, 0x64df830, 0x649a4c8, 0x9133ab,
                            0x649a4e0, 0x4585c0, 0x64df730, 0x64df4a0, 0x4c33350, 0x64df4c0, 0x4c33350,
                            0x64df4c0, 0x4c33350, 0x64df4a0, 0x4c33350, 0x64df4c0, 0x64df4c0, 0x4c33350,
                            0x64df4c0, 0x4c29830, 0x64df4a0, 0x4c33350, 0x63f0a50, 0x64df4c0, 0x64df4c0]),
    0x4c33350: (155, 0, [0x64df4a0, 0x51df460]),
    0x4c29830: (155, 0, [0x64df4a0, 0x51df460]),
    0x51c4660: (155, 0, [0x64df4a0, 0x51df460]),
    0x4df8ed0: (155, 0, [0x64df4a0, 0x51df460]),
}

# An independent ThinLTO build traces the same insert through promotion.
DEDUP = 0x4d5d7c0
PROMOTION = {
    0x4cb0b80: (1556, 76, [DEDUP, 0x64df480, 0x64df480, 0x64df480, 0x4c2ec30, 0x4c91f60,
                           0x64df490, 0x913338, 0x649a468, 0x64df730, 0x64df490, 0x4585c0,
                           0x649a4e0, 0x64df730, 0x64df490, 0x649a4f8, 0x64df830, FREE,
                           0x4c33350, 0x64df4c0, 0x4c33350, 0x4c2ec30, RESUME, 0x64df4c0]),
    DEDUP: (511, 0, [FREE, 0x51df460]),
    0x4c2ec30: (228, 32, [0x59d1730, FREE, 0x51df460, 0x4c2b090, RESUME, 0x64df4c0]),
    0x4c2b090: (187, 0, [FREE, 0x51df460]),
    0x4c91f60: (907, 0, [MOVE, COPY, COPY, MOVE, COPY, 0x913496, 0x649a5e8, 0x64df730,
                         0x9134e5, 0x649a5b8, 0x64df730, 0x913518, 0x649a5d0, 0x64df730,
                         0x913439, 0x649a540, 0x64df730]),
    0x5b502e0: (308, 28, [FREE, 0x51df460, 0x5b09d90, RESUME, 0x64df4c0]),
    0x5b09d90: (155, 0, [FREE, 0x51df460]),
    0x57d7420: (308, 28, [FREE, 0x51df460, 0x57d6af0, RESUME, 0x64df4c0]),
}
PROMOTION_GAPS = {0x5b8b000: (690, 596), 0x5b7dd10: (449, 628), 0x59d1730: (401, 417)}
nested.HERE, nested.WINDOW_PREFIX, nested.MATCHES = HERE, WINDOW_PREFIX, MATCHES | PROMOTION


def build_delta(records, bodies_sha, census_sha):
    delta = nested.build_delta(records, bodies_sha, census_sha)
    for w, r in zip(delta['windows'], records, strict=True):
        if r['start'] == DEDUP:
            w.update(label=r['method'], dependency='rust-alloc', source_kind='sysroot-crate rebuild')
            continue
        method = 'L1Map::Entry::insert_entry ' if r['start'] == 0x4da3b30 else 'L1Map::insert '
        w['label'] = method + r['method'] + ' (layout witness)'
    return delta


def check_data(obj, ref, d, read, objects):
    if ref['st_shndx'] == 'SHN_UNDEF':
        obj, ref, _ = objects[ref.name][0]
    sec = obj.get_section(ref['st_shndx'])
    raw = sec.data()[ref['st_value']:]
    if d not in SLOTS:
        if not (raw and raw == read(d, len(raw))):
            raise AssertionError((hex(d), raw[:40]))
        print('  literal', hex(d), len(raw), sha(raw))
        return
    if not (len(raw) == 24 and raw == bytes(8) + read(d+8, 16)):
        raise AssertionError()
    r, = obj.get_section_by_name('.rela'+sec.name).iter_relocations()
    if not ((r['r_offset'], r['r_info_type']) == (0, 1)):
        raise AssertionError()
    path = obj.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
    size, line, column = struct.unpack('<QII', raw[8:])
    start = path['st_value'] + r['r_addend']
    if path['st_shndx'] == 'SHN_UNDEF':
        obj, path, _ = objects[path.name][0]
        start += path['st_value']
    value = obj.get_section(path['st_shndx']).data()[start:start+size]
    if not (value == read(SLOTS[d], size)):
        raise AssertionError()
    if d == 0x649cc08:
        if not ((value, line, column) == (b'base/src/l1_map/entry.rs', 64, 17)):
            raise AssertionError()
    print('  location', hex(d), value, line, column)


def build(out, cfg, control=False):
    source = HERE / ('replace.rs' if cfg == 'replace' else 'rows.rs')
    out.mkdir()
    rust = ['rustc', '+1.95.0', '--edition=2024', '--target=x86_64-unknown-linux-gnu',
            '-Copt-level=3', '-Coverflow-checks=on', '-Ccodegen-units=16',
            '--out-dir', out, '-Csymbol-mangling-version=v0']
    rust += ['--cfg', cfg, '--remap-path-prefix', str(HERE) + '=base/src/l1_map']
    link = []
    if cfg == 'promotion':
        rust += ['--cfg', 'beat']
        link = ['-Cllvm-args=-import-instr-limit=67']
    if control:
        rust += ['--cfg', 'control']
    run(rust + ['--crate-name', 'rows', '--crate-type=lib', '-Clinker-plugin-lto', source])
    run(rust + link + ['--crate-type=cdylib', '-Clto=thin', '-Csave-temps',
                '--extern', f'rows={out}/librows.rlib', HERE / 'driver.rs'])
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


def is_root(name, addr):
    if addr == 0x4da3b30:
        return '6l1_map' in name and '5Entry' in name and '12insert_entry' in name
    return '5L1Map' in name and '6insert' in name


def trace(objects, frames, read, decoder, text, root_va, promotion=False):
    matches, gaps = MATCHES, GAPS
    if promotion:
        matches = {a: v for a, v in MATCHES.items() if a not in PROMOTION_GAPS} | PROMOTION
        gaps = {a: v for a, v in GAPS.items() if a not in PROMOTION} | PROMOTION_GAPS
    _, label, _, callers = TARGETS[root_va]
    root, = [name for name in objects if is_root(name, root_va)]
    root_body, = objects[root]
    bindings = {root_va: root_body}
    rows = {}
    for start, site in callers:
        if not (start <= site <= frames[start]['end'] - 5):
            raise AssertionError()
        ins = {i.address: i for i in decoder.disasm(read(start, site+5-start), start)}[site]
        if not (ins.bytes[0] == 0xe8 and rel(ins.bytes, 1, site)+4 == root_va):
            raise AssertionError()
        print('caller', hex(start), hex(site), ins.bytes.hex(), '->', hex(root_va))

    def visit(addr):
        if addr in rows:
            return
        obj, sym, sec = bindings[addr]
        name = sym.name
        code = sec.data()
        frame = frames[addr]
        end = frame['end']
        if not (text['sh_addr'] <= addr < end <= text['sh_addr'] + text.data_size):
            raise AssertionError()
        target = read(addr, end-addr)
        raw = sum(a == b for a, b in zip(code, target)) if len(code) == len(target) else None
        row = dict(start=addr, end=end, frame=frame, symbol=name, source_length=len(code),
                   source_body_sha256=sha(code), target_body_sha256=sha(target), raw_equal=raw)
        rows[addr] = row
        print(hex(addr), 'source/target', len(code), len(target), 'raw', raw)
        if addr not in matches:
            if not (gaps[addr] == (len(code), len(target))):
                raise AssertionError()
            if len(code) == len(target):
                # A non-relocation byte disagrees even at equal length.
                if not (raw == (144 if addr == 0x51df460 else 139)):
                    raise AssertionError()
                offsets = {i for r in obj.get_section_by_name('.rela'+sec.name).iter_relocations()
                           for i in range(r['r_offset'], r['r_offset']+4)}
                if not (23 not in offsets and code[23] != target[23]):
                    raise AssertionError()
            row['status'] = 'unmatched'
            return
        length, _, dests = matches[addr]
        if not (len(code) == length == len(target)):
            raise AssertionError()
        expected = [(2 if d in DATA else 9 if d in SLOTS or d in (COPY, MOVE, MEMCMP) else 4, ROLES[d], d) for d in dests]
        fields, symbols = prior.extract(obj, sec, expected, read)
        insns = list(decoder.disasm(target, addr))
        if not (sum(i.size for i in insns) == length):
            raise AssertionError()
        by_end = {i.address+i.size-addr: i for i in insns}
        children = []
        for f, n, d in zip(fields, symbols, dests, strict=True):
            ins = by_end[f['offset']+4]
            if f['kind'] == 4:
                if not (ins.bytes[:-4] in (b'\xe8', b'\xe9')):
                    raise AssertionError()
            elif f['kind'] == 2:
                if not (ins.mnemonic == 'lea' and 'rip' in ins.op_str):
                    raise AssertionError()
            else:
                if not ('rip' in ins.op_str and ins.mnemonic in ('mov', 'call', 'jmp')):
                    raise AssertionError()
            print(' ', hex(ins.address), ins.bytes.hex(), ROLES[d], '->', hex(d))
            if d not in DATA and SLOTS.get(d, d) not in (matches | gaps):
                continue
            va = SLOTS.get(d, d)
            n = n.removeprefix('.text.')
            # ThinLTO may leave identical local names in distinct CGUs.
            # Follow the actual section symbol when this edge is local.
            reloc = next(r for r in obj.get_section_by_name('.rela'+sec.name).iter_relocations()
                         if r['r_offset'] == f['offset'])
            ref = obj.get_section_by_name('.symtab').get_symbol(reloc['r_info_sym'])
            if d in DATA:
                check_data(obj, ref, d, read, objects)
                continue
            if ref['st_shndx'] == 'SHN_UNDEF':
                body, = [v for v in objects[n] if v[1]['st_info']['bind'] != 'STB_LOCAL']
            else:
                body, = [v for v in objects[n] if v[0] is obj and
                         v[1]['st_shndx'] == ref['st_shndx']]
            # LLVM aliases can name a single section differently. Use its
            # canonical function when checking the associated LSDA name.
            if not body[2].name.endswith('.' + body[1].name):
                body, = [v for v in objects[body[2].name[6:]] if v[0] is body[0]
                         and v[1]['st_shndx'] == body[1]['st_shndx']]
            # Several CGUs can reference distinct copies of one drop body.
            previous = bindings.setdefault(va, body)
            if previous != body:
                if not (va == 0x51c7ce0 and previous[2].data() == body[2].data()):
                    raise AssertionError()
                expected = [(9, ROLES[FREE], FREE)] * 5
                if not (prior.extract(body[0], body[2], expected, read) == prior.extract(
                    previous[0], previous[2], expected, read)):
                    raise AssertionError()
            children.append(va)
        if not (prior.equal(addr, target, code, fields, dests)):
            raise AssertionError()
        if not (not prior.equal(addr, target[1:], code, fields, dests)):
            raise AssertionError()
        if not (not prior.equal(addr, target+b'\0', code, fields, dests)):
            raise AssertionError()
        for i in range(length):
            bad = bytearray(target)
            bad[i] ^= 1
            if not (not prior.equal(addr, bad, code, fields, dests)):
                raise AssertionError()
        row.update(status='relocation-qualified', destinations=dests, symbols=symbols,
                   relocations=fields, unwind=nested.unwind(obj, sym, frame, read))
        print('  outside fields equal', length-4*len(fields), 'rejected short, long and', length, 'bit flips')
        for va in children:
            visit(va)

    visit(root_va)
    main = rows.pop(root_va)
    if promotion:
        if not (PROMOTION.keys() <= rows.keys() and PROMOTION_GAPS.keys() <= rows.keys()):
            raise AssertionError()
        iterator = rows.pop(DEDUP)
        if not ('DedupSortedIter' in iterator['symbol'] and '4next' in iterator['symbol']):
            raise AssertionError()
        if not (rows[0x4cb0b80]['destinations'][0] == DEDUP):
            raise AssertionError()
        if not (rows[0x4cb0b80]['relocations'][0]['offset'] + 0x4cb0b80 == 0x4cb0d35):
            raise AssertionError()
        iterator.update(callers=[(0x4cb0b80, 0x4cb0d34)],
                        method='alloc BTreeMap DedupSortedIter::next for u64 and 48-byte heartbeat layout')
        return bindings[DEDUP][2].data(), iterator, [main, *rows.values()]
    main.update(callers=callers, method=label, helpers=list(rows.values()))
    return root_body[2].data(), main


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
    for slot, name in [(MEMCMP, 'memcmp'), (0x64df508, 'memcpy'), (0x64df568, 'memmove')]:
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

    for path in [HERE / 'rows.rs', HERE / 'replace.rs', HERE / 'entry.rs', HERE / 'driver.rs', PRIOR, nested.PRIOR]:
        print(path, sha(path.read_bytes()))
    blob, rows = b'', []
    for a, (cfg, _, rejected, _) in TARGETS.items():
        with tempfile.TemporaryDirectory(dir='work') as tmp:
            first, second = [trace(build(Path(tmp) / part, cfg), frames, read, decoder, text, a)
                             for part in ('first', 'second')]
            if not (first == second):
                raise AssertionError()
            control = build(Path(tmp) / 'control', cfg, True)
            bad, = [v[0][2].data() for k, v in control.items() if is_root(k, a)]
            print('alternate vacant path', cfg, len(bad), sha(bad))
            if not (len(bad) == rejected):
                raise AssertionError()
            if not (not prior.equal(a, read(a, len(first[0])), bad, first[1]['relocations'], first[1]['destinations'])):
                raise AssertionError()
            if not (bad != first[0]):
                raise AssertionError()
            if cfg == 'payload':
                if not (b'\x48\x81\xec\x08\x02\x00\x00' in bad[:24]):
                    raise AssertionError()
                if not (b'\x48\x81\xec\xe8\x01\x00\x00' in first[0][:24]):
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
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        first, second = [trace(build(Path(tmp) / part, 'promotion'), frames, read, decoder, text,
                               0x4dd3310, promotion=True) for part in ('first', 'second')]
        if not (first == second):
            raise AssertionError()
        code, row, promotion = first
        if not (promotion[0]['source_body_sha256'] == rows[-1]['source_body_sha256']):
            raise AssertionError()
        if not (read(DEDUP, 260) == code[:260] and image.count(code[:260]) == 1):
            raise AssertionError()
        print('two builds agree promotion', row['raw_equal'], '/', len(code), 'raw')
        row['source_offset'] = len(blob)
        blob += code
        rows.append(row)
    doc = json.dumps(dict(target_sha256=SHA, records=rows, promotion_trace=promotion), indent=2)+'\n'
    for name, data in [('census.json', doc.encode()), ('bodies.bin', blob)]:
        if '--write' in sys.argv:
            (HERE / name).write_bytes(data)
        if not (data == (HERE / name).read_bytes()):
            raise AssertionError()
        print(name, sha(data))


if __name__ == '__main__':
    main()
