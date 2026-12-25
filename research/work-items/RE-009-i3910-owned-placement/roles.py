"""Semantic roles of the producer RELAs. No destination addresses here."""
from compiler import check

# Some records use two spellings for one template or two CGUs for a single
# monomorphization. Distinguish them by the referring compiler instruction.
DIRECT = {
    0: {1358: ('owner_inner_drop', 'ArcInner')},
    1: {295: ('retry_remove', '6remove'), 639: ('evm_input_drop', 'Owned$LT')},
    2: {282: ('evm_fold', '4fold'), 468: ('bulk_push', 'bulk_push'),
        733: ('evm_input_drop', 'Owned$LT'), 943: ('insertion', 'insertion_sort_shift_left'),
        1029: ('evm_vec_local', '.text.'), 1058: ('evm_map_drop', 'BTreeMap'),
        1073: ('evm_vec_import', '.llvm.'), 1099: ('evm_vec_local', '.text.'),
        1120: ('evm_hub_drop', 'ArcInner'), 1194: ('evm_input_drop', 'Owned$LT')},
    3: {173: ('evm_guard', 'OwnedHome5check'), 547: ('open_cf', '7open_cf'),
        638: ('evm_options_drop', 'OptionsMustOutliveDB'),
        1036: ('evm_options_drop', 'OptionsMustOutliveDB'),
        1101: ('evm_blocks_drop', 'BlockBasedOptions')},
    4: {302: ('core_handles_map', 'from_iter'), 555: ('core_dirs_drop', 'BTreeMap'),
        832: ('core_dbs_drop', 'BTreeMap'), 898: ('core_hub_drop', 'ArcInner'),
        925: ('core_input_drop', 'Owned$LT')},
    5: {137: ('evm_owners_map', 'from_iter')},
    6: {252: ('core_owners_map', 'from_iter')},
    7: {176: ('core_guard', 'OwnedHome5check'), 780: ('collect_options', 'from_iter'),
        1157: ('open_raw', '8open_raw'), 1313: ('collect_cfs', 'from_iter'),
        1480: ('core_options_drop', 'OptionsMustOutliveDB'),
        1762: ('retained_drop', 'OptionsMustOutliveDB'),
        1868: ('io_error_drop', 'io..error..Error'),
        2048: ('dying_next', 'dying_next'), 2125: ('dying_next', 'dying_next'),
        2206: ('retained_drop', 'OptionsMustOutliveDB'),
        2414: ('retained_drop', 'OptionsMustOutliveDB'),
        2438: ('io_error_drop', 'io..error..Error'),
        2477: ('retained_drop', 'OptionsMustOutliveDB'),
        2733: ('cf_map_drop', 'BTreeMap'), 2782: ('core_options_vec_drop', 'Vec$LT'),
        2795: ('core_descriptors_drop', 'ColumnFamilyDescriptor'),
        2822: ('core_options_drop', 'OptionsMustOutliveDB'),
        2902: ('core_blocks_drop', 'BlockBasedOptions')},
    8: {188: ('registration_drop', 'singleton..Singleton')},
}
SLOTS = {
    '9panic_fmt': 'panic_fmt', 'Singleton3new': 'acquire', 'singleton..Singleton': 'release',
    '18handle_alloc_error': 'handle_alloc_error', '12handle_error': 'raw_vec_error',
    '16panic_in_cleanup': 'panic_in_cleanup', '6is_dir': 'is_dir',
    'rocks_db..RocksDbShard': 'shard_display', '6result13unwrap_failed': 'result_unwrap',
    '6option13unwrap_failed': 'option_unwrap', '13expect_failed': 'expect_failed',
    '3fmt5write': 'fmt_write', 'format_inner': 'format_inner', '4Once4call': 'futex_call',
    '11ensure_dirs': 'ensure_dirs', '14driftsort_main': 'driftsort_main',
    '11begin_panic': 'begin_panic', '13STATIC_CONFIG': 'static_config',
    '15from_utf8_lossy': 'from_utf8_lossy', 'SpecNewImpl': 'spec_new_impl',
    'NulError': 'nul_error_display', '2io5error': 'io_error_debug',
    'DirBuilder7__create': 'dir_builder',
}
# Offsets of PC32 fields in the two linked sections refer to section symbols
# with nontrivial addends. The role identifies the referenced item.
ITEMS = {
    0: {151:'owner_display', 163:'owner_template', 170:'owner_panic',
        203:'checkpoint', 425:'namespace'},
    1: {64:'ref_display', 76:'evm_writer_table', 83:'empty_fmt', 180:'evm_display',
        214:'slash_fmt', 278:'remove_name', 409:'evm_fmt_error',
        416:'evm_fmt_table', 423:'evm_fmt_location', 472:'mode_force_table',
        479:'mode_once', 531:'mode_force_table', 538:'mode_once'},
    2: {95:'ref_display', 107:'evm_writer_table', 114:'empty_fmt',
        790:'mode_force_table', 797:'mode_once', 825:'evm_fmt_error',
        832:'evm_fmt_table', 839:'evm_fmt_location', 872:'evm_unwrap',
        879:'evm_anyhow', 886:'evm_hub_location'},
    3: {723:'blocks_error', 730:'blocks_location', 774:'options_error',
        781:'options_location', 824:'evm_open_unwrap', 831:'evm_error_table',
        838:'evm_open_location', 899:'cache_location', 914:'evm_missing',
        921:'evm_missing_location'},
    4: {112:'config_display', 124:'core_writer_table', 131:'config_fmt',
        171:'ref_display', 183:'core_writer_table', 190:'empty_fmt',
        633:'mode_force_table', 640:'mode_once', 668:'core_fmt_error',
        675:'core_fmt_table', 682:'core_fmt_location', 712:'core_unwrap',
        719:'core_anyhow', 726:'core_hub_location', 770:'config_force_table',
        777:'config_once'},
    5: {58:'ref_display', 70:'dirs_writer_table', 77:'empty_fmt',
        212:'dirs_fmt_error', 219:'dirs_fmt_table', 226:'dirs_fmt_location'},
    6: {80:'config_display', 92:'dirs_writer_table', 99:'config_fmt',
        139:'ref_display', 151:'dirs_writer_table', 158:'empty_fmt',
        329:'dirs_fmt_error', 336:'dirs_fmt_table', 343:'dirs_fmt_location',
        387:'config_force_table', 394:'config_once'},
    7: {941:'path_error', 1568:'blocks_error', 1575:'blocks_location',
        1619:'options_error', 1626:'options_location', 1686:'cache_location',
        1704:'core_missing', 1711:'core_missing_location', 1807:'mkdir_error',
        1974:'null_handle', 1985:'null_handle', 2292:'core_open_unwrap',
        2299:'core_error_table', 2306:'core_open_location'},
    8: {124:'mode_force_table', 131:'mode_once'},
}


def role(index, r):
    off, kind, name = r['offset'], r['kind'], r['symbol']
    if kind == 9:
        if name.startswith('rocksdb_') or name in ('_rjem_sdallocx','_rjem_malloc','memcpy'):
            return name
        if '9drop_slow' in name:
            check(index in (3,7), 'unexpected Arc')
            # The short-lived cache is released before or just after the open.
            # The registered directory survives until DB rollback or transfer.
            if off in ((975,1129) if index==3 else (2706,2930)):
                return 'dir_arc_release'
            return 'cache_arc_release'
        tag, = [key for key in SLOTS if key in name]
        return SLOTS[tag]
    if kind == 4:
        if name == '_Unwind_Resume':
            return 'resume'
        if 'simd_contains' in name:
            check(index==0, 'unexpected pattern')
            return 'simd_contains'
        key, token = DIRECT[index][off]
        check(token in name, (key,name))
        return key
    check(kind == 2, 'unexpected relocation')
    if 'BUILD_MODE' in name:
        return 'mode'
    if name.startswith('.LCPI'):
        return {'63'*16:'first_byte','74'*16:'last_byte'}[r['bytes']]
    return ITEMS[index][off]
