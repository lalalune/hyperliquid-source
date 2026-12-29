use super::*;
use std::mem::{offset_of, size_of};
use Action::*;
use Response::{Allow, Limit};

#[path = "../tests/fixtures.rs"]
mod fixtures;
pub(super) use fixtures::*;
use Event::*;

#[test]
fn state_and_row_layouts() {
    assert_eq!(offset_of!(Exchange, rows), 0x3f0);
    assert_eq!(offset_of!(Exchange, groups), 0x7c0);
    assert_eq!(size_of::<Vec<Group>>(), 24);
    assert_eq!(offset_of!(Exchange, records), 0x968);
    assert_eq!(offset_of!(Record, value), 0x20);
    assert_eq!(offset_of!(RecordRow, record), 8);
    assert_eq!(offset_of!(RecordRow, key), 0x48);
    assert_eq!(size_of::<RecordRow>(), 0x60);
    assert_eq!(offset_of!(Group, rows), 0x60);
    assert_eq!(size_of::<Group>(), 0x510);
    assert_eq!(offset_of!(Row<Local>, key), 0x80);
    assert_eq!(size_of::<Row<Local>>(), 0x98);
    assert_eq!(offset_of!(Row<Global>, key), 0x58);
    assert_eq!(size_of::<Row<Global>>(), 0x70);
    assert_eq!(offset_of!(Local, volume), 0x50);
    assert_eq!(offset_of!(Global, volume), 0x40);
    assert_eq!(offset_of!(Volume, scaled), 0);
    assert_eq!(offset_of!(Volume, raw), 8);
    assert_eq!(size_of::<Local>(), 0x78);
    assert_eq!(size_of::<Global>(), 0x50);
    assert_eq!(size_of::<LazyLock<Local>>(), 0x80);
    assert_eq!(size_of::<LazyLock<Global>>(), 0x58);
    assert_eq!(size_of::<Site>(), 24);
    assert_eq!(offset_of!(Site, line), 16);
    assert_eq!(offset_of!(Site, column), 20);
}

#[test]
fn action_layouts_and_return_tags() {
    assert_eq!(offset_of!(Detail, mode), 0x19);
    assert_eq!(offset_of!(Detail, blocked), 0x31);
    assert_eq!(offset_of!(Account, blocked), 0xa0);
    assert_eq!(offset_of!(Account, exempt), 0xb8);
    assert_eq!(offset_of!(Account, addr), 0xc8);
    assert_eq!(size_of::<Action>(), 32);
    let d = detail(2, false);
    let a = account(KEY, false, false);
    for (tag, action) in [Direct(KEY, &d), Indirect(&a), Other(KEY)]
        .iter()
        .enumerate()
    {
        let base = std::ptr::from_ref(action).addr();
        // SAFETY: repr(u8) puts the initialized variant tag at byte zero.
        assert_eq!(
            unsafe { std::ptr::from_ref(action).cast::<u8>().read() },
            tag as u8
        );
        match action {
            Direct(key, ptr) => {
                assert_eq!(std::ptr::from_ref(key).addr() - base, 1);
                assert_eq!(std::ptr::from_ref(ptr).addr() - base, 0x18);
            }
            Indirect(ptr) => assert_eq!(std::ptr::from_ref(ptr).addr() - base, 8),
            Other(key) => assert_eq!(std::ptr::from_ref(key).addr() - base, 1),
        }
    }
    assert_eq!(size_of::<Response>(), 32);
    for (result, low) in [(Allow, 27), (Limit, 24)] {
        // SAFETY: read only the repr(u64) discriminant, never its padding.
        let tag = unsafe { std::ptr::from_ref(&result).cast::<u64>().read() };
        assert_eq!(tag, (1 << 63) + low);
    }
}

#[test]
fn record_miss_and_below_floor_return_immediately() {
    let ex = exchange(KEY, 999);
    check(&ex, Other(KEY), Allow, &[Lookup(KEY)]);
    check(
        &exchange(KEY, u64::MAX),
        Other(SPECIAL),
        Allow,
        &[Lookup(SPECIAL)],
    );
}

#[test]
fn other_stops_at_floor_even_for_special_key() {
    check(
        &exchange(SPECIAL, 1000),
        Other(SPECIAL),
        Limit,
        &[Lookup(SPECIAL)],
    );
}

#[test]
fn exempt_account_precedes_block() {
    let a = account(KEY, true, true);
    check(
        &exchange(KEY, u64::MAX),
        Indirect(&a),
        Allow,
        &[Lookup(KEY)],
    );
}

#[test]
fn sentinel_requires_all_twenty_bytes() {
    let all = [255; 20];
    check(&exchange(all, u64::MAX), Other(all), Allow, &[Lookup(all)]);
    for i in 0..20 {
        let mut near = all;
        near[i] ^= 1;
        check(&exchange(near, 1000), Other(near), Limit, &[Lookup(near)]);
    }
}

#[test]
fn direct_requires_clear_flag_and_mode_two() {
    let ex = exchange(SPECIAL, 1001);
    for d in [detail(2, true), detail(1, false), detail(3, false)] {
        check(&ex, Direct(SPECIAL, &d), Limit, &[Lookup(SPECIAL)]);
    }
}

#[test]
fn blocked_indirect_skips_predicate() {
    let a = account(SPECIAL, true, false);
    check(
        &exchange(SPECIAL, 1000),
        Indirect(&a),
        Limit,
        &[Lookup(SPECIAL)],
    );
}

#[test]
fn special_uses_strict_ten_thousand_and_skips_both_maps() {
    let a = account(SPECIAL, false, false);
    for (value, result) in [(9999, Allow), (10000, Limit)] {
        let mut ex = exchange(SPECIAL, value);
        ex.group(SPECIAL, u64::MAX, u64::MAX);
        ex.global(SPECIAL, 1, 1);
        check(
            &ex,
            Indirect(&a),
            result,
            &[Lookup(SPECIAL), Predicate(SPECIAL)],
        );
    }
}

#[test]
fn empty_groups_and_missing_global_use_floor() {
    let ex = exchange(KEY, 1000);
    check(
        &ex,
        Direct(KEY, &detail(2, false)),
        Limit,
        &[Lookup(KEY), Predicate(KEY), GlobalProbe(KEY)],
    );
}

#[test]
fn global_division_rounds_down_at_step_boundary() {
    for (scaled, result) in [(STEP - 1, Limit), (STEP, Allow)] {
        let mut ex = exchange(KEY, 1000);
        ex.global(KEY, scaled, u64::MAX);
        check(
            &ex,
            Direct(KEY, &detail(2, false)),
            result,
            &[Lookup(KEY), Predicate(KEY), GlobalProbe(KEY)],
        );
    }
}

#[test]
fn add_before_division_and_ignore_unrelated_rows() {
    let mut ex = exchange(KEY, 1000);
    ex.group(KEY, STEP - 3, 1);
    ex.group(SPECIAL, u64::MAX, u64::MAX);
    ex.group(KEY, 1, 1);
    ex.global(SPECIAL, u64::MAX, u64::MAX);
    ex.global(KEY, 2, 1);
    let calls = [
        Lookup(KEY),
        Predicate(KEY),
        GroupProbe(KEY),
        GroupProbe(KEY),
        GroupProbe(KEY),
        GlobalProbe(KEY),
    ];
    let a = account(KEY, false, false);
    check(&ex, Indirect(&a), Allow, &calls);
    ex.records[0].record.value = 1001;
    check(&ex, Indirect(&a), Limit, &calls);
}

#[test]
fn group_only_volume_caps_limit_at_five_thousand() {
    for (value, result) in [(4999, Allow), (5000, Limit)] {
        let mut ex = exchange(KEY, value);
        ex.group(KEY, 8000 * STEP, 0);
        check(
            &ex,
            Direct(KEY, &detail(2, false)),
            result,
            &[
                Lookup(KEY),
                Predicate(KEY),
                GroupProbe(KEY),
                GlobalProbe(KEY),
            ],
        );
    }
}

#[test]
fn exact_max_is_not_an_overflow() {
    let mut ex = exchange(KEY, 4999);
    ex.group(KEY, u64::MAX - 1, u64::MAX - 1);
    ex.global(KEY, 1, 1);
    check(
        &ex,
        Direct(KEY, &detail(2, false)),
        Allow,
        &[
            Lookup(KEY),
            Predicate(KEY),
            GroupProbe(KEY),
            GlobalProbe(KEY),
        ],
    );
}

#[test]
fn group_saturation_is_preserved_for_both_global_additions() {
    let mut ex = exchange(KEY, 4999);
    ex.group(KEY, u64::MAX, u64::MAX);
    ex.group(KEY, 1, 1);
    ex.global(KEY, 1, 1);
    check(
        &ex,
        Direct(KEY, &detail(2, false)),
        Allow,
        &[
            Lookup(KEY),
            Predicate(KEY),
            GroupProbe(KEY),
            GroupProbe(KEY),
            Overflow(GROUP_SITE),
            Overflow(GROUP_SITE),
            GlobalProbe(KEY),
            Overflow(SCALED_SITE),
            Overflow(RAW_SITE),
        ],
    );
}

#[test]
fn scaled_overflow_leaves_room_in_raw_total() {
    let mut ex = exchange(KEY, 4999);
    ex.group(KEY, u64::MAX, 1);
    ex.group(KEY, 1, 1);
    ex.global(KEY, 1, 1);
    check(
        &ex,
        Direct(KEY, &detail(2, false)),
        Allow,
        &[
            Lookup(KEY),
            Predicate(KEY),
            GroupProbe(KEY),
            GroupProbe(KEY),
            Overflow(GROUP_SITE),
            GlobalProbe(KEY),
            Overflow(SCALED_SITE),
        ],
    );
}

#[test]
fn raw_overflow_reports_without_increasing_limit() {
    let mut ex = exchange(KEY, 1000);
    ex.group(KEY, 0, u64::MAX);
    ex.group(KEY, 0, 1);
    ex.global(KEY, 0, 1);
    check(
        &ex,
        Direct(KEY, &detail(2, false)),
        Limit,
        &[
            Lookup(KEY),
            Predicate(KEY),
            GroupProbe(KEY),
            GroupProbe(KEY),
            Overflow(GROUP_SITE),
            GlobalProbe(KEY),
            Overflow(RAW_SITE),
        ],
    );
}
