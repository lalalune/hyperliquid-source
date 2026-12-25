use node115_base::posix_recurrence::{LocalOffset, RecurringOffset, RuleDay, Transition};

fn recurring_est() -> RecurringOffset {
    let sunday = |month, week| Transition {
        day: RuleDay::MonthWeekday {
            month,
            week,
            weekday: 0,
        },
        seconds: 7_200,
    };
    RecurringOffset::new(-18_000, -14_400, sunday(3, 2), sunday(11, 1)).unwrap()
}

#[test]
fn utc_switches_at_the_absolutized_transition() {
    let zone = recurring_est();
    assert_eq!(zone.offset_at_utc(1_710_053_999), Some(-18_000));
    assert_eq!(zone.offset_at_utc(1_710_054_000), Some(-14_400));
}

#[test]
fn local_gap_and_fold_retain_exact_native_endpoints() {
    let zone = recurring_est();
    assert_eq!(
        zone.offset_at_local(1_710_036_000),
        Some(LocalOffset::Unique(-18_000))
    );
    assert_eq!(zone.offset_at_local(1_710_036_001), Some(LocalOffset::Gap));
    assert_eq!(
        zone.offset_at_local(1_710_039_600),
        Some(LocalOffset::Unique(-14_400))
    );
    for folded in [1_730_595_600, 1_730_599_200] {
        assert_eq!(
            zone.offset_at_local(folded),
            Some(LocalOffset::Fold {
                lower: -18_000,
                higher: -14_400
            })
        );
    }
    assert_eq!(
        zone.offset_at_local(1_730_599_201),
        Some(LocalOffset::Unique(-18_000))
    );
}

#[test]
fn a_signed_and_extended_julian_rule_spills_across_utc_years() {
    let start = Transition {
        day: RuleDay::JulianSkippingLeap(60),
        seconds: -7_200,
    };
    let end = Transition {
        day: RuleDay::JulianSkippingLeap(365),
        seconds: 93_600,
    };
    let zone = RecurringOffset::new(-18_000, -14_400, start, end).unwrap();
    assert_eq!(zone.offset_at_utc(1_704_088_799), Some(-14_400));
    assert_eq!(zone.offset_at_utc(1_704_088_800), Some(-18_000));
    assert_eq!(zone.offset_at_utc(i64::MAX), None);
    assert!(RecurringOffset::new(86_400, 0, start, end).is_none());
    let far = Transition {
        day: RuleDay::JulianZeroBased(365),
        seconds: -604_800,
    };
    assert!(RecurringOffset::new(0, 0, far, end).is_none());
}

#[test]
fn same_month_rules_follow_native_local_order_and_distinct_utc_order() {
    let march = |week| Transition {
        day: RuleDay::MonthWeekday {
            month: 3,
            week,
            weekday: 0,
        },
        seconds: 7_200,
    };
    let short = RecurringOffset::new(-18_000, -14_400, march(2), march(4)).unwrap();
    let wrapping = RecurringOffset::new(-18_000, -14_400, march(4), march(2)).unwrap();
    let january_first = 1_704_067_200;
    for rule in [short, wrapping] {
        assert_eq!(
            rule.offset_at_local(january_first),
            Some(LocalOffset::Unique(-14_400))
        );
    }
    assert_eq!(short.offset_at_utc(january_first), Some(-18_000));
    assert_eq!(wrapping.offset_at_utc(january_first), Some(-14_400));
}

#[test]
fn transition_fields_and_extension_limits() {
    assert_eq!(
        Transition::parse(b"J060", false),
        Some(Transition {
            day: RuleDay::JulianSkippingLeap(60),
            seconds: 7200
        })
    );
    assert_eq!(
        Transition::parse(b"365/24:59:59", false).unwrap().seconds,
        89999
    );
    assert_eq!(
        Transition::parse(b"M12.5.6/-167:59:59", true)
            .unwrap()
            .seconds,
        -604799
    );
    for text in [
        "J0", "366", "M13.1.1", "M3.0.0", "0/1:60", "1/168", "J1/1:", "65537", "1,2",
    ] {
        assert_eq!(Transition::parse(text.as_bytes(), true), None);
    }
    for text in ["0/+1", "0/-0", "0/25"] {
        assert_eq!(Transition::parse(text.as_bytes(), false), None);
        assert!(Transition::parse(text.as_bytes(), true).is_some());
    }
}

#[test]
fn parse_and_apply_posix_offset() {
    use node115_base::posix_recurrence::PosixOffset;
    let zone = PosixOffset::parse(b"EST5EDT,M3.2.0,M11.1.0", false).unwrap();
    assert_eq!(zone.offset_at_utc(1_710_053_999), Some(-18000));
    assert_eq!(zone.offset_at_utc(1_710_054_000), Some(-14400));
    assert_eq!(zone.offset_at_local(1_710_037_800), Some(LocalOffset::Gap));
    let fixed = PosixOffset::parse(b"<+0545>-5:45", false).unwrap();
    assert_eq!(fixed.offset_at_utc(i64::MIN), Some(20700));
    let wide = PosixOffset::parse(b"ABCDEFG-24:59:59DST,J60,J300", false).unwrap();
    assert_eq!(wide.offset_at_utc(15_000_000), Some(93599));
    for bad in [
        "AB0",
        "ABCDEFGH0",
        "<A_B>0",
        "ABC25",
        "ABC1DEF",
        "ABC1DEF,1",
        "ABC1DEF,1,2,3",
    ] {
        assert!(PosixOffset::parse(bad.as_bytes(), true).is_none());
    }
}

#[test]
fn tzif_footer_boundaries_and_rule_mode() {
    use node115_base::posix_recurrence::{FooterError::*, PosixOffset};
    let read = |bytes: &[u8]| PosixOffset::from_tzif_footer(bytes, false);
    for bytes in [b"\n".as_slice(), b"\n\r\x0c \t\n"] {
        assert!(read(bytes).unwrap().is_none());
    }
    for bytes in [
        b"".as_slice(),
        b"\nUTC0",
        b"UTC0\n",
        b"\n :UTC0\n",
        b"\nUTC0\0\n",
    ] {
        assert_eq!(read(bytes).unwrap_err(), Framing);
    }
    assert_eq!(read(b"\xff").unwrap_err(), Encoding);
    assert_eq!(read(b"\n\x0b\n").unwrap_err(), Rule);
    assert!(matches!(
        read(b"\n EST5\r\n"),
        Ok(Some(PosixOffset::Fixed(-18000)))
    ));
    let extended = b"\nEST5EDT,M3.2.0/-1,M11.1.0/26\n";
    assert_eq!(read(extended).unwrap_err(), Rule);
    assert!(
        PosixOffset::from_tzif_footer(extended, true)
            .unwrap()
            .is_some()
    );
}

#[test]
fn tzif_width_follows_position_and_syntax_follows_selected_version() {
    use node115_base::posix_recurrence::{FooterError, TzifBlock};
    let mut data = vec![0; 44];
    data[..4].copy_from_slice(b"TZif");
    data[39] = 1;
    data[43] = 4;
    data.extend(b"\0\0\0\0\0\0UTC\0");
    let narrow = TzifBlock::select(&data).unwrap();
    assert_eq!(narrow.time_width, 4);
    assert!(narrow.extra_rule().unwrap().is_none());
    data.push(10);
    assert!(TzifBlock::select(&data).is_none());
    data.pop();
    data[4] = b'2';
    let second = data.len();
    data.extend_from_within(..);
    for end in 0..data.len() {
        assert!(TzifBlock::select(&data[..end]).is_none());
    }
    let rule = |v: &[u8]| TzifBlock::select(v).unwrap().extra_rule();
    assert_eq!(rule(&data).unwrap_err(), FooterError::Framing);
    data.extend(b"\nEST5EDT,J60/-1,J300/26\n");
    assert_eq!(rule(&data).unwrap_err(), FooterError::Rule);
    data[second + 4] = b'3';
    let wide = TzifBlock::select(&data).unwrap();
    assert_eq!(wide.time_width, 8);
    assert_eq!(
        wide.extra_rule()
            .unwrap()
            .unwrap()
            .offset_at_utc(1704067200),
        Some(-18000)
    );
    data[second + 20..second + 24].fill(255);
    assert!(TzifBlock::select(&data).is_none());
}

#[test]
fn tzif_type_suffix_and_indicator_pairs() {
    use node115_base::posix_recurrence::{TzifBlock, TzifType};
    let mut data = vec![0; 44];
    data[..4].copy_from_slice(b"TZif");
    data[23] = 2;
    data[27] = 2;
    data[39] = 2;
    data[43] = 5;
    data.extend_from_slice(b"\xff\xff\xf1\xf0\x01\x01\0\0\0\0\0\x04xEST\0\x02\0\x01\x02");
    let read = || TzifBlock::select(&data).unwrap();
    let mut block = read();
    let rows = block.local_types().unwrap();
    assert_eq!(
        rows[0],
        TzifType {
            offset: -3600,
            daylight: true,
            name: Some(b"EST")
        }
    );
    assert_eq!(rows[1].name, None);
    block.universal = &[1, 1];
    assert!(block.local_types().is_none());
    block.standard = &[];
    assert!(block.local_types().is_none());
    block.universal = &[];
    block.names = b"xEST";
    assert!(block.local_types().is_none());
    block.names = b"xEST\0";
    block.types = &[128, 0, 0, 0, 0, 0];
    assert!(block.local_types().is_none());
    block.types = &[0, 0, 0, 0, 2, 1];
    assert!(block.local_types().is_none());
}

#[test]
fn tzif_explicit_utc_switches_inclusively_and_checks_unused_rows() {
    use node115_base::posix_recurrence::TzifBlock;
    let mut data = vec![0; 44];
    data[..4].copy_from_slice(b"TZif");
    data[35] = 2;
    data[39] = 2;
    data[43] = 1;
    data.extend((-1i32).to_be_bytes());
    data.extend(10i32.to_be_bytes());
    data.extend([1, 0]);
    data.extend([0; 6]);
    data.extend([0, 0, 14, 16, 1, 0, 0]);
    let mut block = TzifBlock::select(&data).unwrap();
    let table = block.explicit_table().unwrap();
    assert_eq!(
        [i64::MIN, -2, -1, 9, 10, i64::MAX].map(|q| table.at_utc(q).offset),
        [0, 0, 3600, 3600, 0, 0]
    );
    block.indices = &[1, 2];
    assert!(block.explicit_table().is_none());
    block.indices = &[1, 0];
    block.times = &[0; 8];
    assert!(block.explicit_table().is_none());
    block.times = &data[44..52];
    block.footer = Some(b"\nUTC0\n");
    assert!(block.explicit_table().is_none());
    block.footer = None;
    block.leaps = &[0; 8];
    assert!(block.explicit_table().is_none());
}

#[test]
fn tzif_adjusts_before_next_leap_and_checks_intermediate_overflow() {
    use node115_base::posix_recurrence::TzifBlock;
    let mut data = vec![0; 44];
    data[..4].copy_from_slice(b"TZif");
    data[31] = 2;
    data[35] = 1;
    data[39] = 2;
    data[43] = 1;
    data.extend(2419199i32.to_be_bytes());
    data.push(1);
    data.extend([0; 6]);
    data.extend([0, 0, 14, 16, 1, 0, 0]);
    for word in [0i32, 1, 2419199, 0] {
        data.extend(word.to_be_bytes());
    }
    let mut block = TzifBlock::select(&data).unwrap();
    let history = block.leap_history().unwrap();
    assert_eq!(history.at_unix(2419198).unwrap().offset, 0);
    assert_eq!(history.at_unix(2419199).unwrap().offset, 3600);
    assert!(history.at_unix(i64::MAX).is_none());
    block.times = &[];
    block.indices = &[];
    assert_eq!(
        block
            .leap_history()
            .unwrap()
            .at_unix(i64::MAX)
            .unwrap()
            .offset,
        0
    );
    block.leaps = &block.leaps[..15];
    assert!(block.leap_history().is_none());
}
