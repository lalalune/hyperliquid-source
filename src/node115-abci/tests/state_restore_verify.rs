use std::cell::RefCell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::Rc;

use node115_abci::state::restore::{
    ABCI_STATE_TAG, CheckpointFormat, DecoderDiagnostics, DecoderError, DecoderInput,
    DecoderReturn, NestedStorage, POST_RESTORE_MARKER, RestoreFields, RestoreRequest,
    RestoreRuntime, restore_verified_state,
};

#[derive(Clone, Debug, Default)]
struct Trace {
    events: Rc<RefCell<Vec<String>>>,
}

impl Trace {
    fn push(&self, s: impl Into<String>) {
        self.events.borrow_mut().push(s.into());
    }
    fn snapshot(&self) -> Vec<String> {
        self.events.borrow().clone()
    }
}

struct TrackedFound {
    label: String,
    trace: Trace,
}

impl Drop for TrackedFound {
    fn drop(&mut self) {
        self.trace.push(format!("drop:found:{}", self.label));
    }
}

struct TrackedCtx {
    trace: Trace,
}

impl Drop for TrackedCtx {
    fn drop(&mut self) {
        self.trace.push("drop:ctx");
    }
}

struct TrackedState {
    fields: RestoreFields,
    mutate_field_30_in_c_staking: Option<u64>,
    panic_in_reset: bool,
    trace: Trace,
}

impl Drop for TrackedState {
    fn drop(&mut self) {
        self.trace.push("drop:state");
    }
}

thread_local! {
    static TEST_CFG: RefCell<TestConfig> = RefCell::new(TestConfig::default());
}

#[derive(Default)]
struct TestConfig {
    trace: Trace,
    found: Option<String>,
    fail_resolve: bool,
    invalid_path: bool,
    fail_load: bool,
    panic_in_decode: bool,
    state_height: u64,
    state_field_18: u64,
    state_field_30: u64,
    mutate_field_30_in_c_staking: Option<u64>,
    panic_in_reset: bool,
}

struct MockRuntime;

impl DecoderDiagnostics for MockRuntime {
    type Error = &'static str;
    fn detail(error: &DecoderError) -> String {
        assert_eq!(*error, DecoderError::Rmp([8, 11, 22, 33]));
        error.checkpoint_detail(|_| unreachable!()).unwrap()
    }
    fn wrap(message: String) -> Self::Error {
        assert_eq!(
            message,
            "rmp_from_slice: resolved/abci_state: depth limit exceeded"
        );
        "loader_err"
    }
    fn other_header(_: u64) -> [u64; 3] {
        unreachable!()
    }
    fn drop_nested(_: &DecoderError) {
        unreachable!()
    }
    fn release(_: u64, _: u64) {
        unreachable!()
    }
}

impl RestoreRuntime for MockRuntime {
    type Found = TrackedFound;
    type LoadContext = TrackedCtx;
    type State = TrackedState;
    type Decoded = u64;

    fn ensure_config_initialized() {
        TEST_CFG.with(|c| c.borrow().trace.push("config:init"));
    }

    fn find_checkpoint(dir: &String, height: u64) -> Option<Self::Found> {
        TEST_CFG.with(|c| {
            let c = c.borrow();
            c.trace.push(format!("find:{dir}:{height}"));
            c.found.as_ref().map(|label| TrackedFound {
                label: label.clone(),
                trace: c.trace.clone(),
            })
        })
    }

    fn resolve_state_tag(tag: &&str) -> String {
        TEST_CFG.with(|c| {
            let c = c.borrow();
            c.trace.push(format!("resolve:{tag}"));
            if c.fail_resolve {
                panic!("resolve_failed");
            }
            format!("resolved/{tag}")
        })
    }

    fn validate_path(_: &str) -> Result<(), Self::Error> {
        TEST_CFG.with(|c| {
            if c.borrow().invalid_path {
                Err("invalid")
            } else {
                Ok(())
            }
        })
    }

    fn resolve_name(path: &str, leading_slash: bool) -> (u8, Vec<u8>) {
        assert_eq!(path, "resolved/abci_state");
        assert!(!leading_slash);
        (9, b"checkpoint.RmP".to_vec())
    }

    fn load_bytes(path: &str, format: CheckpointFormat) -> Result<Vec<u8>, Self::Error> {
        assert_eq!(path, "resolved/abci_state");
        assert_eq!(format, CheckpointFormat::Rmp);
        Ok(vec![0xff, 0, 7])
    }

    fn decode_checkpoint(input: DecoderInput<'_>) -> DecoderReturn {
        TEST_CFG.with(|c| {
            let c = c.borrow();
            assert_eq!(
                input,
                DecoderInput::Rmp {
                    span_00: &[0xff, 0, 7],
                    span_10: &[0xff, 0, 7],
                    byte_20: 1,
                    word_22: 32,
                    byte_24: 0,
                    argument: 0,
                }
            );
            c.trace.push("decode:rmp");
            assert!(!c.panic_in_decode, "decode_panic");
            if c.fail_load {
                return DecoderReturn::Rmp([8, 11, 22, 33]);
            }
            DecoderReturn::Rmp([0xf009, c.state_height, 22, 33])
        })
    }

    fn take_decoded(handle: u64) -> Box<Self::Decoded> {
        Box::new(handle)
    }

    fn materialize(height: u64, found: Self::Found, ctx: Self::LoadContext) -> Self::State {
        TEST_CFG.with(|c| {
            let c = c.borrow();
            c.trace
                .push(format!("materialize:{}:{height}", found.label));
            drop(ctx);
            drop(found);
            TrackedState {
                fields: RestoreFields {
                    counter_18: c.state_field_18,
                    persisted_height_28: height,
                    current_30: c.state_field_30,
                    scheduled_freeze_10e8: 999,
                    lhvt_seal_3e28: 0x0101,
                    advt_seal_3ee0: 0x0101,
                    ..Default::default()
                },
                mutate_field_30_in_c_staking: c.mutate_field_30_in_c_staking,
                panic_in_reset: c.panic_in_reset,
                trace: c.trace.clone(),
            }
        })
    }

    fn fields(state: &mut Self::State) -> &mut RestoreFields {
        &mut state.fields
    }

    fn prepare_staking(state: &mut Self::State, value: u64) {
        assert_eq!(state.fields.staking_df0, value);
        assert_eq!(state.fields.saved_20, value);
        assert_eq!(state.fields.scheduled_freeze_10e8, 0);
        state.trace.push(format!("c_staking1:{value}"));
        if let Some(updated) = state.mutate_field_30_in_c_staking {
            state.fields.current_30 = updated;
        }
    }

    fn finish_staking(state: &mut Self::State) {
        state.trace.push("c_staking2");
        if state.panic_in_reset {
            panic!("reset_panic");
        }
    }

    fn reset_ed8(state: &mut Self::State, value: u64) {
        assert_eq!(state.fields.subsystem_ef8, value);
        state.trace.push(format!("sub_ed8:{value}"));
    }

    fn reset_40c0(state: &mut Self::State) {
        assert_eq!(state.fields.lhvt_seal_3e28, 0x0101);
        assert_eq!(state.fields.advt_seal_3ee0, 0x0101);
        assert_eq!(state.fields.marker_39b0, 0);
        state.trace.push("sub_40c0");
    }
}

#[test]
fn restore_success_applies_exact_resets_and_saturates_counter() {
    let trace = Trace::default();
    TEST_CFG.with(|c| {
        *c.borrow_mut() = TestConfig {
            trace: trace.clone(),
            found: Some("cp-42".to_string()),
            state_height: 42,
            state_field_18: u64::MAX,
            state_field_30: 1000,
            mutate_field_30_in_c_staking: Some(2000),
            ..Default::default()
        };
    });

    let state = restore_verified_state::<MockRuntime>(
        RestoreRequest {
            dir: "/data/cp".to_string(),
            height: 42,
        },
        TrackedCtx {
            trace: trace.clone(),
        },
    );

    assert_eq!(state.fields.height_10, 42);
    assert_eq!(state.fields.counter_18, u64::MAX);
    assert_eq!(state.fields.saved_20, 1000);
    assert_eq!(state.fields.staking_df0, 1000);
    assert_eq!(state.fields.subsystem_ef8, 2000);
    assert_eq!(state.fields.scheduled_freeze_10e8, 0);
    assert_eq!(state.fields.lhvt_seal_3e28, 0);
    assert_eq!(state.fields.advt_seal_3ee0, 0);
    assert_eq!(state.fields.marker_39b0, POST_RESTORE_MARKER);
    assert_eq!(
        trace.snapshot(),
        vec![
            "config:init",
            "find:/data/cp:42",
            &format!("resolve:{ABCI_STATE_TAG}"),
            "decode:rmp",
            "materialize:cp-42:42",
            "drop:ctx",
            "drop:found:cp-42",
            "c_staking1:1000",
            "c_staking2",
            "sub_ed8:2000",
            "sub_40c0",
        ]
    );
}

#[test]
fn missing_checkpoint_panics_and_drops_ctx() {
    let trace = Trace::default();
    TEST_CFG.with(|c| {
        *c.borrow_mut() = TestConfig {
            trace: trace.clone(),
            found: None,
            ..Default::default()
        };
    });

    let err = catch_unwind(AssertUnwindSafe(|| {
        restore_verified_state::<MockRuntime>(
            RestoreRequest {
                dir: "/missing".to_string(),
                height: 7,
            },
            TrackedCtx {
                trace: trace.clone(),
            },
        )
    }));
    assert!(err.is_err());
    assert_eq!(
        trace.snapshot(),
        vec!["config:init", "find:/missing:7", "drop:ctx"]
    );
}

#[test]
fn resolve_panic_drops_found_then_ctx() {
    let trace = Trace::default();
    TEST_CFG.with(|c| {
        *c.borrow_mut() = TestConfig {
            trace: trace.clone(),
            found: Some("cp-7".to_string()),
            fail_resolve: true,
            ..Default::default()
        };
    });

    let err = catch_unwind(AssertUnwindSafe(|| {
        restore_verified_state::<MockRuntime>(
            RestoreRequest {
                dir: "/data".to_string(),
                height: 7,
            },
            TrackedCtx {
                trace: trace.clone(),
            },
        )
    }));
    assert!(err.is_err());
    assert_eq!(
        trace.snapshot(),
        vec![
            "config:init",
            "find:/data:7",
            "resolve:abci_state",
            "drop:found:cp-7",
            "drop:ctx",
        ]
    );
}

#[test]
fn loader_err_and_height_mismatch_and_reset_panic_clean_up_state() {
    for (fail_load, state_height, panic_in_reset, expect_state_drop) in [
        (true, 10, false, false),
        (false, 99, false, true),
        (false, 10, true, true),
    ] {
        let trace = Trace::default();
        TEST_CFG.with(|c| {
            *c.borrow_mut() = TestConfig {
                trace: trace.clone(),
                found: Some("cp-10".to_string()),
                fail_load,
                state_height,
                panic_in_reset,
                ..Default::default()
            };
        });
        let err = catch_unwind(AssertUnwindSafe(|| {
            restore_verified_state::<MockRuntime>(
                RestoreRequest {
                    dir: "/data".to_string(),
                    height: 10,
                },
                TrackedCtx {
                    trace: trace.clone(),
                },
            )
        }));
        assert!(err.is_err());
        assert_eq!(
            trace.snapshot().iter().any(|e| e == "c_staking2"),
            panic_in_reset
        );
        assert!(!trace.snapshot().iter().any(|e| e.starts_with("sub_")));
        assert_eq!(
            trace.snapshot().iter().any(|e| e == "drop:state"),
            expect_state_drop
        );
    }
}

#[test]
fn restore_counter_boundaries() {
    for initial in [0, 1, i64::MAX as u64, u64::MAX - 1, u64::MAX] {
        let trace = Trace::default();
        TEST_CFG.with(|c| {
            *c.borrow_mut() = TestConfig {
                trace: trace.clone(),
                found: Some("boundary".into()),
                state_height: u64::MAX,
                state_field_18: initial,
                state_field_30: 17,
                mutate_field_30_in_c_staking: Some(23),
                ..Default::default()
            };
        });
        let state = restore_verified_state::<MockRuntime>(
            RestoreRequest {
                dir: "checkpoint".into(),
                height: u64::MAX,
            },
            TrackedCtx { trace },
        );
        let f = &state.fields;
        assert_eq!(f.counter_18, initial.checked_add(1).unwrap_or(u64::MAX));
        println!(
            "snapshot {initial} {:?}",
            [
                f.height_10,
                f.counter_18,
                f.saved_20,
                f.scheduled_freeze_10e8,
                f.staking_df0,
                f.subsystem_ef8,
                f.lhvt_seal_3e28.into(),
                f.advt_seal_3ee0.into(),
                f.marker_39b0.into()
            ]
        );
    }
}

#[test]
fn decode_failure_releases_context_before_checkpoint_without_materializing() {
    for panic_in_decode in [false, true] {
        let trace = Trace::default();
        TEST_CFG.with(|c| {
            *c.borrow_mut() = TestConfig {
                trace: trace.clone(),
                found: Some("cp-7".into()),
                fail_load: !panic_in_decode,
                panic_in_decode,
                ..Default::default()
            };
        });
        let err = catch_unwind(AssertUnwindSafe(|| {
            restore_verified_state::<MockRuntime>(
                RestoreRequest {
                    dir: "cp".into(),
                    height: 7,
                },
                TrackedCtx {
                    trace: trace.clone(),
                },
            )
        }))
        .err()
        .expect("decode must fail");
        let msg = err
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| err.downcast_ref::<&str>().copied())
            .unwrap();
        assert!(msg.contains(if panic_in_decode {
            "decode_panic"
        } else {
            "loader_err"
        }));
        let events = trace.snapshot();
        println!("decode panic={panic_in_decode} {events:?}");
        assert_eq!(
            events,
            [
                "config:init",
                "find:cp:7",
                "resolve:abci_state",
                "decode:rmp",
                "drop:ctx",
                "drop:found:cp-7"
            ]
        );
    }
}

#[test]
fn extension_uses_resolver_bytes_and_low_tag() {
    use CheckpointFormat::{Other, Rmp};
    for (tag, name, expected) in [
        (9, b".rmp".as_slice(), Other),
        (9, b"..", Other),
        (9, b"..Rmp", Rmp),
        (8, b"a.rmp", Other),
        (9, b"d/.RmP", Rmp),
        (9, b"a.rmp.", Other),
        (9, b"a.rmp\0", Other),
        (9, b"\xff.rMp", Rmp),
        (9, b"", Other),
    ] {
        assert_eq!(CheckpointFormat::from_resolution(tag, name), expected);
    }
}

#[test]
fn invalid_path_drops_both_inputs_before_decode() {
    let trace = Trace::default();
    TEST_CFG.with(|c| {
        *c.borrow_mut() = TestConfig {
            trace: trace.clone(),
            found: Some("bad".into()),
            invalid_path: true,
            ..Default::default()
        }
    });
    assert!(
        catch_unwind(AssertUnwindSafe(|| restore_verified_state::<MockRuntime>(
            RestoreRequest {
                dir: "/data".into(),
                height: 7
            },
            TrackedCtx {
                trace: trace.clone()
            }
        )))
        .is_err()
    );
    assert_eq!(
        trace.snapshot(),
        [
            "config:init",
            "find:/data:7",
            "resolve:abci_state",
            "drop:ctx",
            "drop:found:bad"
        ]
    );
}

#[test]
fn load_failure_bypasses_decoder_for_both_formats() {
    for format in [CheckpointFormat::Other, CheckpointFormat::Rmp] {
        let result: Result<(), _> =
            format.decode_loaded(Err("read"), |_| panic!("unexpected decode"));
        assert_eq!(result, Err("read"));
    }
}

#[test]
fn fallback_decoder_borrows_full_buffer_twice_even_when_empty() {
    for data in [vec![], vec![1, 0, 255]] {
        let ptr = data.as_ptr();
        let len = data.len();
        let result: Result<(), _> = CheckpointFormat::Other.decode_loaded(Ok(data), |input| {
            let DecoderInput::Other {
                span_00,
                words_10,
                span_20,
            } = input
            else {
                panic!()
            };
            assert!(std::ptr::eq(span_00, span_20));
            assert_eq!((span_00.as_ptr(), span_00.len()), (ptr, len));
            assert_eq!(words_10, [0, 0]);
            Err("decode")
        });
        assert_eq!(result, Err("decode"));
    }
}

#[test]
fn decoder_status_width_and_payload_forwarding() {
    for status in [0, 1, 9, 257, u64::MAX] {
        let result = DecoderReturn::Other {
            status,
            payload: 42,
        }
        .into_payload();
        assert_eq!(
            result,
            if status == 1 {
                Err(DecoderError::Other(42))
            } else {
                Ok(42)
            }
        );
    }
    let mut words = [u64::MAX, 0, 0xdead, 0xbeef];
    assert_eq!(
        DecoderReturn::Rmp(words).into_payload(),
        Err(DecoderError::Rmp(words))
    );
    words[0] = 0xff09;
    assert_eq!(DecoderReturn::Rmp(words).into_payload(), Ok(0));
}

#[test]
fn decoder_cleanup_survives_formatter_and_nested_drop_panics() {
    thread_local! { static RELEASES: RefCell<Vec<(u64,u64)>> = const { RefCell::new(Vec::new()) }; }
    struct Hooks;
    impl DecoderDiagnostics for Hooks {
        type Error = String;
        fn detail(error: &DecoderError) -> String {
            if *error != DecoderError::Other(1) {
                panic!("format");
            }
            "detail".into()
        }
        fn wrap(message: String) -> String {
            message
        }
        fn other_header(handle: u64) -> [u64; 3] {
            [handle, 77, 9]
        }
        fn release(handle: u64, size: u64) {
            RELEASES.with_borrow_mut(|events| events.push((handle, size)));
        }
        fn drop_nested(error: &DecoderError) {
            error.dispose_nested::<Self>();
        }
    }
    impl NestedStorage for Hooks {
        fn object(base: u64) -> [u64; 2] {
            assert_eq!(base, 76);
            [88, 42]
        }
        fn layout(table: u64) -> [u64; 3] {
            assert_eq!(table, 42);
            [11, 32, 32]
        }
        fn destroy(function: u64, data: u64) {
            assert_eq!((function, data), (11, 88));
            panic!("nested");
        }
        fn release_data(data: u64, size: u64, flags: u32) {
            assert_eq!(flags, 5);
            Self::release(data, size);
        }
    }
    for (error, reason, expected) in [
        (DecoderError::Rmp([5, 13, 99, 0]), "format", vec![(99, 13)]),
        (DecoderError::Other(0), "format", vec![(77, 9), (0, 40)]),
        (
            DecoderError::Other(1),
            "nested",
            vec![(88, 32), (76, 24), (1, 40)],
        ),
    ] {
        let panic = catch_unwind(|| error.convert::<Hooks>("cp")).unwrap_err();
        assert_eq!(panic.downcast_ref::<&str>(), Some(&reason));
        assert_eq!(RELEASES.take(), expected);
    }
}

#[test]
fn rmp_diagnostic_bounds_and_packed_fields() {
    let detail = |words| DecoderError::Rmp(words).rmp_detail(|_| unreachable!());
    for tag in 9..=255 {
        assert_eq!(detail([tag, 0, 0, 0]), None);
    }
    assert_eq!(DecoderError::Other(0).rmp_detail(|_| unreachable!()), None);
    assert_eq!(
        detail([0xffff_ffff_aabb_cc04, 0, 0, 0]).unwrap(),
        "array had incorrect length, expected 4294967295"
    );
    assert_eq!(
        detail([7, 19, 0x301, 0]).unwrap(),
        "string found to be invalid utf8: invalid utf-8 sequence of 3 bytes from index 19"
    );
    assert_eq!(
        detail([7, 19, 0x300, 0]).unwrap(),
        "string found to be invalid utf8: incomplete utf-8 byte sequence from index 19"
    );
}

#[test]
fn checkpoint_marker_uses_internal_tag_and_signed_payload() {
    let detail =
        |header| DecoderError::Rmp([header, 0, 0, 0]).checkpoint_detail(|_| unreachable!());
    for (header, expected) in [
        (0xff_e0_02, "FixNeg(-1)"),
        (0x80_e0_02, "FixNeg(-128)"),
        (0xff_00_02, "FixPos(255)"),
        (0xab_c1_02, "Reserved"),
        (0x09_90_02, "FixArray(9)"),
        (0x00_df_02, "Map32"),
    ] {
        assert_eq!(
            detail(header),
            Some(format!("wrong msgpack marker {expected}"))
        );
    }
    for invalid in [0x01, 0x8f, 0xbf, 0xe1, 0xff] {
        assert_eq!(detail((invalid << 8) | 2), None);
    }
}

#[test]
fn inline_io_kind_uses_high_dword_and_preserves_read_stage() {
    let detail =
        |stage, word| DecoderError::Rmp([stage, word, 0, 0]).checkpoint_detail(|_| unreachable!());
    assert_eq!(
        detail(1, (37 << 32) | 3).unwrap(),
        "IO error while reading data: unexpected end of file"
    );
    assert_eq!(
        detail(0, (41 << 32) | 0xffff_ffff).unwrap(),
        "IO error while reading marker: uncategorized error"
    );
    assert_eq!(detail(0, (42 << 32) | 3), None);
    assert_eq!(detail(1, u64::MAX), None);
}

#[test]
fn packed_os_error_uses_signed_code_and_bounded_c_message() {
    let error = DecoderError::Rmp([1, 0x8000_0000_ffff_fffe, 0, 0]);
    let detail = |status, bytes: &[u8]| {
        error.checkpoint_detail_with_os(
            |code, buf| {
                assert_eq!(code, i32::MIN);
                assert_eq!(buf, &[0; 128]);
                buf[..bytes.len()].copy_from_slice(bytes);
                status
            },
            |_| unreachable!(),
        )
    };
    assert_eq!(
        detail(22, b"x\xff\0ignored").unwrap(),
        "IO error while reading data: x� (os error -2147483648)"
    );
    assert_eq!(detail(-1, b"failure"), None);
    assert_eq!(detail(0, &[1; 128]), None);
    assert_eq!(
        DecoderError::Rmp([0, 3, 0, 0])
            .checkpoint_detail_with_os(|_, _| unreachable!(), |_| unreachable!())
            .unwrap(),
        "IO error while reading marker: entity not found"
    );
}

#[test]
fn checkpoint_borrowed_messages_respect_lengths_and_tags() {
    use node115_abci::state::restore::RmpArgument::{Io, Text};
    let header = [16u64.to_le_bytes(), 4u64.to_le_bytes()].concat();
    let lookup = |addr| match addr {
        8 => Some(header.as_slice()),
        16 => Some(&b"a\0\xc3\xa9\xff"[..]),
        _ => None,
    };
    assert_eq!(Io(8).borrowed_text(lookup), Some("a\0é"));
    for len in [3, 5, 6, u64::MAX] {
        assert_eq!(Text { handle: 16, len }.borrowed_text(lookup), None);
    }
    assert_eq!(Text { handle: 0, len: 0 }.borrowed_text(|_| unreachable!()), Some(""));
    for word in 9..12 {
        assert_eq!(Io(word).borrowed_text(|_| unreachable!()), None);
    }
    assert_eq!(Io(8).borrowed_text(|_| Some(&header[..15])), None);
    assert_eq!(Io(8).borrowed_text(|_| None), None);
}

#[test]
fn checkpoint_snapshot_dispatch_and_failure_boundaries() {
    let object = [16u64.to_le_bytes(), 24u64.to_le_bytes()].concat();
    let mut table = [0x55; 40];
    table[32..].copy_from_slice(&91u64.to_le_bytes());
    let lookup = |addr| match addr {
        8 => Some(object.as_slice()),
        16 => Some(&b"abcdefghijklmnopqrstuvwx!"[..]),
        24 => Some(table.as_slice()),
        _ => None,
    };
    let run = |words| {
        DecoderError::Rmp(words).checkpoint_detail_from_snapshot(
            lookup,
            |code, buf| {
                assert_eq!(code, -1);
                buf[0] = b'x';
                0
            },
            |function, receiver| {
                assert_eq!((function, receiver), (91, 16));
                Some("custom".into())
            },
        )
    };
    assert_eq!(
        run([0xff00, 9, 0, 0]).unwrap(),
        "IO error while reading marker: custom"
    );
    assert_eq!(
        run([1, 8, 0, 0]).unwrap(),
        "IO error while reading data: abcdefghijklmnopqrstuvwx"
    );
    assert_eq!(
        run([1, u64::MAX - 1, 0, 0]).unwrap(),
        "IO error while reading data: x (os error -1)"
    );
    assert_eq!(
        run([1, 3, 0, 0]).unwrap(),
        "IO error while reading data: entity not found"
    );
    assert_eq!(run([5, 9, 16, 2]).unwrap(), "uncategorized error: ab");
    assert_eq!(run([6, 9, 16, 2]).unwrap(), "ab");
    for words in [[1, 17, 0, 0], [0, 33, 0, 0], [6, 9, 16, 26], [9, 9, 0, 0]] {
        assert_eq!(run(words), None);
    }
    let error = DecoderError::Rmp([1, 9, 0, 0]);
    assert_eq!(
        error.checkpoint_detail_from_snapshot(lookup, |_, _| unreachable!(), |_, _| None),
        None
    );
    for (a, b) in [(15, 40), (16, 39)] {
        let short = |addr| match addr {
            8 => Some(&object[..a]),
            24 => Some(&table[..b]),
            _ => None,
        };
        assert_eq!(
            error.checkpoint_detail_from_snapshot(
                short,
                |_, _| unreachable!(),
                |_, _| unreachable!()
            ),
            None
        );
    }
}

#[test]
fn checkpoint_prefix_preserves_backing_and_routes_read_failures() {
    use node115_abci::state::restore::CheckpointPrefix::*;
    for (bytes, left, expected) in [
        (&[0xde, 0x12, 0x34, 42][..], 1, Ok(Map(0x1234))),
        (&[0x91, 42], 1, Ok(Array(1))),
        (&[0xc7], 1, Ok(Deferred)),
        (&[0xc1, 42], 1, Err(DecoderError::Rmp([0xc102, 0, 0, 0]))),
        (&[], 0, Err(DecoderError::Rmp([0, 0x64622f0, 0, 0]))),
        (&[0xdd, 1, 2, 3], 0, Err(DecoderError::Rmp([1, 0x64622f0, 0, 0]))),
    ] {
        CheckpointFormat::Rmp.decode_loaded(Ok::<_, ()>(bytes.to_vec()), |mut input| {
            assert_eq!(input.read_prefix(), expected);
            let DecoderInput::Rmp { span_00, span_10, .. } = input else { unreachable!() };
            assert_eq!(span_00, bytes);
            assert_eq!(span_10, &bytes[bytes.len() - left..]);
            Ok(())
        }).unwrap();
    }
}

#[test]
fn checkpoint_body_shortage_keeps_bytes_and_uses_inline_error() {
    use node115_abci::state::restore::CheckpointPrefix::*;
    for (bytes, expected, left) in [
        (&[0xc4, 2, 0xff, 0, 42][..], Ok(Binary(&[0xff, 0])), 1),
        (&[0xa1, 0xff, 42], Ok(Str(&[0xff])), 1),
        (&[0xda, 1], Err(DecoderError::Rmp([1, 0x64622f0, 0, 0])), 0),
        (
            &[0xda, 0, 2, 1],
            Err(DecoderError::Rmp([1, 0x25_0000_0003, 0, 0])),
            1,
        ),
    ] {
        CheckpointFormat::Rmp
            .decode_loaded(Ok::<_, ()>(bytes.to_vec()), |mut input| {
                let result = input.read_prefix();
                assert_eq!(result, expected);
                if let (Err(error), 1) = (result, left) {
                    assert_eq!(
                        error.checkpoint_detail(|_| unreachable!()).as_deref(),
                        Some("IO error while reading data: unexpected end of file")
                    );
                }
                let DecoderInput::Rmp { span_10, .. } = input else {
                    unreachable!()
                };
                assert_eq!(span_10, &bytes[bytes.len() - left..]);
                Ok(())
            })
            .unwrap();
    }
}

#[test]
fn scalar_reads_keep_visitor_width_and_drain_short_fields() {
    use node115_abci::state::restore::{CheckpointPrefix::Scalar, CheckpointScalar::*};
    let bytes = vec![
        0xc0, 0xc3, 127, 0xe0, 0xd1, 0x80, 0, 0xca, 0xff, 0xc0, 0, 1, 0xcf, 1, 2,
    ];
    CheckpointFormat::Rmp
        .decode_loaded(Ok::<_, ()>(bytes), |mut input| {
            for value in [
                Null, Bool(true), U8(127), I8(-32), I16(i16::MIN), F32Bits(0xffc00001),
            ] {
                assert_eq!(input.read_prefix(), Ok(Scalar(value)));
            }
            for stage in [1, 0] {
                assert_eq!(
                    input.read_prefix(),
                    Err(DecoderError::Rmp([stage, 0x64622f0, 0, 0]))
                );
            }
            Ok(())
        })
        .unwrap();
}

#[test]
fn state_string_rejection_owns_only_valid_text_diagnostics() {
    use node115_abci::state::restore::CheckpointPrefix::{Binary, Str};
    let mut stored = String::new();
    let error = Str(b"x\"\n").string_rejection(|s| {
        stored = s;
        42
    }).unwrap();
    assert_eq!(stored, r#"invalid type: string "x\"\n", expected struct AbciStateDe"#);
    assert_eq!(
        error,
        DecoderError::Rmp([6, stored.capacity() as u64, 42, stored.len() as u64])
    );
    assert_eq!(Binary(b"x").string_rejection(|_| panic!()), None);
    for (bytes, reason, detail) in [
        (&b"x\xf0\x90"[..], 0, "incomplete utf-8 byte sequence from index 1"),
        (&b"x\xf0\x90\x80!"[..], 769, "invalid utf-8 sequence of 3 bytes from index 1"),
    ] {
        let error = Str(bytes).string_rejection(|_| panic!()).unwrap();
        assert_eq!(error, DecoderError::Rmp([7, 1, reason, 0]));
        assert_eq!(
            error.checkpoint_detail(|_| panic!()),
            Some(format!("string found to be invalid utf8: {detail}"))
        );
    }
}

#[test]
fn binary_checkpoint_rejects_at_first_field_or_missing_element() {
    use node115_abci::state::restore::CheckpointPrefix::{Binary, Str};
    for (body, expected) in [
        (&[][..], "invalid length 0, expected struct AbciStateDe with 1 element"),
        (&[255, 0x80], "invalid type: integer `255`, expected struct Exchange"),
    ] {
        let mut text = String::new();
        let error = Binary(body).binary_rejection(|s| {
            text = s;
            17
        });
        assert_eq!(text, expected);
        assert_eq!(
            error,
            Some(DecoderError::Rmp([6, text.capacity() as u64, 17, text.len() as u64]))
        );
    }
    assert_eq!(Str(b"").binary_rejection(|_| panic!()), None);
}

#[test]
fn root_depth_precedes_empty_container_errors() {
    for (marker, expected) in [
        (0x80, "missing field `exchange`"),
        (0x90, "invalid length 0, expected struct AbciStateDe with 1 element"),
    ] {
        for depth in [1, 2, 32] {
            let bytes = [marker, 0xc0];
            let mut input = DecoderInput::Rmp {
                span_00: &bytes,
                span_10: &bytes,
                byte_20: 1,
                word_22: depth,
                byte_24: 0,
                argument: 0,
            };
            let error = input.read_root_prefix(|text| {
                assert_ne!(depth, 1);
                assert_eq!(text, expected);
                42
            }).unwrap_err();
            if depth == 1 {
                assert_eq!(error, DecoderError::Rmp([8, 0, 0, 0]));
            } else {
                assert!(matches!(error, DecoderError::Rmp([6, _, 42, _])));
            }
            let DecoderInput::Rmp { span_10, word_22, .. } = input else { unreachable!() };
            assert_eq!(span_10, &[0xc0]);
            assert_eq!(word_22, depth - 1);
        }
    }
}

#[test]
fn root_keys_preserve_the_value_and_defer_container_keys() {
    use node115_abci::state::restore::{CheckpointPrefix, RootKey};
    let bytes = b"\x83\xa8exchang\xff\x00\xc4\x08exchange\x01\x80\x03";
    CheckpointFormat::Rmp
        .decode_loaded(Ok::<_, ()>(bytes.to_vec()), |mut input| {
            assert_eq!(
                input.read_root_prefix(|_| panic!()),
                Ok(CheckpointPrefix::Map(3))
            );
            assert_eq!(input.read_root_key(), Ok(RootKey::Unknown));
            input.read_prefix().unwrap();
            assert_eq!(input.read_root_key(), Ok(RootKey::Exchange));
            input.read_prefix().unwrap();
            assert_eq!(input.read_root_key(), Ok(RootKey::Deferred));
            assert!(matches!(
                input,
                DecoderInput::Rmp {
                    span_10: [0x80, 3],
                    word_22: 31,
                    ..
                }
            ));
            Ok(())
        })
        .unwrap();
}

#[test]
fn seek_exchange_preserves_dispatch_position_and_scalar_eof() {
    use node115_abci::state::restore::RootDispatch::*;
    for (bytes, expected, tail) in [
        (
            &b"\x83\xa1x\xa1\xff\xa8exchange\x90"[..],
            Ok(MapExchange { remaining: 1 }),
            &[0x90][..],
        ),
        (
            b"\x81\xa1x\xcd\x01",
            Err(DecoderError::Rmp([1, 0x63f8470, 0, 0])),
            &[],
        ),
        (
            b"\x81\xa1x\xda\x01",
            Err(DecoderError::Rmp([1, 0x64622f0, 0, 0])),
            &[],
        ),
        (
            b"\x82\xa1x\xc7\x00\xff\xa8exchange!",
            Ok(MapExchange { remaining: 0 }),
            b"!",
        ),
        (
            b"\x81\xa1x\xd5\xff!",
            Err(DecoderError::Rmp([1, 0x25_0000_0003, 0, 0])),
            b"!",
        ),
        (
            b"\x82\xa1x\x92\x81\x90\x01\x80\xa8exchange!",
            Ok(MapExchange { remaining: 0 }),
            b"!",
        ),
        (b"\x81\xca", Ok(DeferredKey { pairs: 1 }), &[0xca]),
        (b"\x81\xc1!", Err(DecoderError::Rmp([0xc102, 0, 0, 0])), b"!"),
        (b"\x81\x00!", Ok(MapExchange { remaining: 0 }), b"!"),
        (
            b"\x83\x01\xc0\xcd\x00\x00!",
            Ok(MapExchange { remaining: 1 }),
            b"!",
        ),
        (
            b"\x81\xcf\x01",
            Err(DecoderError::Rmp([1, 0x64622f0, 0, 0])),
            &[],
        ),
    ] {
        CheckpointFormat::Rmp
            .decode_loaded(Ok::<_, ()>(bytes.to_vec()), |mut input| {
                assert_eq!(input.seek_exchange(|_| panic!()), expected);
                let DecoderInput::Rmp {
                    span_10, word_22, ..
                } = input
                else {
                    unreachable!()
                };
                assert_eq!((span_10, word_22), (tail, 31));
                Ok(())
            })
            .unwrap();
    }
}

#[test]
fn ignored_child_failure_keeps_only_open_depth_charges() {
    for (value, depth, error, tail) in [
        (
            &b"\x92\x90\x81\x01\xcd!"[..],
            29,
            [1, 0x63f8470, 0, 0],
            &b""[..],
        ),
        (b"\x91\x81\xd5\xff!", 29, [1, 0x25_0000_0003, 0, 0], b"!"),
        (b"\xdf\x80\x00\x00\x00", 30, [0, 0x64622f0, 0, 0], b""),
    ] {
        let bytes = [b"\x81\xa1x".as_slice(), value].concat();
        CheckpointFormat::Rmp
            .decode_loaded(Ok::<_, ()>(bytes), |mut input| {
                assert_eq!(
                    input.seek_exchange(|_| panic!()),
                    Err(DecoderError::Rmp(error))
                );
                let DecoderInput::Rmp {
                    span_10, word_22, ..
                } = input
                else {
                    unreachable!()
                };
                assert_eq!((span_10, word_22), (tail, depth));
                Ok(())
            })
            .unwrap();
    }
}

#[test]
fn container_keys_fail_before_children_and_keep_the_depth_charge() {
    for (key, kind) in [(&[0x81][..], "map"), (&[0xdc, 0, 1][..], "sequence")] {
        for depth in [2, 3] {
            let bytes = [&[0x82, 1, 0xc0][..], key, &[0xc1]].concat();
            CheckpointFormat::Rmp
                .decode_loaded(Ok::<_, ()>(bytes), |mut input| {
                    let DecoderInput::Rmp { word_22, .. } = &mut input else {
                        unreachable!()
                    };
                    *word_22 = depth;
                    let mut message = None;
                    let error = input
                        .seek_exchange(|text| {
                            message = Some(text);
                            41
                        })
                        .unwrap_err();
                    if depth == 2 {
                        assert_eq!(error, DecoderError::Rmp([8, 0, 0, 0]));
                        assert!(message.is_none());
                    } else {
                        assert!(matches!(error, DecoderError::Rmp([6, _, 41, _])));
                        assert_eq!(
                            message.unwrap(),
                            format!("invalid type: {kind}, expected field identifier")
                        );
                    }
                    let DecoderInput::Rmp {
                        span_10, word_22, ..
                    } = input
                    else {
                        unreachable!()
                    };
                    assert_eq!((span_10, word_22), (&[0xc1][..], depth - 2));
                    Ok(())
                })
                .unwrap();
        }
    }
}

#[test]
fn signed_keys_reject_zero_and_preserve_negative_values() {
    for (key, value) in [
        (&[0xd0, 0][..], 0),
        (&[0xe0][..], -32),
        (&[0xd1, 0xff, 0x7f][..], -129),
        (&[0xd3, 128, 0, 0, 0, 0, 0, 0, 0][..], i64::MIN),
    ] {
        let bytes = [&[0x81][..], key, &[0xc1]].concat();
        CheckpointFormat::Rmp
            .decode_loaded(Ok::<_, ()>(bytes), |mut input| {
                let err = input.seek_exchange(|message| {
                    assert_eq!(
                        message,
                        format!("invalid type: integer `{value}`, expected field identifier")
                    );
                    42
                });
                assert!(matches!(err, Err(DecoderError::Rmp([6, _, 42, _]))));
                assert!(matches!(
                    input,
                    DecoderInput::Rmp {
                        span_10: [0xc1],
                        word_22: 31,
                        ..
                    }
                ));
                Ok(())
            })
            .unwrap();
    }
}

#[test]
fn unit_and_boolean_keys_stop_before_the_value() {
    for (marker, kind) in [
        (0xc0, "unit value"),
        (0xc2, "boolean `false`"),
        (0xc3, "boolean `true`"),
    ] {
        let bytes = vec![0x82, 1, 0xc0, marker, 0xc1];
        CheckpointFormat::Rmp
            .decode_loaded(Ok::<_, ()>(bytes), |mut input| {
                let err = input.seek_exchange(|message| {
                    assert_eq!(
                        message,
                        format!("invalid type: {kind}, expected field identifier")
                    );
                    27
                });
                assert!(matches!(err, Err(DecoderError::Rmp([6, _, 27, _]))));
                assert!(matches!(
                    input,
                    DecoderInput::Rmp {
                        span_10: [0xc1],
                        word_22: 31,
                        ..
                    }
                ));
                Ok(())
            })
            .unwrap();
    }
}
