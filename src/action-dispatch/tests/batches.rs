//! RE-010. Owned inputs to the batch item loops on node #115.
use action_dispatch::{
    accounts::AccountState,
    action_wire::Address,
    aliases::{AliasTable, Overrides},
    batches::{CancelKind, Cancellation, Change, OrderKey},
    checks::{DexState, TradingState},
    selection::{
        tracks_cancel_time, ActionView, Admission, DispatchError, HandlerArgs, HandlerContext,
        HandlerResult,
    },
    set_referrer::Moment,
};
use l1_shared::nonce_set::EXPANDED_WINDOW_ADDRESSES as SETS;
use std::collections::{BTreeMap, BTreeSet};

const ORIGINAL: Address = [0x11; 20];
const EFFECTIVE: Address = [0x23; 20];

fn header(index: u64, count: u64) -> [u8; 33] {
    let mut bytes = [0; 33];
    bytes[..8].copy_from_slice(&(0x86 + index).to_le_bytes());
    bytes[24..32].copy_from_slice(&count.to_le_bytes());
    bytes[32] = 0xa5;
    bytes
}

fn handle<'a>(
    accounts: &mut AccountState,
    users: (Address, Address),
    now: Option<Moment>,
    bytes: &'a [u8],
    rows: &'a [u8],
) -> Result<HandlerArgs<'a>, DispatchError> {
    let (original, effective) = users;
    let mut state = TradingState::default();
    state.dexes.push(DexState {
        market_count: 2,
        ..Default::default()
    });
    state.users.insert(effective, None);
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(original, effective)])),
        aliases: AliasTable {
            rows: &[],
            controls: &[],
            buckets: &[],
            seeds: [0; 2],
        },
        selector: &Default::default(),
        restricted: &BTreeSet::from([original, effective]),
        state: &mut state,
        accounts,
    };
    let result = gate.handle(
        ActionView {
            rows,
            ..ActionView::inline(bytes)
        },
        original,
        &HandlerContext {
            now,
            ..Default::default()
        },
        |_, _| panic!("unexpected lookup"),
        |call| {
            assert_eq!((call.original, call.effective), users);
            assert_eq!(
                call.action.arguments().unwrap(),
                HandlerArgs::Borrowed(&bytes[8..])
            );
            call.arguments
        },
    )?;
    let HandlerResult::Forwarded(args) = result else {
        panic!("batch not forwarded")
    };
    Ok(args)
}

#[test]
fn cancel_copies_every_row_even_if_selection_deduplicates() {
    let mut accounts = AccountState::default();
    let id = 0xf000_0000_aabb_ccddu64;
    let mut row = [0xff; 16];
    row[..8].copy_from_slice(&id.to_le_bytes());
    row[8..12].copy_from_slice(&1u32.to_le_bytes());
    let mut input = row.repeat(3);
    input[16..24].fill(0);
    let HandlerArgs::Cancel { rows, kind, mode } = handle(
        &mut accounts,
        (ORIGINAL, EFFECTIVE),
        None,
        &header(3, 3),
        &input,
    )
    .unwrap() else {
        panic!()
    };
    input.fill(0);
    assert_eq!((kind as u8, mode), (2, 0xa5));
    assert_eq!(
        rows,
        [id, 0, id].map(|id| Cancellation {
            asset: 1,
            key: OrderKey::Id(id)
        })
    );
    assert_eq!(accounts.cancellation_count, 3);
    assert_eq!(accounts.last_tracked_cancel, None);
}

#[test]
fn client_bytes_and_counter_saturation() {
    let mut accounts = AccountState {
        cancellation_count: u64::MAX - 1,
        ..Default::default()
    };
    let client = std::array::from_fn(|i| (0xf0 - i) as u8);
    let mut row = [0; 20];
    row[..16].copy_from_slice(&client);
    let now = Moment::new(720_000, 421, 555);
    let expected = Cancellation {
        asset: 0,
        key: OrderKey::Client(client),
    };
    assert_eq!(
        handle(
            &mut accounts,
            (SETS[8], EFFECTIVE),
            now,
            &header(4, 2),
            &row.repeat(2)
        ),
        Ok(HandlerArgs::Cancel {
            rows: vec![expected; 2],
            kind: CancelKind::ByClient,
            mode: 0xa5
        })
    );
    assert_eq!(CancelKind::ByClient as u8, 3);
    assert_eq!(accounts.cancellation_count, u64::MAX);
    assert_eq!(accounts.last_tracked_cancel, now);
    assert_eq!(std::mem::size_of::<Cancellation>(), 32);
    assert_eq!(std::mem::offset_of!(Cancellation, key), 8);
}

#[test]
fn only_both_eight_member_sets_touch_time_including_empty_batches() {
    let before = Moment::new(720_000, 421, 555).unwrap();
    let now = Moment::new(720_000, 422, 556).unwrap();
    for (i, sender) in SETS.into_iter().enumerate() {
        assert_eq!(tracks_cancel_time(&sender), i < 16);
        for at in 0..20 {
            let mut changed = sender;
            changed[at] ^= 1;
            assert!(!tracks_cancel_time(&changed));
        }
        for index in [3, 4] {
            let mut accounts = AccountState {
                last_tracked_cancel: Some(before),
                ..Default::default()
            };
            handle(
                &mut accounts,
                (sender, EFFECTIVE),
                Some(now),
                &header(index, 0),
                &[],
            )
            .unwrap();
            assert_eq!(
                accounts.last_tracked_cancel,
                Some(if i < 16 { now } else { before })
            );
            handle(
                &mut accounts,
                (ORIGINAL, sender),
                None,
                &header(index, 0),
                &[],
            )
            .unwrap();
            assert_eq!(
                accounts.last_tracked_cancel,
                Some(if i < 16 { now } else { before })
            );
            assert_eq!(accounts.cancellation_count, 0);
        }
    }
}

#[test]
fn errors_before_the_item_loop_and_length_boundary() {
    use DispatchError::*;
    let mut accounts = AccountState::default();
    let users = (SETS[0], EFFECTIVE);
    for (index, stride) in [(3, 16), (4, 20)] {
        let row = vec![0; stride];
        assert_eq!(
            handle(
                &mut accounts,
                users,
                None,
                &header(index, 10_001)[..32],
                &[]
            ),
            Err(Rejected(0x158))
        );
        assert_eq!(
            handle(&mut accounts, users, None, &header(index, 1), &[]),
            Err(InvalidRows)
        );
        assert_eq!(
            handle(&mut accounts, users, None, &header(index, 1)[..32], &row),
            Err(Truncated)
        );
        assert_eq!(
            handle(&mut accounts, users, None, &header(index, 1), &row),
            Err(MissingTime)
        );
    }
    assert_eq!(accounts.cancellation_count, 0);
    assert_eq!(accounts.last_tracked_cancel, None);
    handle(
        &mut accounts,
        (ORIGINAL, EFFECTIVE),
        None,
        &header(3, 10_000),
        &vec![0; 160_000],
    )
    .unwrap();
    assert_eq!(accounts.cancellation_count, 10_000);
}

#[test]
fn batch_modify_copies_key_order_and_shared_mode_after_reduction() {
    let mut accounts = AccountState::default();
    let users = (ORIGINAL, EFFECTIVE);
    let mut row = [0xaa; 80];
    row[56..60].copy_from_slice(&1u32.to_le_bytes());
    row[78] = 0;
    assert_eq!(
        handle(&mut accounts, users, None, &header(2, 1), &row),
        Err(DispatchError::Rejected(0x120))
    );
    assert_eq!(
        handle(&mut accounts, users, None, &header(2, 10_001), &row),
        Err(DispatchError::Rejected(0x158))
    );
    row[78] = 1;
    let expected = Change {
        key: [0xaa; 24],
        order: row[24..].try_into().unwrap(),
    };
    assert_eq!(
        handle(&mut accounts, users, None, &header(2, 2), &row.repeat(2)),
        Ok(HandlerArgs::BatchModify {
            rows: vec![expected; 2],
            mode: 0xa5
        })
    );
    assert_eq!(accounts.cancellation_count, 0);
    assert_eq!(accounts.last_tracked_cancel, None);
}
