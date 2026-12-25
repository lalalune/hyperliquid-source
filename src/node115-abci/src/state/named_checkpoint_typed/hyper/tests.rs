use super::*;

macro_rules! sample {
    ($name:literal) => {
        include_bytes!(concat!(
            "../../../../../../research/work-items/RE-009-node115-abci-hyper-checkpoint/",
            $name,
            "-31.rmp"
        ))
    };
}

const POPULATED: &[u8] = sample!("populated");
const ALTERNATE: &[u8] = sample!("alternate");
const ENVELOPES: &[u8] = sample!("envelopes");
const GENESIS: &[u8] = sample!("genesis");

fn parse(bytes: &[u8]) -> Result<HyperEvm, GuardError> {
    let mut c = Cursor { bytes, at: 0 };
    let value = HyperEvm::read(&mut c, None)?;
    if c.at != bytes.len() {
        return Err(GuardError::Desync(bytes.len() - c.at));
    }
    Ok(value)
}

fn encode<T: Encode>(value: &T) -> Result<Vec<u8>, ()> {
    let mut out = Vec::new();
    value.encode(&mut Writer(&mut out))?;
    Ok(out)
}

fn round_trip(bytes: &[u8]) -> HyperEvm {
    let v = parse(bytes).unwrap();
    assert_eq!(encode(&v).unwrap(), bytes);
    v
}

fn edit(bytes: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let start = bytes
        .windows(from.len())
        .position(|part| part == from)
        .unwrap();
    [&bytes[..start], to, &bytes[start + from.len()..]].concat()
}

#[test]
fn fifteen_fields_and_two_contexts_rebuild_the_three_writers() {
    let v = round_trip(POPULATED);
    let heights: Vec<_> = v
        .state2
        .block_hashes
        .keys()
        .map(|n| (n.0[23], n.0[31]))
        .collect();
    assert_eq!(heights, [(0, 1), (1, 1)]);
    let latest = &v.latest_block2.0;
    assert!(latest.is_valid());
    assert_eq!(latest.header.header.slot_number, Some(Quantity(24)));
    assert_eq!(latest.header.header.extra_data.0, [1, 2]);
    assert_eq!(
        latest.body.withdrawals.as_ref().unwrap()[1].index,
        Quantity(2)
    );
    assert_eq!(v.small_block_context.mempool.len, 1);
    let rows = &v.small_block_context.mempool.address_to_txs[&Address([2; 20])];
    assert!(matches!(
        rows[0].1.transaction,
        Transaction::Legacy(Legacy {
            chain_id: None,
            to: None,
            ..
        })
    ));
    assert_eq!(
        v.small_block_context
            .latest_block
            .as_ref()
            .unwrap()
            .0
            .header
            .header
            .number,
        Quantity(5)
    );
    assert_eq!(v.small_block_context.bucket_guard.bucket_millis.get(), 2000);
    assert_eq!(v.big_block_context.bucket_guard.bucket_millis.get(), 60000);
    assert_eq!(v.big_block_context.latest_block, None);
    assert!(v.is_initialized && v.ul && !v.dt && !v.l1_transfers_enabled);
    assert_eq!(v.l1_to_evm_native_token_queue[1].user, Address([7; 20]));
    let send = v.l1_to_evm_erc20_queue[0]
        .send_to_evm_data
        .as_ref()
        .unwrap();
    assert_eq!(send.destination_chain_id, DestinationChainId(u32::MAX));
    assert_eq!(send.data.0, b"abc");
    assert_eq!(v.ft[0].send_to_evm_data, None);
    assert_eq!(v.disabled_core_writer_actions.first(), Some(&(Byte(3), 8)));
    assert_eq!(v.put[&User([3; 20])], Wei(7));
    assert_eq!(v.mrb, Some(9));
    assert_eq!(v.ub, Fixed([254; 32]));

    let alternate = round_trip(ALTERNATE);
    assert!(alternate.state2.block_hashes.is_empty());
    assert_eq!(alternate.latest_block2.0.header.header.slot_number, None);
    assert_eq!(alternate.latest_block2.0.body.withdrawals, None);
    assert!(alternate.ft.is_empty() && alternate.mrb.is_none());
    assert!(
        !alternate.is_initialized
            && !alternate.ul
            && alternate.dt
            && alternate.l1_transfers_enabled
    );
}

#[test]
fn five_envelopes_and_an_unprotected_legacy_create_match_the_transaction_root() {
    let mut value = round_trip(ENVELOPES);
    let txs = &mut value.latest_block2.0.body.transactions;
    assert_eq!(txs.len(), 6);
    assert!(matches!(
        txs[0].transaction,
        Transaction::Legacy(Legacy {
            chain_id: Some(Quantity(1)),
            ..
        })
    ));
    assert!(matches!(txs[1].transaction, Transaction::Eip2930(_)));
    assert!(matches!(txs[2].transaction, Transaction::Eip1559(_)));
    assert!(matches!(txs[3].transaction, Transaction::Eip4844(_)));
    let Transaction::Eip7702(t) = &txs[4].transaction else {
        panic!()
    };
    assert_eq!(t.authorization_list[0].y_parity, Byte(1));
    assert!(matches!(
        txs[5].transaction,
        Transaction::Legacy(Legacy {
            to: None,
            chain_id: None,
            ..
        })
    ));
    assert!(!txs[5].signature.y_parity);
    txs.swap(1, 2);
    assert!(encode(&value).is_err());
}

#[test]
fn genesis_uses_the_empty_root_and_checks_nested_blocks_too() {
    let mut v = round_trip(GENESIS);
    let zero = &v.latest_block2.0;
    assert_eq!(zero.header.header.number.0, 0);
    assert_eq!(
        zero.header.header.withdrawals_root,
        Some(zero.header.header.state_root)
    );
    assert_eq!(zero.body.withdrawals.as_ref().unwrap().len(), 1);
    let latest = &mut v.big_block_context.latest_block.as_mut().unwrap().0;
    assert_eq!(latest.body.withdrawals, Some(vec![]));
    latest.body.withdrawals = None;
    assert!(encode(&v).is_err());
}

#[test]
fn stale_seal_resealed_bad_roots_and_body_changes_are_refused() {
    let base = round_trip(POPULATED);
    let mut v = base.clone();
    v.latest_block2.0.header.hash.0[31] ^= 1;
    assert!(encode(&v).is_err());
    for change in [
        |h: &mut Header| h.ommers_hash.0[0] ^= 1,
        |h: &mut Header| h.state_root.0[0] ^= 1,
        |h: &mut Header| h.transactions_root.0[0] ^= 1,
        |h: &mut Header| h.withdrawals_root = None,
    ] {
        let mut v = base.clone();
        let seal = &mut v.latest_block2.0.header;
        change(&mut seal.header);
        seal.hash = seal.header.seal_hash();
        assert!(encode(&v).is_err());
        // Encode the inner wire record without the outer admission check.
        let bytes = encode(&v.latest_block2.0).unwrap();
        let bad = edit(POPULATED, &encode(&base.latest_block2.0).unwrap(), &bytes);
        assert!(parse(&bad).is_err());
    }
    let mut v = base.clone();
    v.latest_block2.0.body.withdrawals.as_mut().unwrap()[0]
        .amount
        .0 += 1;
    assert!(encode(&v).is_err());
    let v = edit(POPULATED, b"\xa4hash\xc4\x20", b"\xa4hash\xc4\x1f");
    assert!(parse(&v).is_err());
}

#[test]
fn strict_named_shape_and_canonical_integer_width() {
    for input in [
        vec![0xc3],
        edit(ALTERNATE, b"NoEvmDb", b"BadDb!!"),
        edit(ALTERNATE, b"Reth115", b"Reth114"),
        edit(ALTERNATE, b"\xa6state2", b"\xa6state3"),
        edit(ALTERNATE, b"ommers\x90", b"ommers\x91"),
        edit(ALTERNATE, b"parentHash\xc4\x20", b"parentHash\xc4\x1f"),
        edit(ENVELOPES, b"Eip2930", b"Eip2931"),
        edit(
            POPULATED,
            b"destination_chain_id\xce\xff\xff\xff\xff",
            b"destination_chain_id\xcf\x00\x00\x00\x01\x00\x00\x00\x00",
        ),
        edit(POPULATED, b"\xa3mrb\x09", b"\xa3mrb\xff"),
        [ALTERNATE, &[0xc0]].concat(),
    ] {
        assert!(parse(&input).is_err());
    }
    let wider = edit(POPULATED, b"\xa3mrb\x09", b"\xa3mrb\xcc\x09");
    let normalized = encode(&parse(&wider).unwrap()).unwrap();
    assert_ne!(normalized, wider);
    assert_eq!(normalized, POPULATED);
    for end in 0..ALTERNATE.len() {
        assert!(parse(&ALTERNATE[..end]).is_err(), "accepted prefix {end}");
    }
}

#[test]
fn typed_edits_rebuild_the_wire_without_retaining_input_bytes() {
    let mut v = round_trip(ALTERNATE);
    v.mrb = Some(u64::MAX);
    v.ul = true;
    v.l1_to_evm_native_token_queue.push(NativeTransfer {
        wei: Fixed([42; 32]),
        user: Address([0xab; 20]),
    });
    let new = encode(&v).unwrap();
    assert_ne!(new, ALTERNATE);
    assert_eq!(round_trip(&new), v);
}

#[test]
fn transaction_hashes_match_the_readers_eight_cache_entries() {
    let table = include_str!(
        "../../../../../../research/work-items/RE-009-node115-abci-hyper-checkpoint/cache.tsv"
    );
    let envelopes = parse(ENVELOPES).unwrap();
    let populated = parse(POPULATED).unwrap();
    let genesis = parse(GENESIS).unwrap();
    let key = Address([2; 20]);
    let pending = [
        &populated.small_block_context.mempool.address_to_txs[&key][0].1,
        &genesis.big_block_context.mempool.address_to_txs[&key][0].1,
    ];
    let mut expected = table.lines().skip(1);
    for tx in envelopes
        .latest_block2
        .0
        .body
        .transactions
        .iter()
        .chain(pending)
    {
        let line = expected.next().unwrap();
        let hex = line.rsplit_once('\t').unwrap().1;
        let bytes =
            std::array::from_fn(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap());
        assert_eq!(tx.transaction_hash(), Fixed(bytes));
    }
    assert_eq!(expected.next(), None);
}
