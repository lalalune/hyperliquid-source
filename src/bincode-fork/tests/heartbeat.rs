use bincode_fork::{
    de::heartbeat::{HeartbeatSnapshot as Snapshot, Row, ValidatorMap},
    standard, DecodeError, DecoderImpl, SliceReader,
};

fn address(n: u8) -> [u8; 20] {
    let mut key = [7; 20];
    key[19] = n;
    key
}

fn read(wire: &[u8], limit: u64) -> (Result<Option<Snapshot>, DecodeError>, usize, u64) {
    let mut d = DecoderImpl::new(SliceReader::new(wire), standard().with_limit_bytes(limit));
    let out = Snapshot::decode_optional(&mut d);
    (
        out,
        wire.len() - d.reader().remaining().len(),
        d.bytes_read(),
    )
}

fn row(wire: &mut Vec<u8>, key: u8, value: u8) {
    wire.extend(address(key));
    wire.push(value);
}

#[test]
fn nested_options_and_independent_maps() {
    assert_eq!(read(&[0, 5], 1), (Ok(None), 1, 1));
    let mut w = vec![1, 1, 3];
    row(&mut w, 2, 8);
    row(&mut w, 1, 2);
    row(&mut w, 2, 3);
    w.push(2);
    w.extend(address(4));
    w.extend(address(4));
    w.extend([1, 1]);
    w.extend(address(9));
    w.push(1);
    w.extend(address(1));
    w.extend([251, 255, 1]);
    for cut in 0..w.len() {
        let (result, pos, _) = read(&w[..cut], 512);
        assert!(
            matches!(result, Err(DecodeError::UnexpectedEnd { .. })),
            "{cut}"
        );
        assert!(pos <= cut);
    }
    let len = w.len();
    w.push(255);
    let (result, pos, _) = read(&w, 512);
    assert_eq!(pos, len);
    let h = result.unwrap().unwrap();
    let stakes = h.stakes.unwrap();
    assert_eq!(stakes.validators, [address(4)].into());
    assert_eq!(h.validators.unwrap(), [address(9)].into());
    assert_eq!(
        stakes.values,
        ValidatorMap::Small([Row(address(1), 2), Row(address(2), 3)].into())
    );
    assert_eq!(
        h.trailing,
        ValidatorMap::Small([Row(address(1), 511)].into())
    );
}

#[test]
fn option_diagnostics_and_limit_precedence() {
    for (wire, name) in [
        (&[3][..],"core::option::Option<node::consensus::heartbeat::HeartbeatSnapshot>"),
        (&[1, 2][..],"core::option::Option<node::consensus::validator_stakes::ValidatorStakes>"),
        (&[1, 0, 255][..],"core::option::Option<alloc::collections::btree::set::BTreeSet<node::consensus::validator::Validator>>"),
    ] {
        let n=wire.len();
        assert_eq!(read(wire,(n-1) as u64),(Err(DecodeError::LimitExceeded),n-1,n as u64));
        let (result,pos,charge)=read(wire,n as u64);
        assert_eq!((pos,charge),(n,n as u64));
        assert!(matches!(result,Err(DecodeError::UnexpectedVariant{type_name,found,..}) if type_name==name && found==wire[n-1] as u32));
    }
}

#[test]
fn reservations_precede_payload_reads() {
    // The tags cost one byte each. A count costs eight, even on a short varint.
    for (wire, charge) in [
        (&[1, 1, 1][..], 42),
        (&[1, 0, 1, 1][..], 31),
        (&[1, 0, 0, 1][..], 43),
    ] {
        assert_eq!(
            read(wire, charge - 1),
            (Err(DecodeError::LimitExceeded), wire.len(), charge)
        );
        let (result, pos, meter) = read(wire, charge);
        assert_eq!(result, Err(DecodeError::UnexpectedEnd { additional: 20 }));
        assert_eq!(
            (pos, meter),
            (wire.len(), if charge == 42 { 30 } else { 31 })
        );
    }
    let mut overflow = vec![1, 0, 0, 253];
    overflow.extend(u64::MAX.to_le_bytes());
    assert_eq!(
        read(&overflow, u64::MAX),
        (Err(DecodeError::LimitExceeded), 12, 11)
    );
}

#[test]
fn cutoff_uses_distinct_addresses() {
    for n in [0u8, 1, 20, 21, 64, 65] {
        let mut w = vec![1, 0, 0, n + u8::from(n != 0)];
        for i in (0..n).rev() {
            row(&mut w, i, i);
        }
        if n != 0 {
            row(&mut w, 0, 42);
        }
        let (result, pos, _) = read(&w, 4096);
        assert_eq!(pos, w.len());
        let h = result.unwrap().unwrap();
        assert!(h.stakes.is_none() && h.validators.is_none());
        match h.trailing {
            ValidatorMap::Small(rows) => {
                assert!(n <= 64);
                assert_eq!(rows.len(), n as usize);
                if n != 0 {
                    assert_eq!(rows[0], Row(address(0), 42));
                }
            }
            ValidatorMap::Large(tree) => {
                assert_eq!(n, 65);
                assert_eq!(tree[&address(0)], 42);
            }
        }
    }
}
