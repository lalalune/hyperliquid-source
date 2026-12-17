use bincode_fork::{DecodeError, DecoderImpl, SliceReader, de::BlockHeaderWire, standard};
use node115_client_block_success::{Error, decode_payload_prefix_metered};
use node115_daycount_date::node115_date_from_ce_days;

fn main() {
    let mut counts = [0; 2];
    let mut invalid = 0;
    for sec in [
        i64::MIN,
        -10_000_000_000_000,
        -86401,
        -86400,
        -61,
        -60,
        -2,
        -1,
        0,
        58,
        59,
        60,
        86399,
        86400,
        10_000_000_000_000,
        i64::MAX,
    ] {
        for nano in [
            0u32,
            999999999,
            1000000000,
            1999999999,
            2000000000,
            u32::MAX,
        ] {
            let mut data = vec![0; 10];
            data[0] = 1;
            data.extend([7; 20]);
            data.extend([251, 2, 0]);
            data.extend([8; 32]);
            data.extend([9; 32]);
            data.push(253);
            data.extend(((sec as u64) << 1 ^ ((sec >> 63) as u64)).to_le_bytes());
            data.push(252);
            data.extend(nano.to_le_bytes());
            data.extend([0; 39]);
            data.extend([0, 0, 99]);
            for cut in 10..=data.len() {
                for limit in [
                    73, 92, 93, 100, 101, 164, 165, 172, 173, 176, 177, 180, 181, 260, 261, 262,
                    269, 270, 500,
                ] {
                    let outer = decode_payload_prefix_metered(&data[..cut], Some(limit), 0);
                    let mut d = DecoderImpl::with_initial_bytes_read(
                        SliceReader::new(&data[10..cut]),
                        standard().with_limit_bytes(limit),
                        73,
                    );
                    let result = BlockHeaderWire::decode_with_calendar(&mut d, |day| {
                        node115_date_from_ce_days(day)
                    })
                    .and_then(|h| {
                        d.read_u8()?;
                        d.read_u64()?;
                        Ok(h)
                    });
                    assert_eq!(
                        outer.result.is_ok(),
                        result.is_ok(),
                        "sec={sec} nano={nano} cut={cut} limit={limit}"
                    );
                    counts[result.is_ok() as usize] += 1;
                    assert_eq!(outer.charged, d.bytes_read());
                    assert_eq!(outer.remaining, d.reader().remaining());
                    if let Err(Error::InvalidTimestamp {
                        seconds,
                        nanoseconds,
                    }) = &outer.result
                    {
                        assert_eq!((*seconds, *nanoseconds), (sec, nano));
                        assert_eq!(
                            result,
                            Err(DecodeError::OtherString(format!(
                                "invalid time secs={sec} nsecs={nano}"
                            )))
                        );
                        invalid += 1;
                    }
                    if let Ok(h) = result {
                        let clients = outer.result.unwrap();
                        let rhs = &clients[0].block.header;
                        assert_eq!(h.address, rhs.address);
                        assert_eq!(h.hashes, rhs.hashes);
                        assert_eq!(
                            (h.packed_date, h.second_of_day, h.nanoseconds),
                            (
                                rhs.timestamp.packed_date,
                                rhs.timestamp.second_of_day,
                                rhs.timestamp.nanoseconds
                            )
                        );
                    }
                }
            }
        }
    }
    assert!(counts[1] > 0 && invalid > 0);
    println!(
        "failures={} successes={} invalid_timestamp={invalid} total={}",
        counts[0],
        counts[1],
        counts.iter().sum::<usize>()
    );
}
