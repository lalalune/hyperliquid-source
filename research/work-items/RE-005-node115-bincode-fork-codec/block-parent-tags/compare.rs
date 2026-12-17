use bincode_fork::{Decode, DecoderImpl, SliceReader, de::BlockParentWire, standard};
use node115_client_block_success::decode_payload_prefix_metered;

fn main() {
    let mut counts = [0; 2];
    for tag in [0, 1, 2, 255] {
        for option in [0, 1, 2, 251] {
            let mut data = vec![0; 33];
            data[0] = 1;
            data.extend([251, tag, 0]);
            if tag == 1 {
                data.push(5);
            }
            data.extend([0; 38]);
            if tag == 1 {
                data.extend([0, option]);
                if option == 1 {
                    data.extend([0; 37]);
                    data.push(1);
                    data.extend([9; 20]);
                    data.extend([1, 2, 3, 4, 5, 6, 7, 8, 255]);
                }
            }
            let end = data.len();
            data.extend([0, 0, 99]);
            for cut in (33..=end + 2).chain([data.len()]) {
                for limit in 113..=500 {
                    let outer = decode_payload_prefix_metered(&data[..cut], Some(limit), 0);
                    let mut d = DecoderImpl::with_initial_bytes_read(
                        SliceReader::new(&data[33..cut]),
                        standard().with_limit_bytes(limit),
                        113,
                    );
                    let ok = BlockParentWire::decode(&mut d)
                        .and_then(|_| d.read_u8())
                        .and_then(|_| d.read_u64())
                        .is_ok();
                    assert_eq!(
                        outer.result.is_ok(),
                        ok,
                        "tag={tag} option={option} cut={cut} limit={limit}"
                    );
                    counts[ok as usize] += 1;
                    if ok {
                        assert_eq!(outer.remaining, &data[end + 2..cut]);
                        assert_eq!(d.reader().remaining(), outer.remaining);
                        assert_eq!(outer.charged, d.bytes_read());
                    } else {
                        assert_eq!(outer.charged, d.bytes_read());
                        assert_eq!(outer.remaining, d.reader().remaining());
                    }
                }
            }
        }
    }
    assert!(counts[1] > 0);
    println!(
        "failures={} successes={} total={}",
        counts[0],
        counts[1],
        counts.iter().sum::<usize>()
    );
}
