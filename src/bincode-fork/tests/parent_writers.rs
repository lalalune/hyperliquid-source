#[path = "support/size.rs"]
mod size;

use bincode_fork::{
    de::{BlockParentWire, BlockSignature},
    enc::encode_to_vec_sized,
    *,
};

// Five compact fields, fixed digest and a vote with a raw recovery octet.
fn quorum(count: usize) -> Vec<u8> {
    let mut bytes = vec![1, 2, 3, 4, 250];
    bytes.extend([0xab; 32]);
    if count == 251 {
        bytes.extend([251, 251, 0]);
    } else {
        bytes.push(count as u8);
    }
    for i in 0..count {
        bytes.extend([i as u8; 20]);
        bytes.extend([0, 1, 2, 3, 4, 5, 6, 7, 255]);
    }
    bytes
}

#[test]
fn certificate_branches_and_vote_lengths() {
    for count in [0, 1, 2, 250, 251] {
        for branch in 0..3 {
            let mut data = vec![u8::from(branch != 0)];
            if branch != 0 {
                data.extend([251, 0, 1]);
            }
            data.extend(quorum(count));
            if branch != 0 {
                data.push(1);
                data.extend([42; 20]);
                data.extend([252, 0, 0, 1, 0, 8, 7, 6, 5, 4, 3, 2, 1, 254]);
                data.push(branch - 1);
                if branch == 2 {
                    data.extend(quorum(1));
                }
            }
            let (parent, n) = decode_from_slice::<BlockParentWire>(&data, standard()).unwrap();
            assert_eq!(n, data.len());
            assert_eq!(encode_size(&parent, standard()), Ok(n as u64));
            assert_eq!(encode_to_vec_sized(&parent, standard()).unwrap(), data);
            assert!(decode_from_slice::<BlockParentWire>(&data[..n - 1], standard()).is_err());
        }
    }
}

#[test]
fn signature_octet_is_never_a_marker() {
    for recovery in 0..=255 {
        let sig = BlockSignature {
            limbs: [0, 250, 251, 65535, 65536, 4294967295, 4294967296, u64::MAX],
            recovery,
        };
        let mut data = vec![
            0, 250, 251, 251, 0, 251, 255, 255, 252, 0, 0, 1, 0, 252, 255, 255, 255, 255, 253, 0,
            0, 0, 0, 1, 0, 0, 0, 253,
        ];
        data.extend([255; 8]);
        data.push(recovery);
        assert_eq!(encode_to_vec_sized(&sig, standard()).unwrap(), data);
        assert_eq!(decode_from_slice(&data, standard()), Ok((sig, data.len())));
    }
}

#[test]
fn fixed_hash_and_signer_charge_atomically() {
    let mut data = vec![0];
    data.extend(quorum(1));
    let (parent, _) = decode_from_slice::<BlockParentWire>(&data, standard()).unwrap();
    for room in 0..=68 {
        let mut w = SizeWriter::with_initial(u64::MAX - room);
        size::check(if room == 68 { "ok" } else { "overflow" }, || {
            parent.encode(&mut EncoderImpl::new(&mut w, standard()))
        });
        let used = match room {
            6..=37 => 6,
            39..=58 => 39,
            _ => room,
        };
        assert_eq!(w.bytes_written, u64::MAX - room + used);
    }
}
