use bincode_fork::{
    enc::encode_to_vec_sized,
    wire_compat::{
        attachment_reader::{Attachment, Reader},
        varint_buffer_writer::write_u64,
    },
    *,
};
fn main() {
    let mut cases = 0;
    let mut states = 0;
    for n in [0usize, 1, 2, 3, 250, 251, 65535, 65536] {
        for len in [0usize, 1, 2, 250, 251, 255, 256, 65535, 65536] {
            if n > 3 && len > 2 {
                continue;
            }
            let mut wire = Vec::new();
            write_u64(&mut wire, n as u64).unwrap();
            let mut rows = Vec::new();
            for i in 0..n {
                let id = std::array::from_fn(|j| (i + j) as u8);
                wire.extend(id);
                let bytes: Vec<u8> = (0..len).map(|j| (i ^ j) as u8).collect();
                write_u64(&mut wire, len as u64).unwrap();
                wire.extend(&bytes);
                rows.push(Attachment {
                    id,
                    bytes: bytes.into(),
                });
            }
            let actual = encode_to_vec_sized(&rows, standard()).unwrap();
            assert_eq!(actual, wire);
            let mut r = Reader::new(&actual, None, 0);
            assert_eq!(r.read_attachments().unwrap(), rows);
            assert!(r.remaining().is_empty());
            assert_eq!(encode_size(&rows, standard()), Ok(wire.len() as u64));
            if n <= 3 {
                for room in 0..=wire.len() as u64 {
                    let mut want = u64::MAX - room;
                    let mut w = SizeWriter::with_initial(want);
                    let ok = sizes::count_u64(n as u64, &mut want).is_ok()
                        && (0..n).all(|_| {
                            let Some(v) = want.checked_add(32) else {
                                return false;
                            };
                            want = v;
                            if sizes::count_u64(len as u64, &mut want).is_err() {
                                return false;
                            }
                            let Some(v) = want.checked_add(len as u64) else {
                                return false;
                            };
                            want = v;
                            true
                        });
                    let got = rows.encode(&mut EncoderImpl::new(&mut w, standard()));
                    assert_eq!((got.is_ok(), w.bytes_written), (ok, want));
                    states += 1;
                }
            }
            cases += 1;
        }
    }
    println!("cases={cases} counter_states={states}");
}
