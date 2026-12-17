use bincode_fork::{
    de::{ClientBlocksErrorWire as E, GossipResponseWire as R},
    enc::{GossipResponseRef::ClientBlocksError as Reply, encode_to_vec_sized},
    wire_compat::varint_buffer_writer::write_u64,
    *,
};

fn table(elf: &[u8], base: usize, unit: usize, pair: usize) -> [(u32, bool); 7] {
    let word = |off| i32::from_le_bytes(elf[off..off + 4].try_into().unwrap());
    std::array::from_fn(|index| {
        let va = base.wrapping_add_signed(word(base + 4 * index) as isize);
        let pc = va - 0x1000;
        assert_eq!(&elf[pc..pc + 3], &[0x48, 0x8d, 0x35]);
        let addr = (va + 7).wrapping_add_signed(word(pc + 3) as isize);
        let tag = word(addr) as u32;
        let next = if elf[pc + 7] == 0xe9 {
            (va + 12).wrapping_add_signed(word(pc + 8) as isize)
        } else if elf[pc + 7] == 0xeb {
            (va + 9).wrapping_add_signed(elf[pc + 8] as i8 as isize)
        } else {
            va + 7
        };
        assert!(next == unit || next == pair);
        println!("base={base:x} index={index} branch={va:x} data={addr:x} tag={tag} join={next:x}");
        (tag, next == pair)
    })
}
fn main() {
    let elf = std::fs::read("artifacts/node/115/hl-node").unwrap();
    let rows = table(&elf, 0x939ef0, 0x5aaaa60, 0x5aaaa9a);
    assert_eq!(rows, table(&elf, 0x939f0c, 0x5aaae88, 0x5aaaec2));
    let mut cases = 0;
    let mut states = 0;
    let mut values = vec![0, 250, 251, u64::MAX];
    for bit in 1..64 {
        values.extend([(1u64 << bit) - 1, 1 << bit, (1 << bit) + 1]);
    }
    values.sort_unstable();
    values.dedup();
    for (i, (tag, pair)) in rows.into_iter().enumerate() {
        let index = i as u32;
        let inputs = if pair { values.as_slice() } else { &[0] };
        for &a in inputs {
            for &b in inputs {
                let fields = [a, b];
                let error = if pair {
                    E::Pair { index, fields }
                } else {
                    E::Unit(index)
                };
                let response = Reply(&error);
                let mut expected = vec![0, 1, u8::try_from(tag).unwrap()];
                if pair {
                    for v in fields {
                        write_u64(&mut expected, v).unwrap();
                    }
                }
                let actual = encode_to_vec_sized(&response, standard()).unwrap();
                assert_eq!(actual, expected);
                assert_eq!(encode_size(response, standard()), Ok(actual.len() as u64));
                for room in 0..=21 {
                    let mut want = u64::MAX - room;
                    let mut w = SizeWriter::with_initial(want);
                    let ok = [0, 1, tag]
                        .into_iter()
                        .all(|v| sizes::count_u32(v, &mut want).is_ok())
                        && (!pair
                            || fields
                                .into_iter()
                                .all(|v| sizes::count_u64(v, &mut want).is_ok()));
                    let result = response.encode(&mut EncoderImpl::new(&mut w, standard()));
                    assert_eq!((result.is_ok(), w.bytes_written), (ok, want));
                    states += 1;
                }
                let mut d = DecoderImpl::new(SliceReader::new(&actual), standard());
                assert_eq!(
                    R::decode_with_calendar(&mut d, |_| panic!()),
                    Ok(R::ClientBlocks(Err(error)))
                );
                assert!(d.reader().remaining().is_empty());
                cases += 1;
            }
        }
    }
    println!(
        "values={} cases={cases} counter_states={states}",
        values.len()
    );
}
