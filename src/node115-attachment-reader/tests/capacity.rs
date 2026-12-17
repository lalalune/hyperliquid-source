use node115_attachment_reader::{Error, Reader};

// Nonminimal u32 counts keep the count width constant across the boundary.
fn input(count: u32) -> Vec<u8> {
    let mut wire = vec![252];
    wire.extend(count.to_le_bytes());
    for i in 0..count {
        wire.extend(i.to_le_bytes());
        wire.extend([0; 29]); // rest of ID and zero blob length
    }
    wire
}

#[test]
fn returned_capacity_across_two_growths() {
    for (count, capacity) in [
        (26214, 26214),
        (26215, 52428),
        (52428, 52428),
        (52429, 104856),
        (26213, 26213),
        (1, 1),
        (0, 0),
    ] {
        let mut wire = input(count);
        wire.push(99);
        let budget = 8 + 40 * u64::from(count);
        let mut reader = Reader::new(&wire, Some(budget), 0);
        let rows = reader.read_attachments().unwrap();
        assert_eq!(rows.len(), count as usize);
        assert_eq!(rows.capacity(), capacity, "count {count}");
        assert_eq!((reader.charged(), reader.remaining()), (budget, &[99][..]));
        for (i, row) in rows.iter().enumerate() {
            assert_eq!(row.id[..4], (i as u32).to_le_bytes());
            assert!(row.bytes.is_empty());
        }
    }
}

#[test]
fn truncated_first_row_beyond_initial_capacity() {
    let mut wire = input(26215);
    wire.pop(); // remove last length
    let mut reader = Reader::new(&wire, Some(1048608), 0);
    assert_eq!(
        reader.read_attachments(),
        Err(Error::Scalar(
            node115_u64_reader_state::Error::UnexpectedEnd { additional: 1 }
        ))
    );
    assert_eq!((reader.charged(), reader.remaining()), (1048608, &[][..]));
}
