use node115_slice20_equal::{
    queue::{QueueKey, QueueRow, Rows, search_queue},
    tag95_native::Items,
    tag95_order::Ordered,
    tag95_payload::Payload,
    tracker::{SearchError, contains_retained},
};
fn retained(i: usize) -> QueueKey {
    let make = |tree| match i {
        0..=2 => Payload::Key([[0, 127, 255][i]; 20]),
        3 | 4 => Payload::Byte1((i - 3) as u8),
        5 if tree => Payload::Collection(Items::Tree(Default::default())),
        5 => Payload::Collection(Items::Queue(Default::default())),
        6 => Payload::Slot3,
        7 => Payload::Slot4,
        8 | 9 => Payload::Byte5((i - 8) as u8),
        _ => panic!(),
    };
    let p = make(true).retain_match(make(false)).unwrap();
    QueueKey::retained(Ordered::try_from(p).ok().unwrap())
}
fn row(i: usize) -> QueueRow {
    match i {
        10.. => QueueRow::other([94, 96, 0, u64::MAX][i - 10], [17; 64]).unwrap(),
        5 => QueueRow::new(
            QueueKey::retained(Ordered::Collection(
                node115_slice20_equal::tag95_order::Sequence(Items::Tree(Default::default())),
            )),
            [19; 64],
        ),
        _ => QueueRow::new(retained(i), [23; 64]),
    }
}
fn main() {
    let mut image = [0u8; 4096];
    assert!(QueueRow::other(95, [0; 64]).is_none());
    let q = retained(0);
    assert_eq!(
        contains_retained(&image, &q, |_| None, None),
        Err(SearchError::Image)
    );
    image[240..248].copy_from_slice(&(1u64 << 63).to_le_bytes());
    assert!(!contains_retained(&image, &q, |_| None, None).unwrap());
    image[248..256].copy_from_slice(&512u64.to_le_bytes());
    image[512 + 0xd1a] = 1;
    image[1216] = 95;
    assert!(
        contains_retained(
            &image,
            &q,
            |k| {
                assert_eq!(k, 1216);
                Some(q.payload())
            },
            None
        )
        .unwrap()
    );
    assert_eq!(
        contains_retained(&image, &q, |_| None, None),
        Err(SearchError::MissingPayload(1216))
    );
    for line in std::io::stdin().lines() {
        let input: Vec<usize> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let (cap, head, query) = (input[0], input[1], retained(input[2]));
        let mut rows = Rows::with_capacity(cap);
        assert_eq!(rows.capacity(), cap);
        for _ in 0..head {
            rows.push_back(row(0));
        }
        for _ in 0..head {
            rows.pop_front();
        }
        rows.extend(input[3..].iter().copied().map(row));
        assert_eq!(rows.as_slices().0.len(), rows.len().min(cap - head));
        for (chunk, word) in image[240..272]
            .chunks_exact_mut(8)
            .zip([cap, 512, head, rows.len()])
        {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        let hit = contains_retained(&image, &query, |_| panic!(), Some(&rows)).unwrap();
        let result = search_queue(&rows, &query);
        println!(
            "{} {} {}",
            result.is_err() as u8,
            result.unwrap_or_else(|i| i),
            hit as u8
        );
    }
}
