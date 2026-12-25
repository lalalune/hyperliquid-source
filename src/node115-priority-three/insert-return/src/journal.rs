//! Shared insertion before slab allocation, at 0x58df360 and 0x58df790.
pub type Slot = [u8; 0x110];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Book {
    A,
    B,
}

impl Book {
    pub const fn stride(self) -> usize {
        match self {
            Self::A => 0x2b8,
            Self::B => 0x2c8,
        }
    }
}

pub(crate) fn word(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

#[derive(Debug, PartialEq, Eq)]
pub struct Prepared {
    pub total: u64,
    pub previous: (u64, u64),
    pub next: Option<u64>,
    /// Defined journal prefix. Bytes 16..24 are unspecified on a miss.
    pub prefix: [u8; 77],
}

/// Project normal completion, including return from the overflow diagnostic.
/// The caller supplies the post-maintenance carry and level tail pair.
pub fn prepare(
    slots: &[Slot],
    tail: (u64, u64),
    carry: (u64, u64),
    order: &Slot,
    context: u64,
    total: u64,
) -> Prepared {
    let mut prefix = [0; 77];
    prefix[..8].copy_from_slice(&2u64.to_le_bytes());
    let hit = (carry.0 == 1)
        .then(|| slots.get(carry.1 as usize))
        .flatten()
        .filter(|row| word(*row, 0) != 2);
    let previous = if let Some(row) = hit {
        prefix[8] = 1;
        prefix[16..24].copy_from_slice(&row[0xf0..0xf8]);
        (word(row, 0), word(row, 8))
    } else {
        tail
    };
    prefix[24..32].copy_from_slice(&order[0xe0..0xe8]);
    prefix[32..40].copy_from_slice(&order[0xb0..0xb8]);
    prefix[40..48].copy_from_slice(&context.to_le_bytes());
    prefix[48..76].copy_from_slice(&order[0xf0..0x10c]);
    prefix[76] = order[0xd2];
    Prepared {
        total: total.saturating_add(word(order, 0xe0)),
        previous,
        next: hit.map(|_| carry.1),
        prefix,
    }
}

#[test]
fn full_width_discriminants() {
    let mut row = [0; 0x110];
    row[0] = 2;
    row[4] = 1;
    let probe = |tag| prepare(&[row], (1, 3), (tag, 0), &row, 9, 0);
    assert_eq!(probe(1).next, Some(0));
    assert_eq!(probe(1 + (1 << 32)).previous, (1, 3));
}

/// Result of appending the defined part of one record to a full journal.
#[derive(Debug, Eq, PartialEq)]
pub struct JournalAppend {
    pub capacity: usize,
    pub length: usize,
    pub offset: usize,
}

impl Prepared {
    /// Move a full journal into fresh storage and append the known fields.
    /// Bytes beyond the projection and inactive payloads in the
    /// new record retain their caller-provided contents.
    pub fn relocate_journal(
        &self,
        book: Book,
        full: &[u8],
        replacement: &mut [u8],
    ) -> Option<JournalAppend> {
        let stride = book.stride();
        if !full.len().is_multiple_of(stride) {
            return None;
        }
        let n = full.len() / stride;
        let Growth { capacity, bytes } = Storage::Journal(book).growth(n)?;
        let storage = replacement.get_mut(..bytes)?;
        let (prior, record) = storage.split_at_mut(full.len());
        prior.copy_from_slice(full);
        record[..16].copy_from_slice(&self.prefix[..16]);
        let start = if self.next.is_some() { 16 } else { 24 };
        record[start..77].copy_from_slice(&self.prefix[start..]);
        Some(JournalAppend {
            capacity,
            length: n + 1,
            offset: full.len(),
        })
    }
}

#[test]
fn journal_move_rejects_partial_record_and_short_destination() {
    let event = prepare(&[], (0, 0), (0, 0), &[0; 272], 0, 0);
    for book in [Book::A, Book::B] {
        let mut dest = [7; 4 * 712];
        assert_eq!(event.relocate_journal(book, &[1], &mut dest), None);
        assert_eq!(
            event.relocate_journal(book, &[], &mut dest[..4 * book.stride() - 1]),
            None
        );
        assert_eq!(dest, [7; 4 * 712]);
    }
}

/// State at the common growth error call for a full journal and full slab.
/// None for the replacement denotes failure of journal growth itself.
/// With storage, journal growth succeeds and the subsequent slab growth fails.
/// No handler return or unwinding is modeled.
impl Prepared {
    pub fn growth_error_state(
        &self,
        book: Book,
        full: &[u8],
        replacement: Option<&mut [u8]>,
        header: &mut crate::SlabHeader,
        order: &mut Slot,
        total: &mut u64,
    ) -> Option<JournalAppend> {
        if header.head != header.length
            || header.length != header.capacity
            || !full.len().is_multiple_of(book.stride())
        {
            return None;
        }
        let length = full.len() / book.stride();
        let Some(storage) = replacement else {
            *total = self.total;
            return Some(JournalAppend {
                capacity: length,
                length,
                offset: full.len(),
            });
        };
        let appended = self.relocate_journal(book, full, storage)?;
        *total = self.total;
        order[..8].copy_from_slice(&self.previous.0.to_le_bytes());
        order[8..16].copy_from_slice(&self.previous.1.to_le_bytes());
        order[16..24].copy_from_slice(&u64::from(self.next.is_some()).to_le_bytes());
        if let Some(index) = self.next {
            order[24..32].copy_from_slice(&index.to_le_bytes());
        }
        header.counter = header.counter.saturating_add(1);
        Some(appended)
    }
}

#[test]
fn error_projection_requires_full_storage() {
    let mut order = [3; 272];
    let event = prepare(&[], (0, 0), (0, 0), &order, 9, 1);
    let mut total = 1;
    let mut h = crate::SlabHeader {
        capacity: 2,
        length: 1,
        head: 1,
        counter: 9,
    };
    for cap in [2, 1] {
        h.capacity = cap;
        let before = (order, h, total);
        assert_eq!(
            event.growth_error_state(Book::B, &[], Some(&mut []), &mut h, &mut order, &mut total),
            None
        );
        assert_eq!((order, h, total), before);
    }
}

/// Full storage at one of the three shared insertion growth calls.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Storage {
    Journal(Book),
    Slab,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Growth {
    pub capacity: usize,
    pub bytes: usize,
}

impl Storage {
    /// A missing layout goes to the capacity error before allocation.
    /// Assumes the old capacity describes representable storage.
    pub fn growth(self, old: usize) -> Option<Growth> {
        let stride = match self {
            Self::Slab => core::mem::size_of::<Slot>(),
            Self::Journal(book) => book.stride(),
        };
        let capacity = old.checked_mul(2)?.max(4);
        let bytes = capacity.checked_mul(stride)?;
        (bytes <= isize::MAX as usize - 7).then_some(Growth { capacity, bytes })
    }
}

#[test]
fn doubling_can_exceed_the_layout_limit_without_unsigned_overflow() {
    for storage in [
        Storage::Slab,
        Storage::Journal(Book::A),
        Storage::Journal(Book::B),
    ] {
        let stride = storage.growth(0).unwrap().bytes / 4;
        let last = (isize::MAX as usize - 7) / (2 * stride);
        assert!(storage.growth(last).is_some());
        assert_eq!(storage.growth(last + 1), None);
        assert!((last + 1).checked_mul(2 * stride).is_some());
    }
}

/// Project the actual copies before slab selection, given explicit synthetic
/// frame contents. The inactive words and record suffix are byte observations
/// only. They have no assumed meaning as order or journal fields.
/// Supply frame +0x20 as scratch_next and frame +0x40 as the record slice.
pub fn prepare_copy_image(
    book: Book,
    slots: &[Slot],
    tail: (u64, u64),
    carry: (u64, u64),
    order: &mut Slot,
    context: u64,
    total: u64,
    scratch_next: u64,
    record: &mut [u8],
) -> Option<Prepared> {
    if record.len() != book.stride() {
        return None;
    }
    let event = prepare(slots, tail, carry, order, context, total);
    record[..77].copy_from_slice(&event.prefix);
    if event.next.is_none() {
        // RCX still holds the carry tag unless the indexed row was probed.
        let residual = if carry.0 == 1 && carry.1 < slots.len() as u64 {
            carry.1 * 272
        } else {
            carry.0
        };
        record[16..24].copy_from_slice(&residual.to_le_bytes());
    }
    order[..8].copy_from_slice(&event.previous.0.to_le_bytes());
    order[8..16].copy_from_slice(&event.previous.1.to_le_bytes());
    order[16..24].copy_from_slice(&u64::from(event.next.is_some()).to_le_bytes());
    order[24..32].copy_from_slice(&event.next.unwrap_or(scratch_next).to_le_bytes());
    Some(event)
}

#[test]
fn copy_image_requires_the_selected_stride() {
    let mut order = [5; 272];
    let mut record = [7; 696];
    assert_eq!(
        prepare_copy_image(
            Book::B,
            &[],
            (0, 0),
            (1, 0),
            &mut order,
            3,
            4,
            5,
            &mut record
        ),
        None
    );
    assert_eq!(order, [5; 272]);
    assert_eq!(record, [7; 696]);
}
