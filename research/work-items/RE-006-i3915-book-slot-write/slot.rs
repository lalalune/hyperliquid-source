// MIT. RE-006 #3915. Slot projection shares the lookup with user-slot-extend.
use hl_i3908_b11_one::{FastMap, spot_index};

#[repr(C)]
struct Slot {
    tag: u32,
    prefix: [u8; 0xe4],
    value: u64,
    suffix: [u8; 0x20],
}
#[repr(C)]
pub struct Book {
    ids: FastMap<usize>,
    opaque: [u8; 128 - size_of::<FastMap<usize>>()],
    slots: Vec<Slot>,
}
const _: () = {
    assert!(size_of::<Slot>() == 0x110);
    assert!(std::mem::offset_of!(Slot, value) == 0xe8);
    assert!(std::mem::offset_of!(Book, slots) == 0x80);
};

#[unsafe(no_mangle)]
pub fn write_slot(book: &mut Book, id: u64, value: u64) {
    if let Some(&i) = spot_index(&book.ids, &id) {
        if let Some(slot) = book.slots.get_mut(i) {
            if slot.tag != 2 {
                slot.value = value;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Book {
        Book {
            ids: FastMap::default(),
            opaque: [0; 128 - size_of::<FastMap<usize>>()],
            slots: (0..4)
                .map(|tag| Slot {
                    tag,
                    prefix: [17; 0xe4],
                    value: 50 + tag as u64,
                    suffix: [29; 0x20],
                })
                .collect(),
        }
    }

    #[test]
    fn missing_and_out_of_range() {
        let mut b = fixture();
        b.ids.insert(12, 4);
        b.ids.insert(13, usize::MAX);
        for id in [11, 12, 13] {
            write_slot(&mut b, id, 0);
        }
        assert!(b.slots.iter().all(|s| s.value == 50 + s.tag as u64));
        b.slots.clear();
        b.ids.insert(14, 0);
        write_slot(&mut b, 14, 1);
    }

    #[test]
    fn only_exactly_two_is_reserved() {
        let mut b = fixture();
        for i in 0..4 {
            let key = u64::MAX - i as u64;
            b.ids.insert(key, i);
            write_slot(&mut b, key, u64::MAX);
        }
        for (i, slot) in b.slots.iter().enumerate() {
            assert_eq!(slot.tag as usize, i);
            assert_eq!(slot.value, if i == 2 { 52 } else { u64::MAX });
            assert_eq!(slot.prefix, [17; 0xe4]);
            assert_eq!(slot.suffix, [29; 0x20]);
        }
    }

    #[test]
    fn index_is_indirect() {
        let mut b = fixture();
        b.ids.insert(0, 3);
        b.ids.insert(7, 3);
        write_slot(&mut b, 0, 0);
        assert_eq!(b.slots[3].value, 0);
        write_slot(&mut b, 7, 1);
        assert_eq!(b.slots[3].value, 1);
        assert_eq!(b.slots[0].value, 50);
        assert_eq!(b.slots[1].value, 51);
    }
}
