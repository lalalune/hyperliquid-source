// RE-010 #3920. Decoded view of the count > 1 membership path.
// The table has a power-of-two capacity and a mirrored control tail.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Row {
    pub opaque: [u8; 128],
    pub key: [u8; 20],
    pub tail: [u8; 4],
}

pub struct Table<'a> {
    // In increasing memory order up to the control base.
    pub indices: &'a [usize],
    pub controls: &'a [u8],
}

impl Table<'_> {
    /// Distance in bytes from the control base back to the returned
    /// bucket end. Some(0) is a hit in slot zero.
    pub fn find(&self, rows: &[Row], key: &[u8; 20], hash: u64) -> Option<usize> {
        let capacity = self.indices.len();
        assert!(capacity.is_power_of_two());
        let mask = capacity - 1;
        let tag = (hash >> 57) as u8;
        let mut start = hash as usize & mask;
        let mut step = 0usize;
        loop {
            let group = &self.controls[start..start + 16];
            for (lane, &control) in group.iter().enumerate() {
                if control == tag {
                    let slot = (start + lane) & mask;
                    let index = self.indices[mask - slot];
                    if rows[index].key == *key {
                        return Some(slot * 8);
                    }
                }
            }
            if group.contains(&0xff) {
                return None;
            }
            step += 16;
            start = (start + step) & mask;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROW: Row = Row {
        opaque: [1; 128],
        key: [2; 20],
        tail: [3; 4],
    };

    #[test]
    fn zero_offset_is_present() {
        let indices = [0; 16];
        let mut controls = [0xff; 32];
        controls[0] = 0;
        let table = Table {
            indices: &indices,
            controls: &controls,
        };
        assert_eq!(table.find(&[ROW; 2], &ROW.key, 0), Some(0));
        assert_eq!(table.find(&[ROW; 2], &ROW.key, 1 << 57), None);
    }

    #[test]
    #[should_panic(expected = "index out of bounds")]
    fn index_equal_to_count_fails_even_with_empty_lane() {
        let mut controls = [0xff; 32];
        controls[1] = 0;
        let table = Table {
            indices: &[2; 16],
            controls: &controls,
        };
        table.find(&[ROW; 2], &ROW.key, 0);
    }
}
