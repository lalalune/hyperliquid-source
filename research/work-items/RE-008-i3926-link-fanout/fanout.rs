// SPDX-License-Identifier: MIT
//! RE-008 #3926. One timestamp, ordered link iteration and bounded sends.
#[path = "../RE-008-node115-traced-link-send/harness/net/src/link.rs"]
pub mod link;

impl Clone for link::Timed {
    fn clone(&self) -> Self {
        Self {
            at: self.at,
            frame: self.frame.clone(),
        }
    }
}

pub mod table {
    include!("../RE-008-node115-traced-link-send/harness/net/src/table.rs");

    #[inline(always)]
    fn timed(frame: Frame) -> Timed {
        Timed {
            frame,
            at: Instant::now(),
        }
    }

    #[inline(never)]
    pub fn broadcast(this: &Links, frame: Frame) {
        let message = timed(frame);
        for (&to, link) in &this.links {
            push(&link.sender, message.clone(), this.traced.contains(&to));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::link::{Address, Link, Timed};
    use super::table::{Links, broadcast, send};
    use base::l1_map::L1Map;
    use std::collections::VecDeque;
    use std::sync::Arc;
    use std::time::Instant;
    use tokio::sync::mpsc;

    fn key(i: usize) -> Address {
        let mut bytes = [0; 20];
        bytes[19] = (i + 1) as u8;
        bytes
    }

    fn case(form: &str, gates: &[u8], traced: bool, to: &str, expected: &[usize]) {
        assert_eq!(std::mem::size_of::<Links>(), 0x38);
        assert_eq!(std::mem::offset_of!(Links, traced), 0x20);
        assert_eq!(std::mem::size_of::<Link>(), 16);
        assert_eq!(std::mem::size_of::<Timed>(), 24);
        let mut pairs = VecDeque::with_capacity(8);
        let mut receivers = Vec::new();
        let marker = Arc::new(vec![0]);
        let frame = Arc::new(vec![1, 2, 3]);
        let weak = Arc::downgrade(&frame);
        for (i, gate) in gates.iter().copied().enumerate() {
            // The low bit closes the semaphore. The upper bits count free permits.
            let (sender, mut rx) = mpsc::channel(usize::from(gate >> 1).max(1));
            if gate < 2 {
                let filler = Timed {
                    at: Instant::now(),
                    frame: marker.clone(),
                };
                assert!(sender.try_send(filler).is_ok());
            }
            if gate & 1 == 1 {
                rx.close();
            }
            pairs.push_back((
                key(i),
                Link {
                    sender,
                    id: i as u64,
                },
            ));
            receivers.push(rx);
        }
        let links = match form {
            "tree" => L1Map::Large(pairs.into_iter().collect()),
            "ring" => L1Map::Small(pairs),
            "wrapped" => {
                // Move the head to the last two slots, keeping the same sorted pairs.
                let mut wrapped = VecDeque::with_capacity(8);
                while pairs.len() > 2 {
                    wrapped.push_back(pairs.remove(2).unwrap());
                }
                while let Some(pair) = pairs.pop_back() {
                    wrapped.push_front(pair);
                }
                if gates.len() > 2 {
                    assert_eq!(wrapped.as_slices().0.len(), 2);
                    assert_eq!(wrapped.as_slices().1.len(), gates.len() - 2);
                }
                L1Map::Small(wrapped)
            }
            _ => panic!("unknown representation"),
        };
        let traced = if traced {
            [key(1), key(4)].into_iter().collect()
        } else {
            Default::default()
        };
        let links = Links { links, traced };
        let before = Instant::now();
        if to == "*" {
            broadcast(&links, frame);
        } else {
            send(&links, &key(to.parse().unwrap()), frame);
        }
        let after = Instant::now();
        assert_eq!(weak.strong_count(), expected.len());
        let mut first_time = None;
        let mut actual = Vec::new();
        for (i, rx) in receivers.iter_mut().enumerate() {
            if gates[i] < 2 {
                assert!(Arc::ptr_eq(&rx.try_recv().unwrap().frame, &marker));
            }
            if let Ok(msg) = rx.try_recv() {
                assert!(std::ptr::eq(Arc::as_ptr(&msg.frame), weak.as_ptr()));
                assert!((before..=after).contains(&msg.at));
                assert_eq!(first_time.get_or_insert(msg.at), &msg.at);
                actual.push(i);
            }
            assert!(rx.try_recv().is_err());
        }
        assert_eq!(actual, expected);
        assert!(weak.upgrade().is_none());
        assert_eq!(Arc::strong_count(&marker), 1);
    }

    #[test]
    fn recorded_deliveries() {
        let mut count = 0;
        for line in include_str!("cases.tsv").lines() {
            let [form, gates, traced, to, accepted]: [&str; 5] =
                line.split('\t').collect::<Vec<_>>().try_into().unwrap();
            let gates: Vec<u8> = gates
                .bytes()
                .filter(|b| *b != b'-')
                .map(|b| b - b'0')
                .collect();
            let accepted: Vec<usize> = accepted
                .split(',')
                .filter(|s| *s != "-")
                .map(|s| s.parse().unwrap())
                .collect();
            case(form, &gates, traced.parse().unwrap(), to, &accepted);
            count += 1;
        }
        assert_eq!(count, 190);
    }
}
