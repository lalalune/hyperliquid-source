// RE-012 synthetic ownership model. Offsets identify fields, not host pointers.
use std::cell::RefCell;
use std::io::{self, BufRead};
use std::mem;

#[repr(C)]
struct Node<'a> {
    trace: &'a RefCell<Vec<String>>,
    offset: i64,
    payload: [u8; 72],
}

impl Drop for Node<'_> {
    fn drop(&mut self) {
        self.trace
            .borrow_mut()
            .push(format!("{}:{}", self.offset, mem::size_of::<Self>()));
    }
}

#[derive(Default)]
struct Header {
    mask: u64,
    remaining: usize,
    growth: u64,
}

fn clear(header: &mut Header, controls: &mut [u8], events: &RefCell<Vec<String>>) {
    if header.mask == u64::MAX {
        events.borrow_mut().push("original".into());
        return;
    }
    let mut old = mem::take(header);
    let node = |offset| {
        Box::new(Node {
            trace: events,
            offset,
            payload: [0; 72],
        })
    };
    let rows: Vec<_> = controls
        .iter()
        .enumerate()
        .filter(|(_, tag)| **tag < 128)
        .take(old.remaining)
        .map(|(index, _)| node(-8 - 16 * index as i64))
        .collect();
    assert_eq!(rows.len(), old.remaining);
    for row in rows {
        drop(row);
    }
    if old.mask != 0 {
        let Some(n) = old.mask.checked_add(17) else {
            events.borrow_mut().push("detached".into());
            return;
        };
        controls[..n as usize].fill(255);
    }
    old.remaining = 0;
    old.growth = if old.mask < 8 {
        old.mask
    } else {
        (old.mask + 1) / 8 * 7
    };
    *header = old;
    events
        .borrow_mut()
        .push(format!("restore:{}", header.growth));
    drop(node(48));
    drop(node(56));
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut args = line.split_whitespace();
        let mask = args.next().unwrap().parse().unwrap();
        let remaining = args.next().unwrap().parse().unwrap();
        let mut controls: Vec<_> = args.map(|v| v.parse::<u8>().unwrap()).collect();
        let mut header = Header {
            mask,
            remaining,
            growth: 91,
        };
        let events = RefCell::new(Vec::new());
        clear(&mut header, &mut controls, &events);
        let changed: String = controls.iter().map(|b| format!("{b:02x}")).collect();
        println!(
            "{} {} {} {} {}",
            header.mask,
            header.remaining,
            header.growth,
            changed,
            events.into_inner().join(",")
        );
    }
}
