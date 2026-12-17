use node115_slice20_equal::tag95_native::{Items, equal};
use std::collections::VecDeque;
use std::io::{Read, Write};

fn read(input: &mut impl Read) -> Items {
    let mut n = [0; 4];
    input.read_exact(&mut n).unwrap();
    let len = u16::from_le_bytes([n[0], n[1]]) as usize;
    let mut rows = Vec::with_capacity(len);
    for _ in 0..len {
        let mut k = [0; 20];
        let mut v = [0; 8];
        input.read_exact(&mut k).unwrap();
        input.read_exact(&mut v).unwrap();
        rows.push((k, u64::from_le_bytes(v)));
    }
    if n[2] == 1 {
        let map = rows
            .into_iter()
            .collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(map.len(), len);
        Items::Tree(map)
    } else {
        let head = n[3] as usize;
        rows.rotate_right(head);
        let mut queue = VecDeque::from(rows);
        for _ in 0..head {
            let x = queue.pop_front().unwrap();
            queue.push_back(x);
        }
        assert_eq!(queue.as_slices().1.len(), head);
        Items::Queue(queue)
    }
}

fn main() {
    let mut bytes = Vec::new();
    std::io::stdin().read_to_end(&mut bytes).unwrap();
    let mut input = bytes.as_slice();
    let mut output = Vec::new();
    while !input.is_empty() {
        output.push(equal(&read(&mut input), &read(&mut input)) as u8);
    }
    std::io::stdout().write_all(&output).unwrap();
}
