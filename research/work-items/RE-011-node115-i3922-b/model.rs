// Opaque words stand for provenance labels, never live pointers.
struct Reply {
    payload: [u64; 5],
    extensions: Option<u64>,
    flag: u8,
}

fn complete(payload: [u64; 5], incoming: Option<u64>) -> Reply {
    Reply { payload, extensions: incoming, flag: 0 }
}

fn main() {
    for incoming in [None, Some(56)] {
        let reply = complete([1, 2, 3, 4, 5], incoming);
        for word in reply.payload {
            print!("{word} ");
        }
        println!("{} {}", reply.extensions.unwrap_or_default(), reply.flag);
    }
}
