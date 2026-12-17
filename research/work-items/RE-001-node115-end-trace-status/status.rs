// MIT. Offline reconstruction of the six scalar bytes and the owned state.
// The buffer includes the final NUL. Rust layout is not the target ABI.
#[derive(Debug, Default, PartialEq)]
struct Status {
    fields: [u8; 6],
    state: Option<Box<[u8]>>,
}

impl Status {
    fn error(code: u8, message: &[u8], detail: &[u8]) -> Self {
        let mut data = message.to_vec();
        if !detail.is_empty() {
            data.extend_from_slice(b": ");
            data.extend_from_slice(detail);
        }
        data.push(0);
        Self {
            fields: [code, 0, 0, 0, 0, 0],
            state: Some(data.into_boxed_slice()),
        }
    }

    // For distinct objects. The target also has a self-move early return.
    fn move_from(&mut self, source: &mut Self) {
        *self = std::mem::take(source);
    }

    // CopyState measures a C string, even when construction used counted bytes.
    fn copy_status(&self) -> Self {
        Self {
            fields: self.fields,
            state: self.state.as_ref().map(|bytes| {
                let end = bytes.iter().position(|&b| b == 0).unwrap();
                Box::from(&bytes[..=end])
            }),
        }
    }
}

fn emit(bytes: &[u8]) {
    for byte in bytes {
        print!("{byte:02x}");
    }
}

fn observe(mut source: Status) {
    let address = source.state.as_ref().unwrap().as_ptr();
    let mut destination = Status::default();
    destination.move_from(&mut source);
    assert_eq!(source, Status::default());
    let bytes = destination.state.as_ref().unwrap();
    assert_eq!(address, bytes.as_ptr());
    let copy = destination.copy_status();
    assert_eq!(destination.fields, copy.fields);
    let cloned = copy.state.as_ref().unwrap();
    assert_ne!(address, cloned.as_ptr());
    let [code, subcode, severity, retry, loss, scope] = destination.fields;
    assert_eq!([retry, loss, scope], [0; 3]);
    print!("{code} {subcode} {severity} {} ", bytes.len());
    emit(bytes);
    print!(" copy ");
    emit(cloned);
    println!();
}

fn main() {
    let trace = b"No trace file to close";
    let stats = b"stats_iterator not preallocated.";
    let detail = b"a\0bc";
    observe(Status::error(5, trace, b""));
    observe(Status::error(4, stats, b""));
    observe(Status::error(5, trace, &detail[..0]));
    observe(Status::error(5, trace, &detail[..3]));
    observe(Status::error(5, &detail[..3], b""));
    observe(Status::error(5, &detail[1..], b""));
    observe(Status::error(5, b"", b""));
    observe(Status::error(4, b"", b"b"));
    assert_eq!(Status::default().copy_status(), Status::default());
}
