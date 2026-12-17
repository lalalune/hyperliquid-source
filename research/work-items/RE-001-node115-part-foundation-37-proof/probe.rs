use node115_json_error_position::{ErrorRecord, finish_or_panic};

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    for (length, cursor) in [(0, 1), (1, 2), (12, usize::MAX)] {
        let input = vec![0; length];
        let err = Box::new(ErrorRecord {
            payload: [0; 24],
            line: 0,
            column: 1,
        });
        let result = std::panic::catch_unwind(|| finish_or_panic(err, &input, cursor, |_| {}));
        println!("{}", result.unwrap_err().downcast::<String>().unwrap());
    }
}
