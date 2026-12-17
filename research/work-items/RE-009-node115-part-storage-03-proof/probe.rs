use node115_core_unwind::CoreFailure::*;

fn main() {
    let sizes = [0, 1, 17, 1 << 63, u64::MAX];
    let mut cases = vec![Collect, ConvertPath];
    for n in sizes {
        cases.push(BuildCString {
            path_capacity: n as i64,
        });
        cases.push(CreateDirectory { c_string_size: n });
        cases.push(OpenDefault { c_string_size: n });
        for input_capacity in sizes {
            cases.push(FormatNulError {
                input_capacity,
                path_capacity: n as i64,
            });
        }
    }
    for case in cases {
        let mut trace = Vec::new();
        case.cleanup(|action| trace.push(action));
        println!("{trace:?}");
    }
}
