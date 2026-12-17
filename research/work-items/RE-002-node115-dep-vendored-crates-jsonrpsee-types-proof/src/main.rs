use jsonrpsee_types::Params;

fn main() {
    for input in ["[]", "[null,2]", "[true,2]", "[1,2]"] {
        let params = Params::new(Some(input));
        let mut seq = params.sequence();
        let got = [seq.optional_next::<u64>(), seq.optional_next::<u64>()]
            .map(|v| v.map_err(|e| e.code()));
        println!("{input:?} optional {got:?}");
    }
    for input in [
        "[1, 2]",
        "[1,\u{2003}2]",
        "[true,2]",
        "[1 2]",
        "[",
        "x",
        "[1,]",
    ] {
        let params = Params::new(Some(input));
        let mut seq = params.sequence();
        for _ in 0..2 {
            match seq.next::<u64>() {
                Ok(v) => println!("{input:?} ok {v}"),
                Err(e) => println!("{input:?} {} {:?}", e.code(), e.data().map(|s| s.get())),
            }
        }
    }
}
