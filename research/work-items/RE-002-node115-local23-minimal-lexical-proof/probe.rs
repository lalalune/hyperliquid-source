use minimal_lexical::{lemire::{compute_float, compute_error, lemire}, number::Number};

fn main() {
    // At this magnitude adjacent binary64 values are 2048 apart.
    let w = 10_000_000_000_000_001_024;
    let a = compute_float::<f64>(0, w);
    let b = compute_float::<f64>(0, w + 1);
    assert_eq!((a.exp, b.exp, b.mant - a.mant), (1086, 1086, 1));
    for many_digits in [false, true] {
        let n = Number { exponent: 0, mantissa: w, many_digits };
        let fp = lemire::<f64>(&n);
        assert_eq!(fp, if many_digits { compute_error::<f64>(0, w) } else { a });
        if many_digits {
            assert_eq!((fp.mant, fp.exp), (w, -31693));
        }
        println!("vendor q=0 w={w} many_digits={many_digits} mant={} exp={}", fp.mant, fp.exp);
    }
}
