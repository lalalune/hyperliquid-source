use node115_read_precompile_result::{mapped::*, ReadPrecompileResultKind as Kind};

fn main() {
    for name in ["Ok", "OutOfGas", "Error", "UnexpectedError"] {
        let kind = Kind::from_bytes(name.as_bytes()).unwrap();
        for n in 0..=256 {
            let bytes = [n as u8, 0xc0, 0x7e];
            let mut input = if n == 256 { &bytes[..0] } else { &bytes[..] };
            let initial = input.len();
            let outcome = match kind.read_mapped_value(&mut input) {
                Ok(MappedValue::OkFields) => "fields".into(),
                Ok(MappedValue::Unit(unit)) => unit.tag().to_string(),
                Err(UnitError::MissingMarker) => "4/0".into(),
                Err(UnitError::TypeMismatch { marker, inline }) => match inline {
                    Some(v) => format!("4/2/{marker}/{v}"),
                    None => format!("4/2/{marker}"),
                },
            };
            let used = initial - input.len();
            assert_eq!(input, &bytes[used..initial]);
            println!("{} {n} {used} {outcome}", kind.visitor_word());
        }
    }
}
