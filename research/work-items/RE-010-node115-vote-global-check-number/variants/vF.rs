    if text.len() > MAX_TEXT {
        Err(Error::TooLong)
    } else {
        match number(text) {
            Ok(value) if value < 0.0 => Err(Error::Negative),
            _ => Ok(()),
        }
    }
