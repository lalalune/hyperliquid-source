    if text.len() > MAX_TEXT {
        return Err(Error::TooLong);
    }
    if let Ok(value) = number(text) {
        if value < 0.0 {
            return Err(Error::Negative);
        }
        return Ok(());
    }
    Ok(())
