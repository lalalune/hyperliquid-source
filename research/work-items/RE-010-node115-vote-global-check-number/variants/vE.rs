    if text.len() > MAX_TEXT {
        return Err(Error::TooLong);
    }
    let Ok(value) = number(text) else {
        return Ok(());
    };
    if value < 0.0 {
        return Err(Error::Negative);
    }
    Ok(())
