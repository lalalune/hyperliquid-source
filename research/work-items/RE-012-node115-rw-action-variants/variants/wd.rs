        let key = format!("compute_{access}/{action}");
        let mut primary_value = 0.02;
        if let Some(m) = &primary {
            if let Some(v) = threshold(m, &key) {
                primary_value = *v;
            }
        }
        let mut secondary_value = match access {
            Access::Read => 0.5,
            Access::Write => 0.25,
        };
        if let Some(m) = &secondary {
            if let Some(v) = threshold(m, &key) {
                secondary_value = *v;
            }
        }
        let (primary, secondary) = (primary_value, secondary_value);
