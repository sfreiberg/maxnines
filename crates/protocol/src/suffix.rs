//! Numbers as Nagios-style plugins write them, with what they're in after the
//! digits: `0.5s`, `250ms`, `2643MB`, `75%`, or `1200c` for a counter. Check
//! commands' performance data is written this way, and a custom metric's command
//! can write its values the same way. A time is kept in seconds and a size in
//! bytes, and the unit goes with the value, as only the program that printed it
//! knows what it is.

use crate::descriptions::Unit;

/// A number read with its suffix.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Suffixed {
    /// In seconds for a time and bytes for a size.
    pub value: f64,
    /// What it's in, where its suffix says: seconds, bytes or a percent.
    pub unit: Option<Unit>,
    /// Whether it's a counter, a running total, which `c` says.
    pub counter: bool,
}

/// The number in `text` and what its suffix says of it. None for `U`, which a
/// plugin writes for what it couldn't measure, a suffix that isn't one of these,
/// and anything that isn't a number.
pub fn read(text: &str) -> Option<Suffixed> {
    let split = text
        .find(|c: char| !(c.is_ascii_digit() || matches!(c, '.' | '-' | '+' | 'e' | 'E')))
        .unwrap_or(text.len());
    let (number, suffix) = text.split_at(split);
    let value: f64 = number
        .parse()
        .ok()
        .filter(|value: &f64| value.is_finite())?;
    const KIB: f64 = 1024.0;
    let (scale, unit, counter) = match suffix {
        "" => (1.0, None, false),
        "c" => (1.0, None, true),
        "%" => (1.0, Some(Unit::Percent), false),
        "s" => (1.0, Some(Unit::Seconds), false),
        "ms" => (1e-3, Some(Unit::Seconds), false),
        "us" => (1e-6, Some(Unit::Seconds), false),
        "B" => (1.0, Some(Unit::Bytes), false),
        "KB" => (KIB, Some(Unit::Bytes), false),
        "MB" => (KIB * KIB, Some(Unit::Bytes), false),
        "GB" => (KIB * KIB * KIB, Some(Unit::Bytes), false),
        "TB" => (KIB * KIB * KIB * KIB, Some(Unit::Bytes), false),
        _ => return None,
    };
    Some(Suffixed {
        value: value * scale,
        unit,
        counter,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn said(text: &str) -> Option<(f64, Option<Unit>, bool)> {
        read(text).map(|read| (read.value, read.unit, read.counter))
    }

    #[test]
    fn a_suffix_says_what_a_number_is_in() {
        assert_eq!(said("12"), Some((12.0, None, false)));
        assert_eq!(said("250ms"), Some((0.25, Some(Unit::Seconds), false)));
        assert_eq!(said("2KB"), Some((2048.0, Some(Unit::Bytes), false)));
        assert_eq!(said("75%"), Some((75.0, Some(Unit::Percent), false)));
        assert_eq!(said("1200c"), Some((1200.0, None, true)));
        assert_eq!(said("-1.5"), Some((-1.5, None, false)));
    }

    #[test]
    fn what_isnt_a_number_with_a_known_suffix_is_none() {
        for text in ["U", "", "12xyz", "NaN", "inf", "abc"] {
            assert_eq!(said(text), None, "{text}");
        }
    }
}
