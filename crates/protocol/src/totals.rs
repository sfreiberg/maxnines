//! Running totals, such as packets dropped since an interface came up, and how
//! much one grew between two readings.

use std::ops::Sub;

/// How much a running total grew since `last`. One that went backwards started
/// again, as after a restart or when a counter wraps, which counts as no change.
pub fn change<T>(last: T, total: T) -> T
where
    T: Copy + PartialOrd + Sub<Output = T> + Default,
{
    if total < last {
        T::default()
    } else {
        total - last
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_total_that_went_backwards_is_no_change() {
        assert_eq!(change(10_u64, 15), 5);
        assert_eq!(change(10_u64, 3), 0);
        assert_eq!(change(1.5, 4.0), 2.5);
        assert_eq!(change(4.0, 1.5), 0.0);
    }
}
