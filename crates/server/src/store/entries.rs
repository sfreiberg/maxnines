//! What metrics stores have in common about entries: what of one is kept, what
//! kind of value a metric holds, and which reading of a series is its latest.

use std::collections::BTreeMap;

use maxnines_protocol::entries::{Entry, EntryValue, Reading};

use super::CollectorStats;
use super::shared::{MAX_NAME_BYTES, shortened};
use crate::catalog::Catalog;
use crate::metrics::StoredKind;
use crate::times::Timestamp;

/// What a metric's values are, which is whatever its first one was. JSON can't
/// always tell `5` from `5.0`, so a number that's ever had a fraction is a float
/// from then on, and that's the only change there is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Int,
    Float,
    Flag,
    Text,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Int => "int",
            Self::Float => "float",
            Self::Flag => "flag",
            Self::Text => "text",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "int" => Some(Self::Int),
            "float" => Some(Self::Float),
            "flag" => Some(Self::Flag),
            "text" => Some(Self::Text),
            _ => None,
        }
    }

    /// What a metric of this kind holds, as its description would say.
    pub fn stored(self) -> StoredKind {
        match self {
            Self::Int | Self::Float => StoredKind::Number,
            Self::Flag => StoredKind::Flag,
            Self::Text => StoredKind::Text,
        }
    }

    /// What a metric of this kind is once it's given a value of `other`, or
    /// nothing when it can't hold one.
    pub fn with(self, other: Self) -> Option<Self> {
        match (self, other) {
            (Self::Int | Self::Float, Self::Int | Self::Float) if self != other => {
                Some(Self::Float)
            }
            _ if self == other => Some(self),
            _ => None,
        }
    }
}

/// What a metric's description says its stored values are, where it says. It
/// doesn't for a metric nothing describes, nor for a template's column of a type
/// only the database knows, and what a metric that's worked out when it's read is
/// described as is what it's worked out to be, not what's stored under its name.
pub fn described_kind(catalog: &Catalog, metric: &str) -> Option<StoredKind> {
    let stored = catalog.described(metric)?.stored.as_ref()?;
    match stored.worked_out {
        Some(_) => None,
        None => stored.kind,
    }
}

impl Kind {
    /// Whether a value of this kind is one a metric described this way holds. A
    /// described metric is never the kind its first value happened to be: a
    /// value of another kind is left out from the start, so one wrong value
    /// can't have every right one after it refused.
    pub fn fits(self, described: Option<StoredKind>) -> bool {
        described.is_none_or(|described| self.stored() == described)
    }
}

/// A value as a store keeps it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Value<'a> {
    Number(f64),
    Flag(bool),
    /// No longer than a store keeps.
    Text(&'a str),
}

impl Value<'_> {
    pub fn number(&self) -> Option<f64> {
        match self {
            Self::Number(number) => Some(*number),
            _ => None,
        }
    }
}

/// What an entry gives a store to keep: a value and the kind it is, or that its
/// run had nothing to say.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Kept<'a> {
    Value(Kind, Value<'a>),
    Nothing,
}

/// What a store keeps of an entry, if anything. An error isn't a store's to keep,
/// and agents choose these names, so one that's too long is left out, as is a
/// number too large to be one.
pub fn kept(entry: &Entry) -> Option<Kept<'_>> {
    let too_long = entry.metric.len() > MAX_NAME_BYTES
        || entry
            .series
            .iter()
            .any(|value| value.len() > MAX_NAME_BYTES);
    if too_long {
        return None;
    }
    match &entry.reading {
        Reading::Error(_) => None,
        Reading::Nothing => Some(Kept::Nothing),
        Reading::Value(EntryValue::Bool(flag)) => Some(Kept::Value(Kind::Flag, Value::Flag(*flag))),
        Reading::Value(EntryValue::Text(text)) => {
            Some(Kept::Value(Kind::Text, Value::Text(shortened(text))))
        }
        Reading::Value(EntryValue::Number(number)) => {
            let kind = if number.is_f64() {
                Kind::Float
            } else {
                Kind::Int
            };
            let number = number.as_f64().filter(|number| number.is_finite())?;
            Some(Kept::Value(kind, Value::Number(number)))
        }
    }
}

/// Whether a metric is one of the server's readings of a host's clock, which are
/// saved whether or not anything the host sends is, so they don't say it reported.
pub fn is_clock(metric: &str) -> bool {
    let rest = metric.strip_prefix(crate::clock::COLLECTOR);
    rest.is_some_and(|rest| rest.starts_with('.'))
}

/// What was stored lately from collectors' output and as entries, counted together
/// under each name, in order of name. Entries are counted under what their
/// metrics' names start with, which is what a collector's output is counted under.
pub fn counted_together(
    collected: Vec<CollectorStats>,
    entries: Vec<CollectorStats>,
) -> Vec<CollectorStats> {
    let mut by_name: BTreeMap<String, CollectorStats> = BTreeMap::new();
    for stats in collected.into_iter().chain(entries) {
        match by_name.get_mut(&stats.name) {
            Some(known) => {
                known.rows_last_hour += stats.rows_last_hour;
                known.oldest_sample_at = known.oldest_sample_at.min(stats.oldest_sample_at);
                known.newest_sample_at = known.newest_sample_at.max(stats.newest_sample_at);
            }
            None => {
                by_name.insert(stats.name.clone(), stats);
            }
        }
    }
    by_name.into_values().collect()
}

/// The latest reading of a series, as much as a writer has to remember of it to
/// know what a new one changes. A running total's rate is worked out from two
/// readings, so the number read before the latest is kept with it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Latest {
    pub time: Timestamp,
    /// Nothing for a flag, text, or a run with nothing to say.
    pub number: Option<f64>,
    /// The last number read before `time`, and when.
    pub previous: Option<(Timestamp, f64)>,
}

/// Where a reading falls among those a series already has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arrival {
    /// Newer than any, so it's the latest now.
    Newest,
    /// Older than the latest, which it leaves as it is.
    Late,
    /// Older than the latest, and the last number before it.
    Before,
    /// One the series already has, sent again.
    Repeat,
}

impl Latest {
    pub fn first(time: Timestamp, number: Option<f64>) -> Self {
        Self {
            time,
            number,
            previous: None,
        }
    }

    /// Takes in a reading, and says where it fell. A late one never replaces a
    /// newer one, however long after it arrives.
    pub fn take(&mut self, time: Timestamp, number: Option<f64>) -> Arrival {
        if time == self.time {
            return Arrival::Repeat;
        }
        if time > self.time {
            if let Some(read) = self.number {
                self.previous = Some((self.time, read));
            }
            self.time = time;
            self.number = number;
            return Arrival::Newest;
        }
        let Some(number) = number else {
            return Arrival::Late;
        };
        match self.previous {
            Some((before, _)) if time == before => Arrival::Repeat,
            Some((before, _)) if time < before => Arrival::Late,
            _ => {
                self.previous = Some((time, number));
                Arrival::Before
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::times::from_ms;

    fn entry(metric: &str, series: &[&str], reading: Reading) -> Entry {
        Entry {
            metric: metric.to_string(),
            series: series.iter().map(|value| value.to_string()).collect(),
            time: from_ms(1000),
            reading,
        }
    }

    fn number(json: &str) -> Reading {
        Reading::Value(EntryValue::Number(serde_json::from_str(json).unwrap()))
    }

    #[test]
    fn a_value_is_kept_as_the_kind_it_was_sent_as() {
        let cases = [
            (
                number("5"),
                Some(Kept::Value(Kind::Int, Value::Number(5.0))),
            ),
            (
                number("5.5"),
                Some(Kept::Value(Kind::Float, Value::Number(5.5))),
            ),
            (
                number("18446744073709551615"),
                Some(Kept::Value(
                    Kind::Int,
                    Value::Number(18446744073709551615.0),
                )),
            ),
            (
                Reading::Value(EntryValue::Bool(false)),
                Some(Kept::Value(Kind::Flag, Value::Flag(false))),
            ),
            (
                Reading::Value(EntryValue::Text("active".to_string())),
                Some(Kept::Value(Kind::Text, Value::Text("active"))),
            ),
            (Reading::Nothing, Some(Kept::Nothing)),
            (Reading::Error("refused".to_string()), None),
        ];
        for (reading, expected) in cases {
            let entry = entry("cpu.usage", &[], reading);
            assert_eq!(kept(&entry), expected, "{entry:?}");
        }
    }

    #[test]
    fn names_that_are_too_long_are_left_out_and_text_is_cut_short() {
        let long = "x".repeat(MAX_NAME_BYTES + 1);
        assert_eq!(kept(&entry(&long, &[], Reading::Nothing)), None);
        assert_eq!(kept(&entry("disk.used", &[&long], Reading::Nothing)), None);
        let fits = "x".repeat(MAX_NAME_BYTES);
        assert!(kept(&entry("disk.used", &[&fits], Reading::Nothing)).is_some());

        let text = "é".repeat(super::super::shared::MAX_TEXT_BYTES);
        let reading = Reading::Value(EntryValue::Text(text));
        let entry = entry("check.error", &[], reading);
        let Some(Kept::Value(_, Value::Text(cut))) = kept(&entry) else {
            panic!("text is kept");
        };
        assert_eq!(cut.len(), super::super::shared::MAX_TEXT_BYTES);
    }

    #[test]
    fn a_described_metric_takes_only_the_kind_it_is_described_as() {
        let catalog = Catalog::built_in();
        let flag = described_kind(&catalog, "check.up");
        assert_eq!(flag, Some(StoredKind::Flag));
        assert!(Kind::Flag.fits(flag));
        assert!(!Kind::Int.fits(flag) && !Kind::Text.fits(flag));
        let number = described_kind(&catalog, "cpu.usage");
        assert!(Kind::Int.fits(number) && Kind::Float.fits(number));
        assert!(!Kind::Flag.fits(number));
        assert_eq!(
            described_kind(&catalog, "smart.model"),
            Some(StoredKind::Text)
        );
        // What nothing describes is whatever it's first sent as.
        let unknown = described_kind(&catalog, "myapp.depth");
        assert_eq!(unknown, None);
        assert!(Kind::Text.fits(unknown) && Kind::Flag.fits(unknown));
    }

    #[test]
    fn a_metric_only_ever_goes_from_whole_numbers_to_fractions() {
        assert_eq!(Kind::Int.with(Kind::Float), Some(Kind::Float));
        assert_eq!(Kind::Float.with(Kind::Int), Some(Kind::Float));
        assert_eq!(Kind::Int.with(Kind::Int), Some(Kind::Int));
        assert_eq!(Kind::Flag.with(Kind::Flag), Some(Kind::Flag));
        assert_eq!(Kind::Flag.with(Kind::Int), None);
        assert_eq!(Kind::Float.with(Kind::Text), None);
        assert_eq!(Kind::Text.with(Kind::Flag), None);
        for kind in [Kind::Int, Kind::Float, Kind::Flag, Kind::Text] {
            assert_eq!(Kind::parse(kind.as_str()), Some(kind));
        }
    }

    #[test]
    fn the_latest_reading_is_the_newest_and_keeps_the_number_before_it() {
        let mut latest = Latest::first(from_ms(1000), Some(10.0));
        assert_eq!(latest.take(from_ms(2000), Some(25.0)), Arrival::Newest);
        assert_eq!(latest.previous, Some((from_ms(1000), 10.0)));
        assert_eq!(latest.take(from_ms(2000), Some(25.0)), Arrival::Repeat);

        // A run with nothing to say is the latest, and the number before it stays
        // the last one read.
        assert_eq!(latest.take(from_ms(3000), None), Arrival::Newest);
        assert_eq!((latest.time, latest.number), (from_ms(3000), None));
        assert_eq!(latest.previous, Some((from_ms(2000), 25.0)));
        assert_eq!(latest.take(from_ms(4000), Some(40.0)), Arrival::Newest);
        assert_eq!(latest.previous, Some((from_ms(2000), 25.0)));
    }

    #[test]
    fn a_late_reading_never_replaces_a_newer_one() {
        let mut latest = Latest::first(from_ms(1000), Some(10.0));
        latest.take(from_ms(9000), Some(90.0));

        assert_eq!(latest.take(from_ms(500), Some(5.0)), Arrival::Late);
        assert_eq!(latest.take(from_ms(1000), Some(10.0)), Arrival::Repeat);
        assert_eq!(latest.take(from_ms(4000), None), Arrival::Late);
        // Between the two it has, so it's the one before the latest now.
        assert_eq!(latest.take(from_ms(5000), Some(50.0)), Arrival::Before);
        assert_eq!(
            latest,
            Latest {
                time: from_ms(9000),
                number: Some(90.0),
                previous: Some((from_ms(5000), 50.0)),
            }
        );
    }
}
