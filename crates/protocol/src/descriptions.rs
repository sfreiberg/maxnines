//! What a metric is, as whoever reads it says: what a chart of it is headed, what
//! its values are, and what tells its series apart. Each collector describes its
//! own metrics beside the code that reads them, and a server reads the descriptions
//! from the crates it shares with agents, so it keeps no list of its own. A metric
//! nothing describes is shown as it was sent.

use serde::Serialize;

/// What a metric's values are, as they're sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Unit {
    Percent,
    Number,
    Bytes,
    BytesPerSecond,
    PerSecond,
    Seconds,
    Celsius,
    /// True or false.
    YesOrNo,
    Text,
    /// A moment, sent as text: `2026-11-28T09:00:00Z`.
    Time,
}

/// One metric, as whoever reads it describes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Description {
    /// The metric's full name, `disk.usage`.
    pub name: &'static str,
    /// What a chart of it is headed. A metric with one series has no other name
    /// for its line.
    pub title: &'static str,
    /// What its values are as they're sent: a running total of bytes is
    /// [`Unit::Bytes`], though it's shown as bytes each second.
    pub unit: Unit,
    /// Whether it's a running total since some start, which is shown as how fast
    /// it's changing rather than as the total.
    pub total: bool,
    /// What each part of a series is, in the order an entry's series has them:
    /// `["mount"]` for `disk.usage`, and none for a metric with one series. An
    /// entry can have fewer, as an error or a nothing that speaks for every series
    /// under its own does.
    pub labels: &'static [&'static str],
    /// A line more about it, where the title doesn't say enough.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<&'static str>,
}

impl Description {
    /// A metric with one series, which isn't a running total.
    pub const fn new(name: &'static str, title: &'static str, unit: Unit) -> Self {
        Self {
            name,
            title,
            unit,
            total: false,
            labels: &[],
            description: None,
        }
    }

    /// With what each part of its series is.
    pub const fn labels(mut self, labels: &'static [&'static str]) -> Self {
        self.labels = labels;
        self
    }

    /// As a running total.
    pub const fn total(mut self) -> Self {
        self.total = true;
        self
    }

    /// With a line more about it.
    pub const fn described(mut self, description: &'static str) -> Self {
        self.description = Some(description);
        self
    }
}

/// The names of a table of descriptions, in its order.
pub const fn names_of<const METRICS: usize>(
    descriptions: &[Description; METRICS],
) -> [&'static str; METRICS] {
    let mut names = [""; METRICS];
    let mut at = 0;
    while at < METRICS {
        names[at] = descriptions[at].name;
        at += 1;
    }
    names
}

/// The description of a metric in a table, if it's there.
pub fn find<'a>(descriptions: &'a [Description], metric: &str) -> Option<&'a Description> {
    descriptions
        .iter()
        .find(|description| description.name == metric)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const TABLE: [Description; 2] = [
        Description::new("disk.read", "Disk reads", Unit::Bytes)
            .labels(&["mount"])
            .total()
            .described("What was read since the disk appeared."),
        Description::new("host.booted_at", "Booted at", Unit::Time),
    ];
    const NAMES: [&str; 2] = names_of(&TABLE);

    #[test]
    fn a_table_is_built_as_a_constant_and_gives_its_names_in_order() {
        assert_eq!(NAMES, ["disk.read", "host.booted_at"]);
        assert_eq!(find(&TABLE, "host.booted_at"), Some(&TABLE[1]));
        assert_eq!(find(&TABLE, "host.uptime"), None);
        assert!(TABLE[0].total && !TABLE[1].total);
        assert!(TABLE[1].labels.is_empty());
    }

    #[test]
    fn a_description_is_sent_with_its_unit_in_words_and_no_empty_description() {
        assert_eq!(
            serde_json::to_value(TABLE).unwrap(),
            json!([
                {
                    "name": "disk.read", "title": "Disk reads", "unit": "bytes",
                    "total": true, "labels": ["mount"],
                    "description": "What was read since the disk appeared.",
                },
                {
                    "name": "host.booted_at", "title": "Booted at", "unit": "time",
                    "total": false, "labels": [],
                },
            ])
        );
        assert_eq!(serde_json::to_value(Unit::YesOrNo).unwrap(), "yes_or_no");
        assert_eq!(
            serde_json::to_value(Unit::BytesPerSecond).unwrap(),
            "bytes_per_second"
        );
    }
}
