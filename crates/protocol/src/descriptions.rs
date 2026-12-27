//! What a metric is, as whoever reads it says: what a chart of it is headed, what
//! its values are, and what tells its series apart. Each collector describes its
//! own metrics beside the code that reads them, and a server reads the descriptions
//! from the crates it shares with agents, so it keeps no list of its own. A metric
//! nothing describes is shown as it was sent.

use serde::{Deserialize, Serialize};

/// What a metric's values are, as they're sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

impl Unit {
    /// Its name as it's sent, such as `bytes`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Percent => "percent",
            Self::Number => "number",
            Self::Bytes => "bytes",
            Self::BytesPerSecond => "bytes_per_second",
            Self::PerSecond => "per_second",
            Self::Seconds => "seconds",
            Self::Celsius => "celsius",
            Self::YesOrNo => "yes_or_no",
            Self::Text => "text",
            Self::Time => "time",
        }
    }

    /// The unit with this name, as [`Self::as_str`] gives it.
    pub fn parse(name: &str) -> Option<Self> {
        [
            Self::Percent,
            Self::Number,
            Self::Bytes,
            Self::BytesPerSecond,
            Self::PerSecond,
            Self::Seconds,
            Self::Celsius,
            Self::YesOrNo,
            Self::Text,
            Self::Time,
        ]
        .into_iter()
        .find(|unit| unit.as_str() == name)
    }
}

/// Whether a host's page charts a metric.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Chart {
    /// Even before anything is read, for what every agent reads.
    Always,
    /// Once something is read, as most hosts read most metrics not at all.
    WithData,
    /// Never, for what's good to alert on but not to look at, such as a line that
    /// sits at 1 all day. A yes or no, or text, is what something is now, which a
    /// chart says little of. It can still be read.
    Never,
}

/// What a metric that says whether something works calls each of its series,
/// and the metric that holds the word for the state each is in, which says far
/// more than that it isn't working.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct States {
    /// What each series is, such as `Service`.
    pub noun: &'static str,
    /// The metric that holds the word, as text, for each series this one has.
    pub metric: &'static str,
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
    /// Whether it's read an item at a time: the first part of its series is
    /// something it was told to read, such as a check or a page, and each of those
    /// is read on its own, apart from the others. So a reading of one says nothing
    /// of the others' series, where a reading of any other metric is of every
    /// series it has.
    pub per_item: bool,
    /// A line more about it, where the title doesn't say enough.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<&'static str>,
    /// Whether a host's page charts it.
    pub chart: Chart,
    /// Its series, in the order they're shown, for a metric with a fixed set of
    /// several, such as `["Memory", "Swap"]`. None for any other.
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    pub series: &'static [&'static str],
    /// For a metric that says whether each of its series works, what they are
    /// and where the word for each one's state is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub states: Option<States>,
    /// For a metric that's never sent, the CEL that works it out from others of
    /// its collector each time it's read, as a template's `value` does: such as
    /// `rate(_busy_secs) * 100`. Each name in it is another metric under the same
    /// prefix, and a running total among them is what it changed by since the
    /// reading before, so `rate(x)` is that each second. The server works it out,
    /// as agents have no CEL, and a sum that changes is then right for all the
    /// time there is. A metric whose name's last part starts with `_` is only
    /// there to work others out, so nothing lists it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<&'static str>,
}

impl Description {
    /// A metric with one series, which isn't a running total. It's charted once
    /// something is read, unless it's a yes or no, or text.
    pub const fn new(name: &'static str, title: &'static str, unit: Unit) -> Self {
        Self {
            name,
            title,
            unit,
            total: false,
            labels: &[],
            per_item: false,
            description: None,
            chart: match unit {
                Unit::YesOrNo | Unit::Text | Unit::Time => Chart::Never,
                _ => Chart::WithData,
            },
            series: &[],
            states: None,
            value: None,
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

    /// As read an item at a time, the item being the first part of its series.
    pub const fn per_item(mut self) -> Self {
        self.per_item = true;
        self
    }

    /// With a line more about it.
    pub const fn described(mut self, description: &'static str) -> Self {
        self.description = Some(description);
        self
    }

    /// Charted even before anything is read.
    pub const fn always_charted(mut self) -> Self {
        self.chart = Chart::Always;
        self
    }

    /// Charted once something is read, as a yes or no that's worth seeing over
    /// time is.
    pub const fn charted(mut self) -> Self {
        self.chart = Chart::WithData;
        self
    }

    /// Never charted.
    pub const fn not_charted(mut self) -> Self {
        self.chart = Chart::Never;
        self
    }

    /// With a fixed set of series, in the order they're shown.
    pub const fn series(mut self, series: &'static [&'static str]) -> Self {
        self.series = series;
        self
    }

    /// As saying whether each of its series, each a `noun`, works, with the word
    /// for the state each is in held by `metric`.
    pub const fn states(mut self, noun: &'static str, metric: &'static str) -> Self {
        self.states = Some(States { noun, metric });
        self
    }

    /// As worked out from others of its collector's metrics each time it's read,
    /// by this CEL, rather than sent.
    pub const fn value(mut self, cel: &'static str) -> Self {
        self.value = Some(cel);
        self
    }

    /// Whether its collector sends it, which it doesn't for one worked out when
    /// it's read.
    pub const fn is_sent(&self) -> bool {
        self.value.is_none()
    }
}

/// A table of descriptions with each read an item at a time, as every metric of
/// a collector that reads each of its items on its own is.
pub const fn all_per_item<const METRICS: usize>(
    mut descriptions: [Description; METRICS],
) -> [Description; METRICS] {
    let mut at = 0;
    while at < METRICS {
        descriptions[at] = descriptions[at].per_item();
        at += 1;
    }
    descriptions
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
    fn a_metric_is_read_an_item_at_a_time_only_if_it_says_so() {
        const CHECKS: [Description; 2] = all_per_item([
            Description::new("check.up", "Checks passing", Unit::YesOrNo).labels(&["check"]),
            Description::new("check.dns", "DNS lookup time", Unit::Seconds).labels(&["check"]),
        ]);
        assert!(CHECKS.iter().all(|description| description.per_item));
        assert_eq!(CHECKS[1].name, "check.dns");
        assert_eq!(CHECKS[1].labels, ["check"]);
        assert!(TABLE.iter().all(|description| !description.per_item));
        assert!(TABLE[1].per_item().per_item);
    }

    #[test]
    fn a_metric_is_charted_once_read_unless_it_says_or_is_a_state() {
        assert_eq!(TABLE[0].chart, Chart::WithData);
        assert_eq!(TABLE[1].chart, Chart::Never);
        let flag = Description::new("check.up", "Checks passing", Unit::YesOrNo);
        assert_eq!(flag.chart, Chart::Never);
        assert_eq!(flag.charted().chart, Chart::WithData);
        assert_eq!(TABLE[0].always_charted().chart, Chart::Always);
        assert_eq!(TABLE[0].not_charted().chart, Chart::Never);
        let usage = Description::new("memory.usage", "Memory usage", Unit::Percent)
            .labels(&["kind"])
            .series(&["Memory", "Swap"]);
        assert_eq!(usage.series, ["Memory", "Swap"]);
        assert!(TABLE[0].series.is_empty());
        let running = flag.states("Check", "check.state").states.unwrap();
        assert_eq!((running.noun, running.metric), ("Check", "check.state"));
    }

    #[test]
    fn a_metric_worked_out_when_read_is_never_sent() {
        let busy = Description::new("disk.busy", "Disk busy", Unit::Percent)
            .labels(&["mount"])
            .value("rate(_busy_secs) * 100");
        assert_eq!(busy.value, Some("rate(_busy_secs) * 100"));
        assert!(!busy.is_sent());
        assert!(TABLE.iter().all(Description::is_sent));
        assert_eq!(
            serde_json::to_value(busy).unwrap()["value"],
            "rate(_busy_secs) * 100"
        );
    }

    #[test]
    fn a_description_is_sent_with_its_unit_in_words_and_no_empty_description() {
        assert_eq!(
            serde_json::to_value(TABLE).unwrap(),
            json!([
                {
                    "name": "disk.read", "title": "Disk reads", "unit": "bytes",
                    "total": true, "labels": ["mount"], "per_item": false,
                    "description": "What was read since the disk appeared.",
                    "chart": "with_data",
                },
                {
                    "name": "host.booted_at", "title": "Booted at", "unit": "time",
                    "total": false, "labels": [], "per_item": false, "chart": "never",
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
