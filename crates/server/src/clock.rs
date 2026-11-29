//! How far each host's clock is from the server's.
//!
//! A reading can't come as a sample, because an agent keeps samples and sends
//! them late, and what its clock said a minute ago says nothing about now. So the
//! server asks over the agent's connection, the agent answers at once, and the
//! server times the round trip. The agent's clock was read somewhere inside it,
//! so comparing with the middle is out by no more than half of it, and an answer
//! that took too long says nothing of where its clock is.
//!
//! The result is said as entries read by the server's clock, as the agent's is
//! what's in question: how far apart the clocks are, whichever is ahead, and how
//! long the answer took. An answer too slow to use, or none at all, is why how far
//! apart they are couldn't be read, until an answer that can be used comes.

use std::time::Duration;

use chrono::TimeDelta;
use maxnines_collectors::entries::Entries;
use maxnines_protocol::descriptions::{Description, Unit};
use maxnines_protocol::entries::Entry;
use tokio::time::Instant;

use crate::store::{NewSample, Said};
use crate::times::Timestamp;

/// What reads these, as a collector's name would say. No agent has a collector of
/// this name: the server reads them of every host whose agent is connected.
pub const COLLECTOR: &str = "clock";

const DIFFERENCE: &str = "clock.difference";
const ROUND_TRIP: &str = "clock.round_trip";

/// What the readings are, described here as a collector describes its metrics, as
/// nothing an agent has reads them.
pub const DESCRIPTIONS: [Description; 2] = [
    Description::new(
        DIFFERENCE,
        "Clock difference from the server",
        Unit::Seconds,
    )
    .described("How far the host's clock is from the server's, whichever is ahead"),
    Description::new(ROUND_TRIP, "Clock answer round trip", Unit::Seconds)
        .described("How long the host took to say what its clock read"),
];

/// Why a host's clock couldn't be compared, when its answer took too long.
pub const TOO_SLOW: &str = "the host took too long to say what its clock read";
/// Why a host's clock couldn't be compared, when it never answered.
pub const UNANSWERED: &str = "the host didn't say what its clock read";

/// How often each connected agent is asked. Clocks drift slowly.
pub const ASK_EVERY: Duration = Duration::from_secs(60);

/// The longest an answer can take and still be used, which keeps a reading to
/// within half a second. A slower one is asked for again.
const MAX_ROUND_TRIP: Duration = Duration::from_secs(1);

/// A question that's waiting for its answer.
pub struct Asked {
    /// Sent back with the answer, so an answer to an older question, or one
    /// nobody asked, matches nothing.
    pub nonce: String,
    /// When it was sent, by a clock that only goes forward, for timing the answer.
    sent: Instant,
    /// What the server's clock said when it was sent.
    sent_at: Timestamp,
}

impl Asked {
    pub fn new(nonce: String, now: Timestamp) -> Self {
        Self {
            nonce,
            sent: Instant::now(),
            sent_at: now,
        }
    }

    /// What an answer saying the host's clock read `host_time` means, if it's the
    /// answer to this.
    pub fn answered(&self, nonce: &str, host_time: Timestamp) -> Option<Reading> {
        (nonce == self.nonce).then(|| reading(self.sent_at, self.sent.elapsed(), host_time))
    }
}

/// How a host's clock compares with the server's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    /// How far ahead of the server's the host's clock is. Behind is negative.
    /// Nothing when the answer took too long to say where in the round trip the
    /// host's clock was read.
    pub offset: Option<TimeDelta>,
    pub round_trip: Duration,
}

/// Compares what the host said with the middle of the round trip, unless that took
/// too long to say where in it the host's clock was read.
fn reading(sent_at: Timestamp, round_trip: Duration, host_time: Timestamp) -> Reading {
    let middle = || Some(sent_at + TimeDelta::from_std(round_trip / 2).ok()?);
    let offset = match round_trip > MAX_ROUND_TRIP {
        true => None,
        false => middle().map(|middle| host_time - middle),
    };
    Reading { offset, round_trip }
}

impl Reading {
    /// What it says, as read by the server at `now`. Only how far apart the clocks
    /// are is kept, not which is ahead: either way the host's is wrong, and one
    /// number is one thing to alert on. An answer that took too long still says
    /// how long it took, which is why how far apart they are wasn't read.
    pub fn entries(self, now: Timestamp) -> Vec<Entry> {
        let mut entries = Entries::at(now, &DESCRIPTIONS);
        match self.offset {
            Some(offset) => {
                let apart = offset.abs().num_milliseconds() as f64 / 1000.0;
                entries.number(DIFFERENCE, &[], Some(apart));
            }
            None => entries.error(DIFFERENCE, &[], TOO_SLOW),
        }
        entries.number(ROUND_TRIP, &[], Some(self.round_trip.as_secs_f64()));
        entries.done()
    }
}

/// What a question that was never answered says, as of `now`: why neither how far
/// apart the clocks are nor how long an answer takes was read.
pub fn unanswered(now: Timestamp) -> Vec<Entry> {
    let mut entries = Entries::at(now, &DESCRIPTIONS);
    entries.error(DIFFERENCE, &[], UNANSWERED);
    entries.error(ROUND_TRIP, &[], UNANSWERED);
    entries.done()
}

/// What was said of a host's clock at `now`, for the writer to store under the
/// host, as these are the only readings there that its agent didn't send.
pub fn sample(host_id: &str, hostname: &str, entries: Vec<Entry>, now: Timestamp) -> NewSample {
    NewSample {
        host_id: host_id.to_string(),
        hostname: hostname.to_string(),
        time: now,
        said: Said::Entries(entries),
    }
}

#[cfg(test)]
mod tests {
    use maxnines_collectors::entries::testing::{said, time as noon};
    use serde_json::json;

    use super::*;

    fn ms(milliseconds: i64) -> TimeDelta {
        TimeDelta::milliseconds(milliseconds)
    }

    #[test]
    fn a_clock_is_compared_with_the_middle_of_the_round_trip() {
        // Asked at noon and answered 40 ms later, so it was read about 20 ms in.
        let took = Duration::from_millis(40);
        let right = reading(noon(), took, noon() + ms(20));
        assert_eq!((right.offset, right.round_trip), (Some(ms(0)), took));

        let ahead = reading(noon(), took, noon() + ms(7020));
        assert_eq!(ahead.offset, Some(ms(7000)));
        let behind = reading(noon(), took, noon() - ms(2980));
        assert_eq!(behind.offset, Some(ms(-3000)));
    }

    #[test]
    fn an_answer_that_took_too_long_is_not_compared() {
        assert!(reading(noon(), MAX_ROUND_TRIP, noon()).offset.is_some());
        let late = MAX_ROUND_TRIP + Duration::from_millis(1);
        let slow = reading(noon(), late, noon());
        assert_eq!((slow.offset, slow.round_trip), (None, late));
    }

    #[test]
    fn a_time_that_cannot_be_true_does_not_overflow() {
        let reading = reading(noon(), Duration::ZERO, Timestamp::MAX_UTC);
        assert!(reading.offset.unwrap() > TimeDelta::zero());
    }

    #[tokio::test]
    async fn only_the_answer_to_the_question_asked_counts() {
        let asked = Asked::new("this one".to_string(), noon());
        assert_eq!(asked.answered("another", noon()), None);
        assert!(asked.answered("this one", noon()).is_some());
    }

    #[test]
    fn a_reading_says_how_far_apart_and_how_long_it_took_as_the_server_read_it() {
        let round_trip = Duration::from_millis(12);
        let ahead = Reading {
            offset: Some(ms(7500)),
            round_trip,
        };
        let entries = ahead.entries(noon());
        assert_eq!(
            said(&entries),
            [
                ("clock.difference".to_string(), json!(7.5)),
                ("clock.round_trip".to_string(), json!(0.012)),
            ]
        );
        // Read by the server's clock, and of the host as a whole.
        for entry in &entries {
            assert_eq!((entry.time, entry.series.len()), (noon(), 0));
        }

        let behind = Reading {
            offset: Some(ms(-250)),
            round_trip,
        };
        assert_eq!(
            said(&behind.entries(noon()))[0],
            ("clock.difference".to_string(), json!(0.25))
        );
    }

    #[test]
    fn an_answer_too_slow_to_use_or_none_at_all_is_why_nothing_was_read() {
        let slow = Reading {
            offset: None,
            round_trip: Duration::from_secs(3),
        };
        assert_eq!(
            said(&slow.entries(noon())),
            [
                ("clock.difference".to_string(), json!({ "error": TOO_SLOW })),
                // How long it took was still read.
                ("clock.round_trip".to_string(), json!(3.0)),
            ]
        );
        assert_eq!(
            said(&unanswered(noon())),
            [
                (
                    "clock.difference".to_string(),
                    json!({ "error": UNANSWERED })
                ),
                (
                    "clock.round_trip".to_string(),
                    json!({ "error": UNANSWERED })
                ),
            ]
        );
    }

    #[test]
    fn every_entry_is_for_a_metric_described_here() {
        let slow = Reading {
            offset: None,
            round_trip: Duration::ZERO,
        };
        for entry in slow.entries(noon()).iter().chain(&unanswered(noon())) {
            let described = DESCRIPTIONS.iter().any(|one| one.name == entry.metric);
            assert!(described, "{}", entry.metric);
        }
    }
}
