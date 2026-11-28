//! What every collector here says of its metrics, for a server to read: it shows
//! metrics from agents on other systems, so each table is built everywhere, even
//! where what reads its metrics isn't.
//!
//! A collector's table is in its own module, beside what it reads its metrics
//! from. The tables here are of collectors whose modules aren't built everywhere.

use maxnines_protocol::descriptions::{Description, Unit};

use crate::{counters, host, time_sync};

/// A GPU's metrics, which [`crate::gpu`] reads where it's built.
pub const GPU: [Description; 2] = [
    Description::new("gpu.usage", "GPU usage", Unit::Percent)
        .labels(&["gpu"])
        .described("How busy it is"),
    Description::new("gpu.memory", "GPU memory used", Unit::Bytes)
        .labels(&["gpu"])
        .described("The memory it's using"),
];

/// Each collector's table.
const TABLES: [&[Description]; 8] = [
    &host::HOST_DESCRIPTIONS,
    &host::CPU_DESCRIPTIONS,
    &host::MEMORY_DESCRIPTIONS,
    &host::DISK_DESCRIPTIONS,
    &host::NETWORK_DESCRIPTIONS,
    &counters::COUNTER_DESCRIPTIONS,
    &time_sync::TIME_SYNC_DESCRIPTIONS,
    &GPU,
];

/// Every metric a collector here describes, whatever system reads it. Templates'
/// aren't among them, as each template describes its own.
pub fn all() -> impl Iterator<Item = &'static Description> {
    TABLES.into_iter().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entries::testing::well_described;

    #[test]
    fn every_description_is_one_a_server_can_show_and_no_metric_has_two() {
        well_described(all());
    }
}
