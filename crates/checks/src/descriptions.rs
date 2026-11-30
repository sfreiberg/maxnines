//! What checks and reading a database's account say of their metrics, for a server
//! to read. A template's own metrics aren't among them, as the template describes
//! those.

use maxnines_protocol::descriptions::{Description, Unit, all_per_item};

use crate::templates::entries::ACCOUNT_DESCRIPTIONS;

/// A check's metrics, each with a series for every check. A check has the ones its
/// kind reads.
pub const CHECK: [Description; 41] = all_per_item([
    Description::new("check.up", "Checks passing", Unit::YesOrNo)
        .charted()
        .labels(&["check"]),
    Description::new("check.kind", "Check kind", Unit::Text)
        .labels(&["check"])
        .described("What kind of check it is, such as http or ping"),
    Description::new("check.error", "Check error", Unit::Text)
        .labels(&["check"])
        .described("Why a check that's down is down"),
    Description::new("check.response", "Check response time", Unit::Seconds).labels(&["check"]),
    Description::new("check.dns", "DNS lookup time", Unit::Seconds).labels(&["check"]),
    Description::new("check.connect", "Connection time", Unit::Seconds).labels(&["check"]),
    Description::new("check.tls", "TLS handshake time", Unit::Seconds).labels(&["check"]),
    Description::new("check.tls_version", "TLS version", Unit::Text).labels(&["check"]),
    Description::new("check.cert_valid", "Certificate valid", Unit::YesOrNo)
        .labels(&["check"])
        .described("Whether the certificate is one this host trusts, in date and all"),
    Description::new(
        "check.hostname_valid",
        "Certificate matches the hostname",
        Unit::YesOrNo,
    )
    .labels(&["check"]),
    Description::new(
        "check.cert_valid_from",
        "Certificate valid from",
        Unit::Time,
    )
    .labels(&["check"]),
    Description::new(
        "check.cert_valid_until",
        "Certificate valid until",
        Unit::Time,
    )
    .labels(&["check"]),
    Description::new("check.cert_days", "Certificate days left", Unit::Number).labels(&["check"]),
    Description::new("check.tls_offered", "TLS offered", Unit::YesOrNo)
        .labels(&["check"])
        .described("Whether a server asked without TLS says it can use it"),
    Description::new("check.server_version", "Server version", Unit::Text)
        .labels(&["check"])
        .described("What the server says it is"),
    Description::new("check.signed_in", "Signed in", Unit::YesOrNo)
        .labels(&["check"])
        .described("Whether the check's account could sign in"),
    Description::new("check.first_byte", "Time to first byte", Unit::Seconds).labels(&["check"]),
    Description::new("check.download", "Download time", Unit::Seconds).labels(&["check"]),
    Description::new("check.status", "HTTP status", Unit::Number)
        .not_charted()
        .labels(&["check"]),
    Description::new("check.protocol", "HTTP version", Unit::Text).labels(&["check"]),
    Description::new("check.size", "Page size", Unit::Bytes).labels(&["check"]),
    Description::new("check.compressed", "Page compressed", Unit::YesOrNo).labels(&["check"]),
    Description::new(
        "check.regex_matched",
        "Page matched its pattern",
        Unit::YesOrNo,
    )
    .labels(&["check"]),
    Description::new("check.domain_days", "Domain days left", Unit::Number).labels(&["check"]),
    Description::new("check.domain_expires_at", "Domain expires", Unit::Time).labels(&["check"]),
    Description::new("check.records", "DNS records returned", Unit::Number)
        .not_charted()
        .labels(&["check"]),
    Description::new("check.packet_loss", "Packet loss", Unit::Percent).labels(&["check"]),
    Description::new("check.rtt_min", "Fastest ping round trip", Unit::Seconds).labels(&["check"]),
    Description::new("check.rtt_max", "Slowest ping round trip", Unit::Seconds).labels(&["check"]),
    Description::new(
        "check.rtt_stddev",
        "Ping round trip deviation",
        Unit::Seconds,
    )
    .labels(&["check"])
    .described("The standard deviation of the pings' round trips"),
    Description::new("check.host_key", "SSH host key", Unit::Text).labels(&["check"]),
    Description::new("check.sign_in_methods", "SSH sign-in methods", Unit::Text)
        .labels(&["check"])
        .described("The ways of signing in the SSH server offers"),
    Description::new(
        "check.password_sign_in",
        "SSH offers password sign-in",
        Unit::YesOrNo,
    )
    .charted()
    .labels(&["check"]),
    Description::new("check.hit_rate", "Cache hit rate", Unit::Percent).labels(&["check"]),
    Description::new("check.memory_used", "Cache memory used", Unit::Bytes).labels(&["check"]),
    Description::new("check.memory_limit", "Cache memory limit", Unit::Bytes).labels(&["check"]),
    Description::new("check.evictions", "Cache evictions", Unit::Number).labels(&["check"]),
    Description::new("check.connections", "Open connections", Unit::Number).labels(&["check"]),
    Description::new("check.search", "Directory search time", Unit::Seconds).labels(&["check"]),
    Description::new("check.round_trip", "Test message round trip", Unit::Seconds)
        .labels(&["check"]),
    Description::new(
        "check.memory_usage",
        "Cache memory used of its limit",
        Unit::Percent,
    )
    .labels(&["check"]),
]);

/// The collector checks' results are from.
pub const CHECKS: &str = "checks";

/// Every metric described here, whatever reads it.
pub fn all() -> impl Iterator<Item = &'static Description> {
    CHECK.iter().chain(&ACCOUNT_DESCRIPTIONS)
}

/// What the metrics of what each database's account may do are listed under, as
/// a collector's are.
pub const ACCOUNTS: &str = "database_accounts";

/// What's described here by the collector that reads it, as
/// [`maxnines_collectors::descriptions::by_collector`] has the collectors': checks,
/// and the accounts databases are read with, which reading templates reads.
pub fn by_collector() -> impl Iterator<Item = (&'static str, &'static [Description])> {
    let tables: [(&str, &[Description]); 2] = [(CHECKS, &CHECK), (ACCOUNTS, &ACCOUNT_DESCRIPTIONS)];
    tables.into_iter()
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use maxnines_collectors::entries::testing::well_described;

    use super::*;

    #[test]
    fn every_description_is_one_a_server_can_show_and_no_metric_has_two() {
        well_described(all());
    }

    /// Each check runs on its own, and each database's account is read by the
    /// task that reads that database, so every metric here is read an item at a
    /// time, the item being the check or the database.
    #[test]
    fn every_metric_here_is_read_an_item_at_a_time() {
        for (description, item) in CHECK
            .iter()
            .map(|description| (description, "check"))
            .chain(ACCOUNT_DESCRIPTIONS.iter().map(|one| (one, "database")))
        {
            assert!(description.per_item, "{}", description.name);
            assert_eq!(description.labels[0], item, "{}", description.name);
        }
    }

    /// Every collector a config rule can name has its metrics described, here or
    /// with the collectors, and none in both, so a server can group every metric
    /// by the collector that reads it.
    #[test]
    fn every_collector_has_a_table_of_its_metrics() {
        let here: Vec<&str> = by_collector().map(|(name, _)| name).collect();
        let collectors: Vec<&str> = maxnines_collectors::descriptions::by_collector()
            .map(|(name, _)| name)
            .collect();
        for name in maxnines_protocol::COLLECTORS {
            let tables = [&here, &collectors]
                .iter()
                .filter(|names| names.contains(&name))
                .count();
            assert_eq!(tables, 1, "{name}");
        }
        assert_eq!(here, [CHECKS, ACCOUNTS]);
        assert_eq!(
            by_collector().map(|(_, table)| table.len()).sum::<usize>(),
            all().count()
        );
    }

    /// A server shows these beside the collectors', so none can be described by
    /// both.
    #[test]
    fn no_metric_is_also_described_by_a_collector() {
        let collectors: HashSet<&str> = maxnines_collectors::descriptions::all()
            .map(|description| description.name)
            .collect();
        for description in all() {
            assert!(
                !collectors.contains(description.name),
                "{}",
                description.name
            );
        }
        well_described(maxnines_collectors::descriptions::all().chain(all()));
    }
}
