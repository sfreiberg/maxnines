//! A host's watched services, and those that failed, as its collectors last read
//! them.

use anyhow::Result;
use maxnines_collectors::descriptions::SERVICE;
use maxnines_protocol::descriptions::names_of;
use serde::Serialize;
use serde_json::Value;

use super::{Reader, Said};

/// A watched service as its host's service manager last described it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WatchedService {
    pub name: String,
    pub running: bool,
    /// The service manager's word for it, when it isn't running.
    pub state: Option<String>,
}

impl WatchedService {
    fn of(service: &Value) -> Option<Self> {
        let running = service["running"].as_u64() == Some(1);
        Some(Self {
            name: service["name"].as_str()?.to_string(),
            running,
            state: service["state"]
                .as_str()
                .filter(|_| !running)
                .map(String::from),
        })
    }

    /// From what was last read of each service's metrics. A service is a series
    /// of them, and one that couldn't be asked about says why in place of its
    /// state.
    fn said(said: &Said) -> Vec<Self> {
        let service = |name: &str| {
            let series = [name];
            let running = said.flag("service.running", &series) == Some(true);
            let state = || said.text("service.state", &series);
            Self {
                name: name.to_string(),
                running,
                state: said.error(&series).or_else(state).filter(|_| !running),
            }
        };
        let services = said.items_and_failing().into_iter();
        services.map(service).collect()
    }

    /// Each service a host was last asked about: in order of name, or in its
    /// collector's order.
    pub async fn load(reader: &Reader<'_>) -> Result<Vec<Self>> {
        if let Some(said) = reader.said(&SERVICE_METRICS).await? {
            return Ok(Self::said(&said));
        }
        // Until every host says entries, one that hasn't is read from its
        // collectors' output.
        Ok(match reader.output("services").await? {
            Some(Value::Array(items)) => items.iter().filter_map(Self::of).collect(),
            _ => Vec::new(),
        })
    }
}

const SERVICE_METRICS: [&str; 2] = names_of(&SERVICE);

/// The services a host last said had stopped with an error, by name, so a count of
/// them always comes with which they are.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FailedServices {
    pub count: u64,
    pub names: Vec<String>,
    /// How many failed past the names the agent sends, which it caps.
    pub unnamed: u64,
}

impl FailedServices {
    /// From the system collector's newest reading, which only counts them on systems
    /// that have such a state, so on others there's nothing to say.
    pub fn of(output: &Value) -> Option<Self> {
        let count = output["failed_services"].as_f64()? as u64;
        let listed = output["failed_service_names"].as_str().unwrap_or_default();
        Some(Self::listed(count, listed))
    }

    /// From what was last read of how many there are and which. A system with no
    /// such state has nothing for either.
    fn said(said: &Said) -> Option<Self> {
        let count = said.count(FAILED_SERVICES, &[])?;
        let listed = said.text(FAILED_SERVICE_NAMES, &[]).unwrap_or_default();
        Some(Self::listed(count, &listed))
    }

    /// This many, which the agent names as `a, b and 3 more`.
    fn listed(count: u64, listed: &str) -> Self {
        let listed = match listed.rsplit_once(" and ") {
            Some((named, more))
                if more
                    .strip_suffix(" more")
                    .is_some_and(|more| more.parse::<u64>().is_ok()) =>
            {
                named
            }
            _ => listed,
        };
        let names: Vec<String> = listed
            .split(", ")
            .filter(|name| !name.is_empty())
            .map(String::from)
            .collect();
        Self {
            count,
            unnamed: count.saturating_sub(names.len() as u64),
            names,
        }
    }

    pub async fn load(reader: &Reader<'_>) -> Result<Option<Self>> {
        let metrics = [FAILED_SERVICES, FAILED_SERVICE_NAMES];
        if let Some(said) = reader.said(&metrics).await? {
            return Ok(Self::said(&said));
        }
        // Until every host says entries, one that hasn't is read from its
        // collectors' output.
        let output = reader.output("system").await?;
        Ok(output.as_ref().and_then(Self::of))
    }
}

const FAILED_SERVICES: &str = "system.failed_services";
const FAILED_SERVICE_NAMES: &str = "system.failed_service_names";

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn failed_services_are_named_with_how_many_went_unnamed() {
        let failed = |count: u64, names: &str| {
            let output = json!({ "failed_services": count, "failed_service_names": names });
            FailedServices::of(&output).unwrap()
        };
        let named = failed(2, "backup.timer, nginx.service");
        assert_eq!(named.names, ["backup.timer", "nginx.service"]);
        assert_eq!(named.unnamed, 0);

        let capped = failed(5, "a.service, b.service and 3 more");
        assert_eq!(capped.names, ["a.service", "b.service"]);
        assert_eq!(capped.unnamed, 3);

        // A name that only looks like the end of the list is still a name.
        let odd = failed(1, "Backup and more");
        assert_eq!(odd.names, ["Backup and more"]);

        let none = failed(0, "");
        assert!(none.names.is_empty());
        assert_eq!(none.count, 0);

        // Systems with no such state don't count them.
        assert_eq!(FailedServices::of(&json!({ "processes": 3 })), None);
    }
}
