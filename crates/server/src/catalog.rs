//! Every metric there is to read: the ones named or described in code, which
//! [`crate::metrics`] has, and those of each template, which change as templates do.
//!
//! [`crate::models::Database`] keeps the catalog, and makes it again whenever a
//! template is saved, imported, turned on or off or deleted, so nothing needs a
//! restart. Everything that reads metrics asks it rather than the fixed list.

use std::collections::HashMap;
use std::sync::{Arc, PoisonError, RwLock};

use maxnines_protocol::templates::Template;
use tracing::warn;

use crate::metrics::{self, Metric, StoredKind};

/// The metrics there are, by name.
#[derive(Debug, Clone)]
pub struct Catalog {
    /// The ones named in code first, then each template's, in the order they're
    /// written.
    metrics: Vec<Arc<Metric>>,
    by_name: HashMap<String, Arc<Metric>>,
    /// Metrics of templates and of their queries and counters that are turned off.
    /// Nothing lists, charts or keeps them, but a condition that names one can
    /// still be read, and finds no readings.
    off: HashMap<String, Arc<Metric>>,
    /// Metrics that are only there for others of a template or collector to be
    /// worked out from. They're stored, so a store asks how, and nothing else
    /// finds them.
    hidden: HashMap<String, Arc<Metric>>,
}

impl Default for Catalog {
    fn default() -> Self {
        Self::built_in()
    }
}

impl Catalog {
    /// Only the metrics named in code.
    pub fn built_in() -> Self {
        let (hidden, metrics): (Vec<Arc<Metric>>, Vec<Arc<Metric>>) = metrics::built_in()
            .iter()
            .cloned()
            .partition(|metric| metric.is_hidden());
        let named = |metrics: &[Arc<Metric>]| {
            let metrics = metrics.iter();
            metrics
                .map(|metric| (metric.name.clone(), metric.clone()))
                .collect()
        };
        Self {
            by_name: named(&metrics),
            metrics,
            off: HashMap::new(),
            hidden: named(&hidden),
        }
    }

    /// The metrics named in code and those of these templates, each as it runs:
    /// with `enabled` saying whether it and each of its parts is on.
    pub fn with_templates<'a>(templates: impl IntoIterator<Item = &'a Template>) -> Self {
        let mut catalog = Self::built_in();
        for template in templates {
            catalog.add(template);
        }
        catalog
    }

    /// This catalog with a template's metrics as the template says them, in place
    /// of any it had under that key, for checking a template before it's saved.
    /// Every part counts, on or off, as an alert can be about one that's turned on
    /// later.
    pub fn with_template(&self, template: &Template) -> Self {
        let mut catalog = self.clone();
        let theirs = |metric: &Arc<Metric>| metric.template.as_deref() == Some(&template.key);
        catalog.metrics.retain(|metric| !theirs(metric));
        catalog.by_name.retain(|_, metric| !theirs(metric));
        catalog.off.retain(|_, metric| !theirs(metric));
        catalog.hidden.retain(|_, metric| !theirs(metric));
        for (metric, _) in crate::templates::metrics_of(template) {
            catalog.insert(metric, true);
        }
        catalog
    }

    /// The metrics named in code and these, each as given, for tests of what a
    /// metric's description says of how it's stored.
    #[cfg(test)]
    pub fn with_metrics(metrics: impl IntoIterator<Item = Metric>) -> Self {
        let mut catalog = Self::built_in();
        for metric in metrics {
            catalog.insert(metric, true);
        }
        catalog
    }

    fn add(&mut self, template: &Template) {
        for (metric, on) in crate::templates::metrics_of(template) {
            self.insert(metric, on);
        }
    }

    fn insert(&mut self, metric: Metric, on: bool) {
        // Saving a template refuses a key MaxNines' own metrics or collectors are
        // named by, so this is one an upgrade has taken since.
        if metric
            .template
            .as_deref()
            .is_some_and(|key| metrics::taken().contains(key))
        {
            warn!(
                metric = metric.name,
                "a template's key is what built-in metrics start with, so its metrics aren't read"
            );
            return;
        }
        let metric = Arc::new(metric);
        if metric.is_hidden() {
            self.hidden.insert(metric.name.clone(), metric);
            return;
        }
        if on {
            self.by_name.insert(metric.name.clone(), metric.clone());
            self.metrics.push(metric);
        } else {
            self.off.insert(metric.name.clone(), metric);
        }
    }

    /// Every metric that's read, in the catalog's order. Those of templates and
    /// parts that are turned off are left out.
    pub fn all(&self) -> &[Arc<Metric>] {
        &self.metrics
    }

    /// The metrics there are to choose from for a chart, a calculation or a
    /// condition, in the catalog's order: those with numbers, which text hasn't.
    pub fn numbers(&self) -> impl Iterator<Item = &Arc<Metric>> {
        self.metrics.iter().filter(|metric| metric.has_numbers())
    }

    /// A metric that's read, by its full name.
    pub fn find(&self, name: &str) -> Option<&Arc<Metric>> {
        self.by_name.get(name)
    }

    /// A metric a condition can name: one that's read, or one that would be if its
    /// template, query or counters were turned on.
    pub fn find_known(&self, name: &str) -> Option<&Arc<Metric>> {
        self.find(name).or_else(|| self.off.get(name))
    }

    /// What describes the metric stored under this name, if anything does: one
    /// that's read, one that's turned off, or one that's hidden. It's what a store
    /// asks how a metric is stored, as a hidden one is stored like any other.
    pub fn described(&self, name: &str) -> Option<&Arc<Metric>> {
        self.find_known(name).or_else(|| self.hidden.get(name))
    }

    /// Whether anything describes a metric of this name. One nothing describes is
    /// read as [`Self::raw`] has it.
    pub fn describes(&self, name: &str) -> bool {
        self.described(name).is_some()
    }

    /// A metric nothing describes, to read as it was said, as
    /// [`metrics::raw`] makes it.
    pub fn raw(name: &str, kind: Option<StoredKind>) -> Option<Metric> {
        metrics::raw(name, kind)
    }

    /// The metrics of one template, on or off, in no particular order.
    pub fn of_template<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a Arc<Metric>> {
        let theirs = move |metric: &&Arc<Metric>| metric.template.as_deref() == Some(key);
        self.metrics
            .iter()
            .filter(theirs)
            .chain(self.off.values().filter(theirs))
    }
}

/// The catalog as it is now, shared by everything that reads metrics, and replaced
/// whole when templates change.
#[derive(Debug, Clone, Default)]
pub struct SharedCatalog(Arc<RwLock<Arc<Catalog>>>);

impl SharedCatalog {
    pub fn get(&self) -> Arc<Catalog> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn set(&self, catalog: Catalog) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(catalog);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names<'a>(metrics: impl Iterator<Item = &'a Arc<Metric>>) -> Vec<&'a str> {
        metrics.map(|metric| metric.name.as_str()).collect()
    }

    #[test]
    fn what_is_only_described_is_listed_and_text_is_not_there_to_choose() {
        let catalog = Catalog::built_in();
        let all = names(catalog.all().iter());
        let numbers = names(catalog.numbers());
        // Named in code, and only described: a number, a yes or no, and text.
        for name in ["cpu.usage", "memory.total", "check.cert_valid"] {
            assert!(all.contains(&name) && numbers.contains(&name), "{name}");
        }
        for name in ["smart.model", "service.state", "host.booted_at"] {
            assert!(all.contains(&name), "{name}");
            assert!(!numbers.contains(&name), "{name}");
            assert!(catalog.find(name).is_some(), "{name}");
        }
        // In the catalog's order.
        let kept: Vec<&str> = all
            .iter()
            .copied()
            .filter(|name| numbers.contains(name))
            .collect();
        assert_eq!(kept, numbers);
    }
}
