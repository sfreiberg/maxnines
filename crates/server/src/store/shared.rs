//! What metrics stores have in common: how far agents can be trusted, and how stored
//! values turn back into what a collector reported.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde_json::Value;

/// Agents choose these names and how many series they have, so each is limited to
/// stop one agent filling the database or the server's memory.
pub const MAX_NAME_BYTES: usize = 512;
pub const MAX_TEXT_BYTES: usize = 2048;
pub const MAX_SERIES_PER_HOST: usize = 100_000;

/// Cut at a character boundary, as text can be anything.
pub fn shortened(text: &str) -> &str {
    if text.len() <= MAX_TEXT_BYTES {
        return text;
    }
    let mut end = MAX_TEXT_BYTES;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// The label of an entry in a map of objects, like a network interface, in what
/// collectors' output was stored as.
pub const ENTRY_LABEL: &str = "key";

/// What a number of collectors' output was stored as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataType {
    Int,
    Float,
    Bool,
    Text,
}

impl DataType {
    pub fn parse(text: &str) -> Self {
        match text {
            "int" => Self::Int,
            "bool" => Self::Bool,
            "text" => Self::Text,
            _ => Self::Float,
        }
    }
}

/// A series of a collector, as its ID, field name, data type and labels, by name.
pub type StoredSeries = (i64, String, DataType, BTreeMap<String, String>);

/// One thing a collector reported on, as its labels and its fields.
#[derive(Default)]
struct Item {
    labels: BTreeMap<String, String>,
    fields: serde_json::Map<String, Value>,
}

/// Puts a collector's latest values back together, keeping items in the order they
/// were first seen.
pub fn rebuilt_output(
    series: &[StoredSeries],
    numbers: &HashMap<i64, f64>,
    texts: &HashMap<i64, String>,
) -> Option<Value> {
    // An item with no number in the latest sample wasn't in it. Each item is one set
    // of labels, all of them together.
    let current: HashSet<&BTreeMap<String, String>> = series
        .iter()
        .filter(|(id, ..)| numbers.contains_key(id))
        .map(|(_, _, _, labels)| labels)
        .collect();

    let mut items: BTreeMap<&BTreeMap<String, String>, (i64, Item)> = BTreeMap::new();
    let current_series = series
        .iter()
        .filter(|(.., labels)| current.contains(labels));
    for (id, field, data_type, labels) in current_series {
        let value = match (numbers.get(id), texts.get(id)) {
            (Some(number), _) => stored_number(*number, *data_type),
            (None, Some(text)) => Value::from(text.clone()),
            (None, None) => continue,
        };
        let (first, item) = items.entry(labels).or_insert_with(|| {
            let item = Item {
                labels: labels.clone(),
                ..Item::default()
            };
            (*id, item)
        });
        *first = (*first).min(*id);
        item.fields.insert(field.clone(), value);
    }
    if items.is_empty() {
        return None;
    }

    let mut items: Vec<(i64, Item)> = items.into_values().collect();
    items.sort_by_key(|(first, _)| *first);
    if items.len() == 1 && items[0].1.labels.is_empty() {
        return items.pop().map(|(_, item)| Value::Object(item.fields));
    }
    let rebuilt = items.into_iter().map(|(_, mut item)| {
        for (name, value) in item.labels {
            item.fields.insert(name, Value::from(value));
        }
        Value::Object(item.fields)
    });
    Some(Value::Array(rebuilt.collect()))
}

/// Whole numbers come back as whole numbers, as agents sent them.
fn stored_number(number: f64, data_type: DataType) -> Value {
    const LARGEST_EXACT: f64 = 9_007_199_254_740_992.0;
    if data_type == DataType::Bool {
        Value::from(number != 0.0)
    } else if number.fract() == 0.0 && number.abs() < LARGEST_EXACT {
        Value::from(number as i64)
    } else {
        Value::from(number)
    }
}
