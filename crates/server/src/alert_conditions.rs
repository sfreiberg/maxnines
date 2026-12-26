//! What alert rules watch for: a warning and a critical condition, each CEL over
//! metrics by their catalog names, such as `disk.usage > 90`. A rule about hosts has
//! its conditions worked out for each host, and for each disk, interface or service
//! where its metrics have one series for each. A rule with a calculation has its
//! conditions worked out on each line of the calculation, as `value`.
//!
//! A metric can also be asked whether its host says it can't read it, with
//! `failing()`, and how long ago it was read, with `age()`.
//!
//! The `cel` crate doesn't check types, so conditions are read here when they're saved:
//! every name against the catalog, and a run on made-up values of the right types,
//! so a typing mistake, or a length of time compared with a number, is said then
//! rather than never alerting.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, LazyLock};

use anyhow::{Result, anyhow, bail, ensure};
use cel::common::ast::{CallExpr, EntryExpr, Expr, IdedExpr, LiteralValue, operators};
use cel::extractors::Arguments;
use cel::{Context as CelContext, ExecutionError, Program, Value as CelValue};
use chrono::TimeDelta;

use crate::catalog::Catalog;
use crate::cel_env::{FUNCTIONS, add_sums, fraction_sum};
use crate::metrics::{self, Kind, Metric, Unit};

/// What the database column holds, with room to spare for anyone's condition.
pub const MAX_CONDITION_LEN: usize = 2000;

/// The functions conditions have beside CEL's own: sizes in binary units, and where
/// a metric is heading.
const SIZES: [(&str, f64); 4] = [
    ("kib", 1024.0),
    ("mib", 1024.0 * 1024.0),
    ("gib", 1024.0 * 1024.0 * 1024.0),
    ("tib", 1024.0 * 1024.0 * 1024.0 * 1024.0),
];
const FORECAST: &str = "forecast";
const FAILING: &str = "failing";
const AGE: &str = "age";

/// The names conditions can use beside metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Variable {
    /// What the host's agent reports about it, such as `facts.os.family`.
    Facts,
    /// Whether the host is connected.
    Online,
    /// Whether a connected host's samples are arriving.
    Reporting,
    /// The hostname. It isn't `host`, which some metrics' names start with, so
    /// `host.uptime` can be shown in a summary as well.
    Hostname,
    /// The series being looked at, such as a disk's mount point, or empty.
    Series,
    /// The calculated value, for a rule with a calculation.
    Value,
}

impl Variable {
    pub const ALL: [Self; 6] = [
        Self::Facts,
        Self::Online,
        Self::Reporting,
        Self::Hostname,
        Self::Series,
        Self::Value,
    ];

    /// What it is, in a few words.
    pub fn describe(self) -> &'static str {
        match self {
            Self::Facts => "what the host's agent reports about it",
            Self::Online => "whether the host is connected",
            Self::Reporting => "whether a connected host's samples are arriving",
            Self::Hostname => "the hostname",
            Self::Series => "the series being looked at",
            Self::Value => "a calculation's value",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Facts => "facts",
            Self::Online => "online",
            Self::Reporting => "reporting",
            Self::Hostname => "hostname",
            Self::Series => "series",
            Self::Value => "value",
        }
    }
}

/// What a condition is worked out over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Each host, with its metrics by name.
    Hosts,
    /// Each line of a calculation across hosts, as `value`.
    Calculation,
}

/// What a condition asks of a metric it uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wants {
    /// Its reading.
    Value,
    /// Where it's heading, in `forecast()`.
    Forecast,
    /// Whether its host says it can't read it, in `failing()`.
    Failing,
    /// How long ago it was read, in `age()`.
    Age,
}

impl Wants {
    /// What it's bound as: a metric's reading under the metric's name, and
    /// anything else under a name nobody can type, as it isn't one.
    pub fn bound_as(self, metric: &str) -> String {
        match self {
            Self::Value => metric.to_string(),
            Self::Forecast => format!("{FORECAST}:{metric}"),
            Self::Failing => format!("{FAILING}:{metric}"),
            Self::Age => format!("{AGE}:{metric}"),
        }
    }
}

/// A metric as a condition uses it.
#[derive(Debug, Clone, PartialEq)]
pub struct MetricUse {
    pub metric: Arc<Metric>,
    /// Its name as the condition writes it, which for a template's own can be
    /// its short one, `lag` for `postgres.lag`.
    pub written: String,
    /// Picked out with brackets, `cpu.load['5 minutes']`, so it's a map of each
    /// series to its value rather than one value.
    pub bracketed: bool,
    /// The series the brackets pick, when it's written out.
    pub picked: Option<String>,
    pub wants: Wants,
}

/// Where a condition's names are looked up: the metrics there are, and for a
/// template's alert, the template whose metrics it can use by their short names,
/// `lag` for `postgres.lag`.
#[derive(Debug, Clone, Copy)]
pub struct Names<'a> {
    pub catalog: &'a Catalog,
    pub template: Option<&'a str>,
}

#[cfg(test)]
impl Names<'static> {
    /// Only the metrics named in code, for tests that have no templates.
    pub fn built_in() -> Self {
        static BUILT_IN: LazyLock<Catalog> = LazyLock::new(Catalog::built_in);
        Self::of(&BUILT_IN)
    }
}

impl<'a> Names<'a> {
    /// For a rule that isn't a template's.
    pub fn of(catalog: &'a Catalog) -> Self {
        Self {
            catalog,
            template: None,
        }
    }

    /// The metric a dotted name means: the template's own by its short name first,
    /// then any by its full name.
    fn find(&self, name: &[String]) -> Option<&'a Arc<Metric>> {
        if let (Some(template), [short]) = (self.template, name)
            && let Some(own) = self.catalog.find_known(&format!("{template}.{short}"))
        {
            return Some(own);
        }
        self.catalog.find_known(&name.join("."))
    }

    /// The metric a name starts with, the longest that fits, and how many of its
    /// parts that takes.
    fn metric_in(&self, name: &[String]) -> Option<(&'a Arc<Metric>, usize)> {
        (1..=name.len())
            .rev()
            .find_map(|parts| Some((self.find(&name[..parts])?, parts)))
    }

    /// The name closest to a mistyped one: a short name of the template's own, or
    /// any metric's full name.
    fn closest(&self, name: &str) -> Option<String> {
        let prefix = self.template.map(|template| format!("{template}."));
        let own = self
            .template
            .into_iter()
            .flat_map(|template| self.catalog.of_template(template))
            .filter_map(|metric| metric.name.strip_prefix(prefix.as_deref()?));
        let all = self.catalog.all().iter().map(|metric| metric.name.as_str());
        own.map(|name| (0, name))
            .chain(all.map(|name| (1, name)))
            .map(|(order, known)| (strsim::levenshtein(name, known), order, known))
            .filter(|(distance, ..)| *distance <= 3)
            .min()
            .map(|(_, _, closest)| closest.to_string())
    }
}

/// A condition, read and ready to work out.
#[derive(Debug, Clone)]
pub struct Condition {
    text: String,
    /// The condition with every metric named as it's bound.
    expr: IdedExpr,
    uses: Vec<MetricUse>,
    variables: BTreeSet<Variable>,
}

impl PartialEq for Condition {
    fn eq(&self, other: &Self) -> bool {
        self.text == other.text
    }
}

/// Whether a function is one of CEL's operators, which are written as symbols.
fn is_operator(name: &str) -> bool {
    name.starts_with('_')
        || name.starts_with('@')
        || name == operators::LOGICAL_NOT
        || name == operators::NEGATE
}

/// The dotted name an expression spells, such as `disk.usage`, if it is one.
fn name_of(expr: &Expr) -> Option<Vec<String>> {
    match expr {
        Expr::Ident(name) => Some(vec![name.clone()]),
        Expr::Select(select) if !select.test => {
            let mut name = name_of(&select.operand.expr)?;
            name.push(select.field.clone());
            Some(name)
        }
        _ => None,
    }
}

fn string_literal(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Literal(LiteralValue::String(text)) => Some(text.inner().to_string()),
        _ => None,
    }
}

/// Reads a condition's names, binding each metric under its own name.
struct Reader<'a> {
    scope: Scope,
    names: Names<'a>,
    uses: Vec<MetricUse>,
    variables: BTreeSet<Variable>,
    functions: BTreeSet<String>,
    /// Names a macro such as `exists` brings in.
    locals: Vec<String>,
}

impl Reader<'_> {
    fn use_metric(&mut self, used: MetricUse) -> Result<()> {
        ensure!(
            self.scope == Scope::Hosts,
            "a rule with a calculation watches the calculated value, like value > 80, not {}",
            used.written
        );
        self.uses.push(used);
        Ok(())
    }

    fn read(&mut self, expr: &mut IdedExpr) -> Result<()> {
        if let Some(name) = name_of(&expr.expr) {
            return self.name(expr, &name);
        }
        match &mut expr.expr {
            // has(), or a field of something that isn't a name.
            Expr::Select(select) => self.read(&mut select.operand),
            Expr::Call(_) => self.call(expr),
            Expr::Comprehension(comprehension) => {
                self.read(&mut comprehension.iter_range)?;
                self.read(&mut comprehension.accu_init)?;
                let before = self.locals.len();
                self.locals.push(comprehension.iter_var.clone());
                self.locals.extend(comprehension.iter_var2.clone());
                self.locals.push(comprehension.accu_var.clone());
                let read = [
                    &mut comprehension.loop_cond,
                    &mut comprehension.loop_step,
                    &mut comprehension.result,
                ]
                .into_iter()
                .try_for_each(|part| self.read(part));
                self.locals.truncate(before);
                read
            }
            Expr::List(list) => list
                .elements
                .iter_mut()
                .try_for_each(|item| self.read(item)),
            Expr::Map(map) => map
                .entries
                .iter_mut()
                .try_for_each(|entry| self.entry(&mut entry.expr)),
            Expr::Struct(made) => made
                .entries
                .iter_mut()
                .try_for_each(|entry| self.entry(&mut entry.expr)),
            Expr::Literal(_) | Expr::Unspecified | Expr::Ident(_) => Ok(()),
        }
    }

    fn entry(&mut self, entry: &mut EntryExpr) -> Result<()> {
        match entry {
            EntryExpr::MapEntry(entry) => {
                self.read(&mut entry.key)?;
                self.read(&mut entry.value)
            }
            EntryExpr::StructField(field) => self.read(&mut field.value),
        }
    }

    fn name(&mut self, expr: &mut IdedExpr, name: &[String]) -> Result<()> {
        if self.locals.contains(&name[0]) {
            return Ok(());
        }
        let whole = name.join(".");
        if let Some((metric, parts)) = self.names.metric_in(name) {
            ensure!(
                parts == name.len(),
                "{} has no part called {:?}",
                metric.name,
                name[parts..].join(".")
            );
            self.use_metric(MetricUse {
                metric: metric.clone(),
                written: whole,
                bracketed: false,
                picked: None,
                wants: Wants::Value,
            })?;
            expr.expr = Expr::Ident(metric.name.clone());
            return Ok(());
        }
        let variable = Variable::ALL
            .into_iter()
            .find(|variable| variable.name() == name[0])
            .filter(|variable| *variable == Variable::Facts || name.len() == 1);
        match (variable, self.scope) {
            (Some(Variable::Value), Scope::Hosts) => bail!(
                "value is for a rule with a calculation; here, use the metric's name, like disk.usage > 90"
            ),
            (Some(Variable::Value), Scope::Calculation) | (Some(_), Scope::Hosts) => {
                self.variables.extend(variable);
                Ok(())
            }
            (Some(_), Scope::Calculation) => bail!(
                "a rule with a calculation watches the calculated value, like value > 80, not {whole}"
            ),
            (None, _) => match self.names.closest(&whole) {
                Some(closest) => bail!("there's no metric called {whole}: did you mean {closest}?"),
                None => bail!(
                    "{whole} isn't a metric or anything else a condition knows: it can use metrics by their names, facts, online, reporting, hostname and series"
                ),
            },
        }
    }

    /// The metric an expression names, by itself or picked out with brackets, and
    /// whether it's bracketed.
    fn metric_named(&self, expr: &Expr) -> Option<(Arc<Metric>, String, bool)> {
        let (target, bracketed) = match expr {
            Expr::Call(call) if is_index(call) => (&call.args[0].expr, true),
            other => (other, false),
        };
        let name = name_of(target)?;
        if self.locals.contains(&name[0]) {
            return None;
        }
        Some((self.names.find(&name)?.clone(), name.join("."), bracketed))
    }

    /// Binds a metric written by itself or picked out with brackets, as what's
    /// wanted of it. False if it isn't a metric.
    fn metric_argument(&mut self, expr: &mut IdedExpr, wants: Wants) -> Result<bool> {
        let Some((metric, written, bracketed)) = self.metric_named(&expr.expr) else {
            return Ok(false);
        };
        let picked = match &expr.expr {
            Expr::Call(call) if bracketed => string_literal(&call.args[1].expr),
            _ => None,
        };
        let fixed = metric.fixed_series();
        if let (false, Some(picked)) = (fixed.is_empty(), &picked) {
            ensure!(
                fixed.contains(&picked.as_str()),
                "{} has no series called {picked:?}: it has {}",
                metric.name,
                parts_of(&fixed)
            );
        }
        let bound = Expr::Ident(wants.bound_as(&metric.name));
        self.use_metric(MetricUse {
            metric,
            written,
            bracketed,
            picked,
            wants,
        })?;
        match &mut expr.expr {
            Expr::Call(call) if bracketed => {
                call.args[0].expr = bound;
                self.read(&mut call.args[1])?;
            }
            _ => expr.expr = bound,
        }
        Ok(true)
    }

    fn call(&mut self, expr: &mut IdedExpr) -> Result<()> {
        if self.metric_argument(expr, Wants::Value)? {
            return Ok(());
        }
        let Expr::Call(call) = &mut expr.expr else {
            return Ok(());
        };
        if call.func_name == FORECAST && call.target.is_none() {
            ensure!(
                self.scope == Scope::Hosts,
                "forecast() is for a host's metrics, not a calculation"
            );
            let usage = "forecast() takes a metric and how far ahead, like forecast(disk.usage, duration('4h'))";
            ensure!(call.args.len() == 2, "{usage}");
            ensure!(
                self.metric_argument(&mut call.args[0], Wants::Forecast)?,
                "{usage}"
            );
            self.functions.insert(FORECAST.to_string());
            return self.read(&mut call.args[1]);
        }
        // What's asked of a metric that's a value of its own: the call becomes the
        // value, bound for each series as the metric's reading is.
        let asked = match call.func_name.as_str() {
            FAILING => Some((
                Wants::Failing,
                "failing() takes a metric, like failing(check.up) or failing(check.up['www'])",
            )),
            AGE => Some((
                Wants::Age,
                "age() takes a metric, like age(updates.pending) > duration('2d')",
            )),
            _ => None,
        };
        if let (Some((wants, usage)), None) = (asked, &call.target) {
            ensure!(
                self.scope == Scope::Hosts,
                "{}() is for a host's metrics, not a calculation",
                call.func_name
            );
            ensure!(call.args.len() == 1, "{usage}");
            let mut metric = call.args[0].clone();
            ensure!(self.metric_argument(&mut metric, wants)?, "{usage}");
            *expr = metric;
            return Ok(());
        }
        if !is_operator(&call.func_name) {
            self.functions.insert(call.func_name.clone());
        }
        if let Some(target) = &mut call.target {
            self.read(target)?;
        }
        call.args.iter_mut().try_for_each(|arg| self.read(arg))?;
        fraction_sum(call);
        Ok(())
    }
}

/// Whether a call picks something out with brackets.
fn is_index(call: &CallExpr) -> bool {
    call.target.is_none()
        && call.args.len() == 2
        && matches!(
            call.func_name.as_str(),
            operators::INDEX | operators::OPT_INDEX
        )
}

/// A metric's fixed series, for saying which there are.
fn parts_of(series: &[&str]) -> String {
    let names: Vec<String> = series.iter().map(|name| format!("'{name}'")).collect();
    names.join(", ")
}

fn number_of(value: &CelValue) -> Option<f64> {
    match value {
        CelValue::Int(number) => Some(*number as f64),
        CelValue::UInt(number) => Some(*number as f64),
        CelValue::Float(number) => Some(*number),
        _ => None,
    }
}

/// A number of seconds as CEL's length of time, to the nanosecond.
fn duration(secs: f64) -> CelValue {
    let nanos = (secs * 1e9).round();
    let nanos = nanos.clamp(i64::MIN as f64, i64::MAX as f64) as i64;
    CelValue::Duration(TimeDelta::nanoseconds(nanos))
}

fn seconds_of(value: &CelValue) -> Option<f64> {
    match value {
        CelValue::Duration(length) => Some(length.as_seconds_f64()),
        _ => None,
    }
}

/// A host's facts as conditions see them. A host with none has none, rather than
/// nothing at all, so a fact it lacks is missing like any other.
pub fn facts_value(facts: &serde_json::Value) -> CelValue {
    match facts {
        serde_json::Value::Object(_) => cel::to_value(facts).unwrap_or(CelValue::Null),
        _ => CelValue::Map(HashMap::<String, CelValue>::new().into()),
    }
}

/// A reading as a condition sees it: a length of time for a metric in seconds, so
/// it's compared with `duration('5m')`, true or false for a template's yes or no,
/// and a number otherwise.
pub fn bind_value(kind: Kind, value: f64) -> CelValue {
    match kind {
        Kind::Seconds => duration(value),
        Kind::Flag => CelValue::Bool(value != 0.0),
        Kind::Number | Kind::Unknown => CelValue::Float(value),
    }
}

/// What a value in a unit is to a condition.
pub fn kind_of_unit(unit: Unit) -> Kind {
    match unit {
        Unit::Seconds => Kind::Seconds,
        _ => Kind::Number,
    }
}

/// A forecast's starting point: the value now, and how much it changes each second.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Heading {
    pub value: f64,
    pub slope_per_sec: f64,
}

fn heading_value(kind: Kind, heading: Heading) -> CelValue {
    let fields: HashMap<String, CelValue> = HashMap::from([
        ("value".to_string(), CelValue::Float(heading.value)),
        ("slope".to_string(), CelValue::Float(heading.slope_per_sec)),
        ("seconds".to_string(), CelValue::Bool(kind == Kind::Seconds)),
    ]);
    fields.into()
}

/// `forecast(metric, ahead)`: where the metric will be after `ahead` if it carries on
/// the way it's been going.
fn forecast(Arguments(args): Arguments) -> Result<CelValue, ExecutionError> {
    let wrong = || {
        ExecutionError::function_error(
            FORECAST,
            "it takes a metric and how far ahead, like forecast(disk.usage, duration('4h'))",
        )
    };
    let [CelValue::Map(heading), ahead] = args.as_slice() else {
        return Err(wrong());
    };
    let ahead = seconds_of(ahead).ok_or_else(|| {
        ExecutionError::function_error(
            FORECAST,
            "how far ahead has to be a duration, like duration('4h')",
        )
    })?;
    let field = |name: &str| heading.map.get(&cel::objects::Key::from(name)).cloned();
    let (Some(CelValue::Float(value)), Some(CelValue::Float(slope)), Some(CelValue::Bool(secs))) =
        (field("value"), field("slope"), field("seconds"))
    else {
        return Err(wrong());
    };
    let then = value + slope * ahead;
    Ok(if secs {
        duration(then)
    } else {
        CelValue::Float(then)
    })
}

fn size(name: &'static str, factor: f64, args: &[CelValue]) -> Result<CelValue, ExecutionError> {
    match args {
        [count] => number_of(count)
            .map(|count| CelValue::Float(count * factor))
            .ok_or_else(|| ExecutionError::function_error(name, "it takes a number")),
        _ => Err(ExecutionError::function_error(name, "it takes one number")),
    }
}

/// The functions conditions have, made once, as making them takes far longer than
/// working a condition out. Each working out binds its values in a scope of its own
/// under this one.
static BASE: LazyLock<CelContext<'static, 'static>> = LazyLock::new(|| {
    let mut context = CelContext::with_env(FUNCTIONS.clone());
    for (name, factor) in SIZES {
        // The names aren't CEL's own, so adding them can't fail.
        let _ = context.add_function(name, move |Arguments(args): Arguments| {
            size(name, factor, &args)
        });
    }
    let _ = context.add_function(FORECAST, forecast);
    add_sums(&mut context);
    context
});

/// Whether CEL, or what's added here, has a function by this name, called either way.
pub fn is_function(name: &str) -> bool {
    let null = IdedExpr {
        id: 0,
        expr: Expr::Literal(LiteralValue::Null),
    };
    [None, Some(Box::new(null))].into_iter().any(|target| {
        let call = IdedExpr {
            id: 0,
            expr: Expr::Call(CallExpr {
                func_name: name.to_string(),
                target,
                args: Vec::new(),
            }),
        };
        !matches!(
            BASE.resolve(&call),
            Err(ExecutionError::UndeclaredReference(_))
        )
    })
}

impl Condition {
    /// Reads a condition, refusing one that isn't CEL, uses a name nothing has, or
    /// uses a metric in a way that can't work.
    pub fn compile(text: &str, scope: Scope, names: &Names) -> Result<Self> {
        ensure!(!text.trim().is_empty(), "a condition can't be empty");
        ensure!(
            text.len() <= MAX_CONDITION_LEN,
            "a condition can be up to {MAX_CONDITION_LEN} characters"
        );
        let program = Program::compile(text).map_err(|error| anyhow!("{error}"))?;
        let mut expr = program.expression().clone();
        let mut reader = Reader {
            scope,
            names: *names,
            uses: Vec::new(),
            variables: BTreeSet::new(),
            functions: BTreeSet::new(),
            locals: Vec::new(),
        };
        reader.read(&mut expr)?;
        if let Some(unknown) = reader.functions.iter().find(|name| !is_function(name)) {
            bail!("there's no function called {unknown}");
        }
        Ok(Self {
            text: text.to_string(),
            expr,
            uses: reader.uses,
            variables: reader.variables,
        })
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    /// Each time it uses a metric, in the order they're written.
    pub fn uses(&self) -> &[MetricUse] {
        &self.uses
    }

    pub fn uses_variable(&self, variable: Variable) -> bool {
        self.variables.contains(&variable)
    }

    /// Whether it's true. Anything else, such as an error from a fact a host doesn't
    /// have, isn't.
    pub fn holds(&self, bindings: &Bindings) -> bool {
        matches!(bindings.0.resolve(&self.expr), Ok(CelValue::Bool(true)))
    }

    /// The level to draw across a chart of what it watches, for a condition that
    /// only compares one metric, or a calculation's value, with a number or length
    /// of time, such as `disk.usage > 90`.
    pub fn threshold(&self) -> Option<Threshold> {
        let Expr::Call(call) = &self.expr.expr else {
            return None;
        };
        let compares = matches!(
            call.func_name.as_str(),
            operators::GREATER
                | operators::GREATER_EQUALS
                | operators::LESS
                | operators::LESS_EQUALS
        );
        if !compares || call.target.is_some() || call.args.len() != 2 || self.uses.len() > 1 {
            return None;
        }
        let used = self.uses.first().filter(|used| used.wants == Wants::Value);
        let watched = |expr: &IdedExpr| match (&expr.expr, used) {
            (Expr::Ident(name), Some(used)) if !used.bracketed && used.metric.name == *name => {
                Some((Some(used.metric.name.clone()), None))
            }
            (Expr::Ident(name), None) if name == Variable::Value.name() => Some((None, None)),
            (Expr::Call(call), Some(used)) if call.func_name == operators::INDEX => {
                matches!(&call.args[0].expr, Expr::Ident(name) if *name == used.metric.name)
                    .then(|| (Some(used.metric.name.clone()), used.picked.clone()))
            }
            _ => None,
        };
        let level = |expr: &IdedExpr| {
            let literal = match &expr.expr {
                Expr::Literal(_) => true,
                Expr::Call(call) => {
                    (call.func_name == "duration" && call.args.len() == 1)
                        && matches!(call.args[0].expr, Expr::Literal(LiteralValue::String(_)))
                        || (call.func_name == operators::NEGATE
                            && matches!(call.args[0].expr, Expr::Literal(_)))
                }
                _ => false,
            };
            if !literal {
                return None;
            }
            let value = BASE.resolve(expr).ok()?;
            number_of(&value).or_else(|| seconds_of(&value))
        };
        let ((metric, picked), level) = match (&call.args[0], &call.args[1]) {
            (watched_side, number) if watched(watched_side).is_some() => {
                (watched(watched_side)?, level(number)?)
            }
            (number, watched_side) => (watched(watched_side)?, level(number)?),
        };
        Some(Threshold {
            metric,
            picked,
            level,
        })
    }
}

/// A level to draw across a chart, and what it's a level of.
#[derive(Debug, Clone, PartialEq)]
pub struct Threshold {
    /// The metric, or none for a calculation's value.
    pub metric: Option<String>,
    /// The series picked out with brackets, if one is.
    pub picked: Option<String>,
    pub level: f64,
}

/// One metric's newest values on a host, as a condition sees them.
#[derive(Debug, Clone, PartialEq)]
pub enum Values<T> {
    /// The value for the series being looked at.
    One(T),
    /// Every series' value, for a metric picked out with brackets.
    Each(BTreeMap<String, T>),
}

/// Everything one working out of a rule's conditions sees.
pub struct Inputs<'a> {
    /// The host's facts, made ready for CEL once for all its series. Null when no
    /// condition uses them.
    pub facts: CelValue,
    pub hostname: &'a str,
    pub series: &'a str,
    pub online: bool,
    pub reporting: bool,
    /// The calculated value, for a rule with a calculation.
    pub value: Option<CelValue>,
    pub metrics: BTreeMap<String, Values<f64>>,
    pub headings: BTreeMap<String, Values<Heading>>,
    /// Whether the host says it can't read each metric used in `failing()`.
    pub failing: BTreeMap<String, Values<bool>>,
    /// How long ago each metric used in `age()` was read, in seconds.
    pub ages: BTreeMap<String, Values<f64>>,
}

/// Values bound as CEL has them: one, or a map of each series to its own.
fn bound<T>(values: &Values<T>, one: impl Fn(&T) -> CelValue) -> CelValue {
    match values {
        Values::One(value) => one(value),
        Values::Each(each) => each
            .iter()
            .map(|(series, value)| (series.clone(), one(value)))
            .collect::<HashMap<String, CelValue>>()
            .into(),
    }
}

/// What conditions are worked out against.
pub struct Bindings(CelContext<'static, 'static>);

impl Inputs<'_> {
    /// Everything bound for `conditions`, each metric as the kind of value they
    /// take it to be.
    pub fn bind(&self, conditions: &Conditions) -> Bindings {
        self.bind_as(&conditions.kinds)
    }

    fn bind_as(&self, kinds: &BTreeMap<String, Kind>) -> Bindings {
        let kind_of = |name: &str| kinds.get(name).copied().unwrap_or(Kind::Number);
        let mut context = BASE.new_inner_scope();
        context.add_variable_from_value(Variable::Facts.name(), self.facts.clone());
        context.add_variable_from_value(Variable::Hostname.name(), self.hostname.to_string());
        context.add_variable_from_value(Variable::Series.name(), self.series.to_string());
        context.add_variable_from_value(Variable::Online.name(), self.online);
        context.add_variable_from_value(Variable::Reporting.name(), self.reporting);
        if let Some(value) = &self.value {
            context.add_variable_from_value(Variable::Value.name(), value.clone());
        }
        for (name, values) in &self.metrics {
            let kind = kind_of(name);
            let values = bound(values, |value| bind_value(kind, *value));
            context.add_variable_from_value(Wants::Value.bound_as(name), values);
        }
        for (name, headings) in &self.headings {
            let kind = kind_of(name);
            let headings = bound(headings, |heading| heading_value(kind, *heading));
            context.add_variable_from_value(Wants::Forecast.bound_as(name), headings);
        }
        for (name, failing) in &self.failing {
            let failing = bound(failing, |failing| CelValue::Bool(*failing));
            context.add_variable_from_value(Wants::Failing.bound_as(name), failing);
        }
        for (name, ages) in &self.ages {
            let ages = bound(ages, |secs| duration(*secs));
            context.add_variable_from_value(Wants::Age.bound_as(name), ages);
        }
        Bindings(context)
    }
}

/// A rule's conditions, mildest first.
#[derive(Debug, Clone, PartialEq)]
pub struct Conditions {
    pub warning: Option<Condition>,
    pub critical: Option<Condition>,
    /// What kind of value each metric they use is bound as. One whose kind only a
    /// database knows, a column of a template's query, is the first of a number, a
    /// length of time and a yes or no that the conditions work with.
    kinds: BTreeMap<String, Kind>,
}

/// What a metric's series are, so two metrics used by themselves only pair up when
/// their series name the same things, such as mount points.
#[derive(Debug, PartialEq, Eq)]
enum SeriesKind<'a> {
    /// One for each set of values of the labels a collector or template gives.
    Labelled(&'a str, &'a [String]),
}

fn series_kind(metric: &Metric) -> Option<SeriesKind<'_>> {
    match metric.labels() {
        [] => None,
        labels => Some(SeriesKind::Labelled(&metric.collector, labels)),
    }
}

impl Conditions {
    /// Reads a rule's conditions, and checks they can work together: metrics with a
    /// series for each of something are worked out for each, so the ones used by
    /// themselves have to be about the same things to pair up.
    pub fn compile(
        warning: Option<&str>,
        critical: Option<&str>,
        scope: Scope,
        names: &Names,
    ) -> Result<Self> {
        ensure!(
            warning.is_some() || critical.is_some(),
            "a rule needs a warning or critical condition, or both"
        );
        let read = |text: Option<&str>, which: &str| {
            text.map(|text| {
                Condition::compile(text, scope, names)
                    .map_err(|error| anyhow!("the {which} condition: {error:#}"))
            })
            .transpose()
        };
        let mut conditions = Self {
            warning: read(warning, "warning")?,
            critical: read(critical, "critical")?,
            kinds: BTreeMap::new(),
        };
        conditions.check_series()?;
        conditions.kinds = conditions.settled_kinds();
        Ok(conditions)
    }

    /// The kind of value each metric is bound as. Those that aren't known are tried
    /// every way, while there are few enough, or all the same way, and the first
    /// way the conditions work with is the one. With none, they're numbers, and
    /// trying the conditions says what's wrong.
    fn settled_kinds(&self) -> BTreeMap<String, Kind> {
        let mut kinds: BTreeMap<String, Kind> = self
            .uses()
            .map(|used| (used.metric.name.clone(), used.metric.kind))
            .collect();
        let unknown: Vec<String> = kinds
            .iter()
            .filter(|(_, kind)| **kind == Kind::Unknown)
            .map(|(name, _)| name.clone())
            .collect();
        if unknown.is_empty() {
            return kinds;
        }
        const CHOICES: [Kind; 3] = [Kind::Number, Kind::Seconds, Kind::Flag];
        let ways: Vec<Vec<Kind>> = match u32::try_from(unknown.len()) {
            Ok(count) if count <= 5 => (0..3usize.pow(count))
                .map(|mut way| {
                    (0..unknown.len())
                        .map(|_| {
                            let kind = CHOICES[way % 3];
                            way /= 3;
                            kind
                        })
                        .collect()
                })
                .collect(),
            _ => CHOICES
                .iter()
                .map(|kind| vec![*kind; unknown.len()])
                .collect(),
        };
        let nothing = serde_json::Value::Null;
        let mut chosen = vec![Kind::Number; unknown.len()];
        for way in ways {
            kinds.extend(unknown.iter().cloned().zip(way.iter().copied()));
            if self.try_on_samples(&nothing, Unit::Number, &kinds).is_ok() {
                chosen = way;
                break;
            }
        }
        kinds.extend(unknown.into_iter().zip(chosen));
        kinds
    }

    /// What kind of value a metric the conditions use is bound as.
    pub fn kind_of(&self, metric: &Metric) -> Kind {
        self.kinds.get(&metric.name).copied().unwrap_or(metric.kind)
    }

    /// A reading of a metric as people read it, in the unit the conditions take it
    /// to be in.
    pub fn format(&self, metric: &Metric, value: f64) -> String {
        match (metric.kind, self.kind_of(metric)) {
            (Kind::Unknown, Kind::Seconds) => {
                crate::metric_charts::format_value(Unit::Seconds, value)
            }
            (Kind::Unknown, Kind::Flag) => match value != 0.0 {
                true => "yes".to_string(),
                false => "no".to_string(),
            },
            _ => metric.format(value),
        }
    }

    /// Each condition with the severity it's for, mildest first.
    pub fn levels(&self) -> Vec<(crate::alerting::Severity, &Condition)> {
        use crate::alerting::Severity;
        let warning = self.warning.as_ref().map(|c| (Severity::Warning, c));
        let critical = self.critical.as_ref().map(|c| (Severity::Critical, c));
        warning.into_iter().chain(critical).collect()
    }

    pub fn uses(&self) -> impl Iterator<Item = &MetricUse> {
        let warning = self.warning.iter().flat_map(|condition| &condition.uses);
        let critical = self.critical.iter().flat_map(|condition| &condition.uses);
        warning.chain(critical)
    }

    pub fn uses_variable(&self, variable: Variable) -> bool {
        self.levels()
            .iter()
            .any(|(_, condition)| condition.uses_variable(variable))
    }

    /// The metric the rule is mostly about: the first one it uses, which its alerts
    /// chart and give the value of.
    pub fn primary(&self) -> Option<&MetricUse> {
        self.uses().next()
    }

    /// The metrics whose newest readings are needed: those whose readings are
    /// used, how long ago they were, and for `failing()`, which series there are.
    pub fn read_metrics(&self) -> BTreeMap<String, Arc<Metric>> {
        self.uses()
            .filter(|used| used.wants != Wants::Forecast)
            .map(|used| (used.metric.name.clone(), used.metric.clone()))
            .collect()
    }

    /// The metrics whose forecasts are needed.
    pub fn forecast_metrics(&self) -> BTreeMap<String, Arc<Metric>> {
        self.wanted(Wants::Forecast)
    }

    /// The metrics used for what's asked of them, by name.
    pub fn wanted(&self, wants: Wants) -> BTreeMap<String, Arc<Metric>> {
        self.uses()
            .filter(|used| used.wants == wants)
            .map(|used| (used.metric.name.clone(), used.metric.clone()))
            .collect()
    }

    /// The metrics used by themselves that have a series for each disk, interface or
    /// such, which the rule is worked out for each of.
    pub fn fanned_out(&self) -> Vec<&MetricUse> {
        let mut fanned: Vec<&MetricUse> = Vec::new();
        for used in self.uses() {
            let each = !used.bracketed && !used.metric.is_single();
            if each
                && !fanned
                    .iter()
                    .any(|seen| seen.metric.name == used.metric.name && seen.wants == used.wants)
            {
                fanned.push(used);
            }
        }
        fanned
    }

    /// The labels of the series the rule is worked out for each of, where they're
    /// a template's: those of the metric with the most, which the others' are among.
    pub fn series_labels(&self) -> &[String] {
        self.fanned_out()
            .into_iter()
            .map(|used| used.metric.labels())
            .max_by_key(|labels| labels.len())
            .unwrap_or_default()
    }

    /// Of [`Self::fanned_out`], the metrics whose series are the ones the rule is
    /// worked out for: all of them, but for a template's, only those with every
    /// label, as one with fewer has a series for several of the others'.
    pub fn series_sources(&self) -> Vec<&MetricUse> {
        let widest = self.series_labels().len();
        self.fanned_out()
            .into_iter()
            .filter(|used| used.metric.labels().len() == widest)
            .collect()
    }

    /// The name of a metric's series that goes with `series`, one of those the rule
    /// is worked out for: the same, but for a template's metric with fewer labels,
    /// the one with the same values for the labels it has.
    pub fn series_of(&self, metric: &Metric, series: &str) -> String {
        let widest = self.series_labels();
        let labels = metric.labels();
        if labels.is_empty() || labels == widest {
            return series.to_string();
        }
        let values = metrics::series_values(series);
        let value_of = |label: &String| {
            let at = widest.iter().position(|each| each == label)?;
            values.get(at).map(String::as_str)
        };
        metrics::series_name(labels.iter().filter_map(value_of))
    }

    fn check_series(&self) -> Result<()> {
        let uses: Vec<&MetricUse> = self.uses().collect();
        for used in &uses {
            let name = &used.written;
            let fixed = used.metric.fixed_series();
            if let (false, [first, _, ..]) = (used.bracketed, fixed.as_slice()) {
                bail!(
                    "{name} has several series, so pick one with brackets, like {name}['{first}']: it has {}",
                    parts_of(&fixed)
                );
            }
            let both = uses.iter().any(|other| {
                other.metric.name == used.metric.name
                    && other.bracketed != used.bracketed
                    && other.wants == used.wants
            });
            ensure!(
                !both,
                "{name} is used both with and without brackets, which can't be worked out together: pick a series with brackets each time, or none"
            );
        }
        let fanned = self.fanned_out();
        // The first of those with the most labels, as it's the one named first.
        let Some(widest) = fanned
            .iter()
            .rev()
            .max_by_key(|used| used.metric.labels().len())
            .copied()
        else {
            return Ok(());
        };
        for other in &fanned {
            let kinds = (series_kind(&widest.metric), series_kind(&other.metric));
            let (first, other) = (&widest.written, &other.written);
            match kinds {
                (one, two) if one == two => {}
                // A template's metric with some of another's labels has a series
                // for each of the other's that share them.
                (
                    Some(SeriesKind::Labelled(collector, most)),
                    Some(SeriesKind::Labelled(theirs, fewer)),
                ) if collector == theirs => {
                    // Which database a series is from goes without saying.
                    let said = |labels: &[String]| {
                        let own: Vec<&str> = labels
                            .iter()
                            .filter(|label| *label != metrics::INSTANCE_LABEL)
                            .map(String::as_str)
                            .collect();
                        own.join(", ")
                    };
                    ensure!(
                        fewer.iter().all(|label| most.contains(label)),
                        "{} and {} have series labelled differently ({} and {}), so they can't be paired up: pick a series of one of them with brackets, like {}['name']",
                        first,
                        other,
                        said(most),
                        said(fewer),
                        other
                    );
                }
                _ => bail!(
                    "{} and {} have series of different things, so they can't be paired up: pick a series of one of them with brackets, like {}['name']",
                    first,
                    other,
                    other
                ),
            }
        }
        Ok(())
    }

    /// Works both conditions out on made-up values of the right types, with `facts`
    /// from a real host if there is one, and says what's wrong in plain words. A fact
    /// that isn't there is fine, as hosts differ.
    pub fn dry_run(&self, facts: &serde_json::Value, value_unit: Unit) -> Result<()> {
        self.try_on_samples(facts, value_unit, &self.kinds)
    }

    fn try_on_samples(
        &self,
        facts: &serde_json::Value,
        value_unit: Unit,
        kinds: &BTreeMap<String, Kind>,
    ) -> Result<()> {
        let bindings = self.sample_inputs(facts, value_unit).bind_as(kinds);
        self.levels()
            .into_iter()
            .try_for_each(|(severity, condition)| {
                condition
                    .dry_run(&bindings)
                    .map_err(|error| anyhow!("the {} condition: {error:#}", severity.as_str()))
            })
    }

    fn sample_inputs(&self, facts: &serde_json::Value, value_unit: Unit) -> Inputs<'static> {
        // Every series a condition picks out by name, so a picked one is there.
        let mut picked: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
        for used in self.uses() {
            let names = picked.entry(&used.metric.name).or_default();
            names.extend(used.picked.clone());
            names.extend(used.metric.fixed_series().into_iter().map(str::to_string));
        }
        let sample = 50.0;
        let values = |used: &MetricUse| -> BTreeMap<String, f64> {
            picked[used.metric.name.as_str()]
                .iter()
                .map(|name| (name.clone(), sample))
                .collect()
        };
        let mut inputs = Inputs {
            facts: facts_value(facts),
            hostname: "web-1",
            series: "/",
            online: true,
            reporting: true,
            value: Some(bind_value(kind_of_unit(value_unit), sample)),
            metrics: BTreeMap::new(),
            headings: BTreeMap::new(),
            failing: BTreeMap::new(),
            ages: BTreeMap::new(),
        };
        for used in self.uses() {
            let name = used.metric.name.clone();
            let each = |value| match used.bracketed {
                true => Values::Each(values(used).into_keys().map(|key| (key, value)).collect()),
                false => Values::One(value),
            };
            match used.wants {
                Wants::Value => {
                    inputs.metrics.insert(name, each(sample));
                }
                Wants::Forecast => {
                    let heading = Heading {
                        value: sample,
                        slope_per_sec: 0.0,
                    };
                    let bound = match used.bracketed {
                        true => Values::Each(
                            values(used).into_keys().map(|key| (key, heading)).collect(),
                        ),
                        false => Values::One(heading),
                    };
                    inputs.headings.insert(name, bound);
                }
                Wants::Failing => {
                    let bound = match used.bracketed {
                        true => {
                            Values::Each(values(used).into_keys().map(|key| (key, false)).collect())
                        }
                        false => Values::One(false),
                    };
                    inputs.failing.insert(name, bound);
                }
                Wants::Age => {
                    inputs.ages.insert(name, each(sample));
                }
            }
        }
        inputs
    }
}

/// A kind of value in words.
fn kind_in_words(kind: &str) -> String {
    match kind {
        "int" | "uint" | "double" => "a number".to_string(),
        "duration" | "google.protobuf.Duration" => "a length of time".to_string(),
        "timestamp" | "google.protobuf.Timestamp" => "a moment".to_string(),
        "string" => "text".to_string(),
        "bool" => "true or false".to_string(),
        "map" => "a map".to_string(),
        "list" => "a list".to_string(),
        "null_type" | "null" => "nothing".to_string(),
        other => format!("a {other}"),
    }
}

fn kind_of(value: &CelValue) -> &'static str {
    match value {
        CelValue::Int(_) => "int",
        CelValue::UInt(_) => "uint",
        CelValue::Float(_) => "double",
        CelValue::String(_) => "string",
        CelValue::Bool(_) => "bool",
        CelValue::Duration(_) => "duration",
        CelValue::Timestamp(_) => "timestamp",
        CelValue::Map(_) => "map",
        CelValue::List(_) => "list",
        CelValue::Null => "null",
        _ => "value",
    }
}

/// What an operator does, in words, for saying it can't.
fn doing(operator: &str) -> &str {
    match operator {
        operators::GREATER
        | operators::GREATER_EQUALS
        | operators::LESS
        | operators::LESS_EQUALS
        | operators::EQUALS
        | operators::NOT_EQUALS => "compare",
        operators::ADD | "add" => "add",
        operators::SUBSTRACT | "sub" => "subtract",
        operators::MULTIPLY | "mul" => "multiply",
        operators::DIVIDE | "div" => "divide",
        operators::MODULO | "rem" => "take the remainder of",
        operators::LOGICAL_AND | operators::LOGICAL_OR => "combine",
        _ => "use",
    }
}

/// A mistake found by working a condition out, in plain words.
fn explain(error: &ExecutionError) -> Option<String> {
    let pair = |operator: &str, kinds: &[String]| match kinds {
        [one, two] => format!(
            "can't {} {} with {}",
            doing(operator),
            kind_in_words(one),
            kind_in_words(two)
        ),
        kinds => format!(
            "can't {} {}",
            doing(operator),
            kinds
                .iter()
                .map(|kind| kind_in_words(kind))
                .collect::<Vec<_>>()
                .join(" and ")
        ),
    };
    Some(match error {
        ExecutionError::NoSuchOverload(overload) if is_operator(overload.function()) => {
            pair(overload.function(), overload.argument_types())
        }
        ExecutionError::NoSuchOverload(overload) => format!(
            "{}() doesn't take {}",
            overload.function(),
            overload
                .argument_types()
                .iter()
                .map(|kind| kind_in_words(kind))
                .collect::<Vec<_>>()
                .join(" and ")
        ),
        ExecutionError::ValuesNotComparable(one, two) => pair(
            operators::GREATER,
            &[kind_of(one).to_string(), kind_of(two).to_string()],
        ),
        ExecutionError::UnsupportedBinaryOperator(operator, one, two) => pair(
            operator,
            &[kind_of(one).to_string(), kind_of(two).to_string()],
        ),
        ExecutionError::UnexpectedType { got, want } => {
            format!(
                "expected {} but got {}",
                kind_in_words(want),
                kind_in_words(got)
            )
        }
        ExecutionError::FunctionError { function, message } => format!("{function}(): {message}"),
        ExecutionError::InvalidArgumentCount { expected, actual } => {
            format!("a function was given {actual} arguments rather than {expected}")
        }
        // A fact or series that isn't there is fine: hosts differ.
        ExecutionError::NoSuchKey(_) => return None,
        other => other.to_string(),
    })
}

impl Condition {
    /// Works the condition out on sample values, and each comparison and sum in it on
    /// its own, as `||` and `&&` skip what can't change their answer.
    fn dry_run(&self, bindings: &Bindings) -> Result<()> {
        let mut problem = None;
        each_operation(&self.expr, &mut |expr| {
            if problem.is_none()
                && let Err(error) = bindings.0.resolve(expr)
            {
                problem = explain(&error);
            }
        });
        if problem.is_none() {
            problem = match bindings.0.resolve(&self.expr) {
                Ok(CelValue::Bool(_)) => None,
                Ok(other) => Some(format!(
                    "a condition has to be true or false, and this is {}",
                    kind_in_words(kind_of(&other))
                )),
                Err(error) => explain(&error),
            };
        }
        match problem {
            None => Ok(()),
            Some(problem) => bail!("{}", self.with_hint(problem)),
        }
    }

    /// Adds how to write a length of time where that's what went wrong.
    fn with_hint(&self, problem: String) -> String {
        let timed = self
            .uses
            .iter()
            .find(|used| used.metric.kind == Kind::Seconds);
        match timed {
            Some(used) if problem.contains("length of time") => format!(
                "{problem}: {} is a length of time, so compare it with one, like duration('30s')",
                used.written
            ),
            _ => problem,
        }
    }
}

/// Calls `found` on each operator in an expression that works on values, outside
/// macros, which bring in names of their own.
fn each_operation(expr: &IdedExpr, found: &mut dyn FnMut(&IdedExpr)) {
    match &expr.expr {
        Expr::Call(call) => {
            if let Some(target) = &call.target {
                each_operation(target, found);
            }
            for arg in &call.args {
                each_operation(arg, found);
            }
            let combines = matches!(
                call.func_name.as_str(),
                operators::LOGICAL_AND
                    | operators::LOGICAL_OR
                    | operators::CONDITIONAL
                    | operators::LOGICAL_NOT
            );
            if is_operator(&call.func_name) && !combines {
                found(expr);
            }
        }
        Expr::Select(select) => each_operation(&select.operand, found),
        Expr::List(list) => list
            .elements
            .iter()
            .for_each(|item| each_operation(item, found)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alerting::Severity;
    use serde_json::json;

    impl Inputs<'_> {
        /// Bound as the built-in metrics are: lengths of time for those in seconds.
        fn bind_built_in(&self) -> Bindings {
            let kinds = self
                .metrics
                .keys()
                .chain(self.headings.keys())
                .filter_map(|name| Some((name.clone(), metrics::find(name)?.kind)))
                .collect();
            self.bind_as(&kinds)
        }
    }

    fn hosts(text: &str) -> Result<Condition> {
        Condition::compile(text, Scope::Hosts, &Names::built_in())
    }

    fn error(text: &str) -> String {
        let read = Conditions::compile(None, Some(text), Scope::Hosts, &Names::built_in())
            .and_then(|conditions| {
                conditions.dry_run(&json!({ "cpu": { "logical_cores": 8 } }), Unit::Number)
            });
        format!("{:#}", read.unwrap_err())
    }

    fn inputs<'a>(metrics: &[(&'static str, Values<f64>)]) -> Inputs<'a> {
        Inputs {
            facts: cel::to_value(
                json!({ "os": { "family": "linux" }, "cpu": { "logical_cores": 4 } }),
            )
            .unwrap(),
            hostname: "web-1",
            series: "/",
            online: true,
            reporting: true,
            value: None,
            metrics: metrics
                .iter()
                .map(|(name, values)| (name.to_string(), values.clone()))
                .collect(),
            headings: BTreeMap::new(),
            failing: BTreeMap::new(),
            ages: BTreeMap::new(),
        }
    }

    #[test]
    fn every_metric_can_be_written_by_its_name() {
        // What's only there for others to be worked out from can't be named.
        let listed = metrics::built_in()
            .iter()
            .filter(|metric| !metric.is_hidden());
        for metric in listed {
            let condition = hosts(&format!("{} == 1", metric.name))
                .unwrap_or_else(|error| panic!("{}: {error:#}", metric.name));
            assert_eq!(condition.uses()[0].metric.name, metric.name);
            assert!(
                Variable::ALL
                    .iter()
                    .all(|variable| variable.name() != metric.name),
                "{} is also a variable",
                metric.name
            );
        }
    }

    #[test]
    fn metrics_are_compared_by_their_names() {
        let condition = hosts("disk.usage > 90").unwrap();
        let full = inputs(&[("disk.usage", Values::One(95.0))]).bind_built_in();
        let fine = inputs(&[("disk.usage", Values::One(50.0))]).bind_built_in();
        assert!(condition.holds(&full));
        assert!(!condition.holds(&fine));
        // Missing isn't true.
        assert!(!condition.holds(&inputs(&[]).bind_built_in()));
    }

    #[test]
    fn seconds_are_lengths_of_time_and_bytes_have_units() {
        let lag = hosts("clock.difference > duration('30s')").unwrap();
        assert!(lag.holds(&inputs(&[("clock.difference", Values::One(31.0))]).bind_built_in()));
        assert!(!lag.holds(&inputs(&[("clock.difference", Values::One(29.0))]).bind_built_in()));

        let memory = hosts("process.memory > gib(2) && process.memory < tib(1)").unwrap();
        let three = 3.0 * 1024.0 * 1024.0 * 1024.0;
        assert!(memory.holds(&inputs(&[("process.memory", Values::One(three))]).bind_built_in()));
        assert!(!memory.holds(&inputs(&[("process.memory", Values::One(1024.0))]).bind_built_in()));
        let small = hosts("process.memory > kib(1) + mib(1)").unwrap();
        assert!(small.holds(&inputs(&[("process.memory", Values::One(three))]).bind_built_in()));
    }

    #[test]
    fn brackets_pick_a_series() {
        let load = hosts("cpu.load['5 minutes'] > facts.cpu.logical_cores").unwrap();
        let each = |five: f64| {
            Values::Each(BTreeMap::from([
                ("1 minute".to_string(), 1.0),
                ("5 minutes".to_string(), five),
            ]))
        };
        assert!(load.holds(&inputs(&[("cpu.load", each(6.0))]).bind_built_in()));
        assert!(!load.holds(&inputs(&[("cpu.load", each(2.0))]).bind_built_in()));
        assert_eq!(load.uses()[0].picked.as_deref(), Some("5 minutes"));
        assert!(load.uses()[0].bracketed);
    }

    #[test]
    fn host_series_online_and_reporting_can_be_used() {
        let condition = hosts("series != '/boot' && hostname == 'web-1' && online && reporting && facts.os.family == 'linux'").unwrap();
        assert!(condition.holds(&inputs(&[]).bind_built_in()));
        let offline = hosts("!online").unwrap();
        let mut gone = inputs(&[]);
        gone.online = false;
        assert!(offline.holds(&gone.bind_built_in()));
        assert!(!offline.holds(&inputs(&[]).bind_built_in()));
    }

    #[test]
    fn a_forecast_carries_the_line_on() {
        let filling = hosts("forecast(disk.usage, duration('4h')) >= 100").unwrap();
        let heading = |slope_per_hour: f64| Inputs {
            headings: BTreeMap::from([(
                "disk.usage".to_string(),
                Values::One(Heading {
                    value: 90.0,
                    slope_per_sec: slope_per_hour / 3600.0,
                }),
            )]),
            ..inputs(&[])
        };
        assert!(filling.holds(&heading(3.0).bind_built_in()));
        assert!(!filling.holds(&heading(2.0).bind_built_in()));
        assert_eq!(filling.uses()[0].wants, Wants::Forecast);

        let lag = hosts("forecast(clock.difference, duration('1h')) > duration('1m')").unwrap();
        let drifting = Inputs {
            headings: BTreeMap::from([(
                "clock.difference".to_string(),
                Values::One(Heading {
                    value: 30.0,
                    slope_per_sec: 1.0 / 60.0,
                }),
            )]),
            ..inputs(&[])
        };
        assert!(lag.holds(&drifting.bind_built_in()));
    }

    #[test]
    fn a_metric_can_be_asked_whether_it_is_failing_and_how_old_it_is() {
        let broken = hosts("failing(check.up) && !failing(disk.usage['/'])").unwrap();
        let wanted: Vec<(&str, Wants, bool)> = broken
            .uses()
            .iter()
            .map(|used| (used.metric.name.as_str(), used.wants, used.bracketed))
            .collect();
        assert_eq!(
            wanted,
            [
                ("check.up", Wants::Failing, false),
                ("disk.usage", Wants::Failing, true)
            ]
        );
        let said = |check: bool, disk: bool| Inputs {
            failing: BTreeMap::from([
                ("check.up".to_string(), Values::One(check)),
                (
                    "disk.usage".to_string(),
                    Values::Each(BTreeMap::from([("/".to_string(), disk)])),
                ),
            ]),
            ..inputs(&[])
        };
        assert!(broken.holds(&said(true, false).bind_built_in()));
        assert!(!broken.holds(&said(true, true).bind_built_in()));
        assert!(!broken.holds(&said(false, false).bind_built_in()));
        assert_eq!(broken.threshold(), None);

        let stale = hosts("age(updates.pending) > duration('1h')").unwrap();
        assert_eq!(stale.uses()[0].wants, Wants::Age);
        let read = |secs: f64| Inputs {
            ages: BTreeMap::from([("updates.pending".to_string(), Values::One(secs))]),
            ..inputs(&[])
        };
        assert!(stale.holds(&read(7200.0).bind_built_in()));
        assert!(!stale.holds(&read(60.0).bind_built_in()));
        assert_eq!(stale.threshold(), None);

        // Each is checked, and works with its metric's reading beside it.
        Conditions::compile(
            None,
            Some("failing(disk.usage) || age(disk.usage) > duration('1h') || disk.usage > 90"),
            Scope::Hosts,
            &Names::built_in(),
        )
        .unwrap()
        .dry_run(&json!({}), Unit::Number)
        .unwrap();
        for (text, expected) in [
            ("failing(1)", "failing() takes a metric"),
            ("failing(check.up, check.up)", "failing() takes a metric"),
            ("age()", "age() takes a metric"),
            ("age(check.up) > 5", "a length of time"),
            ("failing(check.up) > 1", "true or false"),
        ] {
            let said = error(text);
            assert!(said.contains(expected), "{text}: {said}");
        }
        let calculated =
            Condition::compile("failing(cpu.usage)", Scope::Calculation, &Names::built_in());
        let said = format!("{:#}", calculated.unwrap_err());
        assert!(said.contains("not a calculation"), "{said}");
    }

    #[test]
    fn a_calculation_is_about_its_value() {
        let busy =
            Condition::compile("value > 80", Scope::Calculation, &Names::built_in()).unwrap();
        let mut line = inputs(&[]);
        line.value = Some(CelValue::Float(85.0));
        assert!(busy.holds(&line.bind_built_in()));
        assert_eq!(
            busy.threshold().map(|threshold| threshold.level),
            Some(80.0)
        );

        for (text, expected) in [
            ("cpu.usage > 80", "watches the calculated value"),
            ("facts.os.family == 'linux'", "watches the calculated value"),
            ("forecast(value, duration('1h')) > 1", "not a calculation"),
        ] {
            let error = format!(
                "{:#}",
                Condition::compile(text, Scope::Calculation, &Names::built_in()).unwrap_err()
            );
            assert!(error.contains(expected), "{text}: {error}");
        }
        let error = format!("{:#}", hosts("value > 1").unwrap_err());
        assert!(error.contains("disk.usage > 90"), "{error}");
    }

    #[test]
    fn mistakes_are_said_in_plain_words() {
        for (text, expected) in [
            ("disk.usage >", "Syntax error"),
            (
                "cpu.lod > 1",
                "there's no metric called cpu.lod: did you mean cpu.load?",
            ),
            ("nothing_like_it > 1", "isn't a metric or anything else"),
            (
                "cpu.usage.total > 1",
                "cpu.usage has no part called \"total\"",
            ),
            (
                "cpu.load > 4",
                "pick one with brackets, like cpu.load['1 minute']: it has '1 minute', '5 minutes', '15 minutes'",
            ),
            (
                "cpu.load['1 min'] > 4",
                "cpu.load has no series called \"1 min\"",
            ),
            (
                "disk.usage > 90 && !check.up",
                "disk.usage and check.up have series of different things",
            ),
            (
                "disk.usage > 90 && disk.usage['/'] > 1",
                "both with and without brackets",
            ),
            (
                "clock.difference > 30",
                "can't compare a length of time with a number: clock.difference is a length of time, so compare it with one, like duration('30s')",
            ),
            (
                "cpu.usage > 90 || clock.difference > 30",
                "can't compare a length of time with a number",
            ),
            (
                "cpu.usage + 1.0",
                "has to be true or false, and this is a number",
            ),
            (
                "clock.difference + 1 > duration('1s')",
                "can't add a length of time with a number",
            ),
            ("cpu.usage > 'high'", "can't compare a number with text"),
            (
                "frobnicate(cpu.usage)",
                "there's no function called frobnicate",
            ),
            (
                "forecast(cpu.usage * 2, duration('1h')) > 1",
                "forecast() takes a metric",
            ),
            (
                "forecast(disk.usage, 4) > 1",
                "how far ahead has to be a duration",
            ),
            (
                "facts.cpu.logical_cores > duration('1s')",
                "can't compare a number with a length of time",
            ),
        ] {
            let error = error(text);
            assert!(error.contains(expected), "{text}: {error}");
        }
        // What some host has as a fact is fine for others not to.
        Conditions::compile(
            None,
            Some("facts.virtualization.role == 'guest'"),
            Scope::Hosts,
            &Names::built_in(),
        )
        .unwrap()
        .dry_run(&json!({}), Unit::Number)
        .unwrap();
        // Nor is a host with no facts at all, as on a server with no hosts yet.
        Conditions::compile(
            None,
            Some("cpu.load['5 minutes'] > facts.cpu.logical_cores"),
            Scope::Hosts,
            &Names::built_in(),
        )
        .unwrap()
        .dry_run(&serde_json::Value::Null, Unit::Number)
        .unwrap();
        // A calculation's value is in its metric's unit.
        let lag = Conditions::compile(
            None,
            Some("value > duration('2s')"),
            Scope::Calculation,
            &Names::built_in(),
        )
        .unwrap();
        lag.dry_run(&json!({}), Unit::Seconds).unwrap();
        assert!(lag.dry_run(&json!({}), Unit::Number).is_err());
    }

    #[test]
    fn metrics_with_series_of_the_same_things_pair_up() {
        let conditions = Conditions::compile(
            Some("disk.usage > 80"),
            Some("disk.usage > 90 && disk.inodes > 80"),
            Scope::Hosts,
            &Names::built_in(),
        )
        .unwrap();
        let fanned: Vec<&str> = conditions
            .fanned_out()
            .iter()
            .map(|used| used.metric.name.as_str())
            .collect();
        assert_eq!(fanned, ["disk.usage", "disk.inodes"]);
        assert_eq!(conditions.primary().unwrap().metric.name, "disk.usage");
        assert_eq!(
            conditions
                .levels()
                .iter()
                .map(|(severity, _)| *severity)
                .collect::<Vec<_>>(),
            [Severity::Warning, Severity::Critical]
        );
        // One picked out with brackets doesn't need to pair.
        Conditions::compile(
            None,
            Some("disk.usage > 90 && !check.up['www']"),
            Scope::Hosts,
            &Names::built_in(),
        )
        .unwrap();
    }

    #[test]
    fn whole_numbers_mix_with_metrics_and_facts() {
        let at = |usage: f64| inputs(&[("cpu.usage", Values::One(usage))]).bind_built_in();
        for text in [
            "cpu.usage / 2 > 40",
            "cpu.usage * 100 > 8000",
            "cpu.usage + 1 >= 82",
            "cpu.usage - 1 >= 80",
            "cpu.usage > 80",
            "cpu.usage == 81",
            "cpu.usage / facts.cpu.logical_cores > 20",
            "cpu.usage > facts.cpu.logical_cores * 20",
            "1 + 1 == 2",
            "[1, 2][1] == 2",
            "process.memory > gib(1) || cpu.usage > 80",
        ] {
            let condition = hosts(text).unwrap_or_else(|error| panic!("{text}: {error:#}"));
            assert!(condition.holds(&at(81.0)), "{text}");
            Conditions::compile(None, Some(text), Scope::Hosts, &Names::built_in())
                .unwrap()
                .dry_run(&json!({ "cpu": { "logical_cores": 4 } }), Unit::Number)
                .unwrap_or_else(|error| panic!("{text}: {error:#}"));
        }
        assert!(!hosts("cpu.usage / 2 > 40").unwrap().holds(&at(79.0)));
        // Lengths of time and text still add up as they do.
        assert!(
            hosts("duration('1h') + duration('1m') == duration('61m')")
                .unwrap()
                .holds(&at(1.0))
        );
        assert!(hosts("hostname + '!' == 'web-1!'").unwrap().holds(&at(1.0)));
    }

    #[test]
    fn only_a_plain_comparison_has_a_level_to_draw() {
        for (text, level) in [
            ("disk.usage > 90", Some(90.0)),
            ("90 <= disk.usage", Some(90.0)),
            ("clock.difference > duration('30s')", Some(30.0)),
            ("cpu.load['5 minutes'] > 4", Some(4.0)),
            ("network.received < -1", Some(-1.0)),
            ("disk.usage > 90 && series != '/boot'", None),
            ("disk.usage > facts.limit", None),
            ("forecast(disk.usage, duration('4h')) >= 100", None),
            ("!online", None),
        ] {
            let threshold = hosts(text).unwrap().threshold();
            assert_eq!(threshold.map(|threshold| threshold.level), level, "{text}");
        }
    }
}
