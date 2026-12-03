use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Severity {
    Block,
    Warn,
}

/// What a rule's pattern is matched against.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MatchMode {
    /// The whole text: the pattern may match a word anywhere in it.
    #[default]
    Text,
    /// Each command the text runs, from its command position (`shell::commands`);
    /// the pattern is anchored there, so a word inside another program's argument is inert.
    Command,
}

impl MatchMode {
    #[must_use]
    pub fn is_text(&self) -> bool {
        *self == Self::Text
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Category(String);

impl Category {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Category {
    type Error = ParseEnumError;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        let valid = !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_');
        if valid {
            Ok(Self(s))
        } else {
            Err(ParseEnumError {
                type_name: "Category",
                value: s,
            })
        }
    }
}

impl From<Category> for String {
    fn from(c: Category) -> Self {
        c.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub name: String,
    pub pattern: String,
    pub severity: Severity,
    pub message: String,
    pub category: Category,
    /// Command that MUST match this rule (for testing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_block: Option<String>,
    /// Command that must NOT match this rule (for testing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_allow: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<String>,
    #[serde(default, skip_serializing_if = "RuleExamples::is_empty")]
    pub examples: RuleExamples,
    /// Exact tool names the rule applies to; empty means the tools `check` scans today.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<String>,
    /// The `tool_input` field the pattern is matched against; unset means the fields `check` scans today.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// A regex the hook payload's `cwd` must match for the rule to apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// `command` matches the pattern at each command position; unset or `text` matches the whole text.
    #[serde(default, rename = "match", skip_serializing_if = "MatchMode::is_text")]
    pub mode: MatchMode,
}

impl Rule {
    /// Whether the rule names a tool, a field or a cwd, and so runs outside the `RegexSet`.
    #[must_use]
    pub fn is_scoped(&self) -> bool {
        !self.tools.is_empty() || self.field.is_some() || self.cwd.is_some()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleExamples {
    #[serde(default)]
    pub block: Vec<Example>,
    #[serde(default)]
    pub allow: Vec<Example>,
}

/// One rule example: the matched text alone, or the text with the call it arrives in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Example {
    Text(String),
    Call(ExampleCall),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExampleCall {
    /// The text the rule's field carries.
    pub input: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
}

impl Example {
    #[must_use]
    pub fn input(&self) -> &str {
        match self {
            Self::Text(t) => t,
            Self::Call(c) => &c.input,
        }
    }

    #[must_use]
    pub fn tool(&self) -> Option<&str> {
        match self {
            Self::Text(_) => None,
            Self::Call(c) => c.tool.as_deref(),
        }
    }

    #[must_use]
    pub fn cwd(&self) -> Option<&str> {
        match self {
            Self::Text(_) => None,
            Self::Call(c) => c.cwd.as_deref(),
        }
    }
}

impl From<&str> for Example {
    fn from(s: &str) -> Self {
        Self::Text(s.to_owned())
    }
}

impl RuleExamples {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.block.is_empty() && self.allow.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[must_use = "a Decision should be inspected, not discarded"]
pub enum Decision {
    Allow,
    Block { rule: String, message: String },
    Warn { rule: String, message: String },
}

// ── Display implementations ─────────────────────────────────────

impl Severity {
    /// Returns `true` for `Block` severity.
    #[must_use]
    pub const fn is_blocking(self) -> bool {
        matches!(self, Self::Block)
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Block => f.write_str("block"),
            Self::Warn => f.write_str("warn"),
        }
    }
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Severity {
    type Err = ParseEnumError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "block" => Ok(Self::Block),
            "warn" => Ok(Self::Warn),
            _ => Err(ParseEnumError {
                type_name: "Severity",
                value: s.to_owned(),
            }),
        }
    }
}

impl FromStr for Category {
    type Err = ParseEnumError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s.to_owned())
    }
}

/// Error returned when parsing a string into a `Severity` or `Category` fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseEnumError {
    pub type_name: &'static str,
    pub value: String,
}

impl fmt::Display for ParseEnumError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown {} value: '{}'", self.type_name, self.value)
    }
}

impl std::error::Error for ParseEnumError {}

impl fmt::Display for Decision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Allow => f.write_str("allow"),
            Self::Block { rule, message } => write!(f, "block [{rule}]: {message}"),
            Self::Warn { rule, message } => write!(f, "warn [{rule}]: {message}"),
        }
    }
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: {}", self.severity, self.name, self.message)
    }
}

impl Decision {
    /// Returns `true` if this decision allows the command.
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow)
    }

    /// Returns `true` if this decision blocks the command.
    #[must_use]
    pub const fn is_blocked(&self) -> bool {
        matches!(self, Self::Block { .. })
    }

    /// Create a Block or Warn decision from a rule, based on its severity.
    pub fn from_rule(rule: &Rule) -> Self {
        match rule.severity {
            Severity::Block => Self::Block {
                rule: rule.name.clone(),
                message: rule.message.clone(),
            },
            Severity::Warn => Self::Warn {
                rule: rule.name.clone(),
                message: rule.message.clone(),
            },
        }
    }
}

// ── Builder ─────────────────────────────────────────────────────

/// Fluent builder for constructing `Rule` values (primarily for tests).
pub struct RuleBuilder {
    name: String,
    pattern: String,
    severity: Severity,
    message: String,
    category: Category,
    test_block: Option<String>,
    test_allow: Option<String>,
    window: Option<String>,
    examples: RuleExamples,
    tools: Vec<String>,
    field: Option<String>,
    cwd: Option<String>,
    mode: MatchMode,
}

impl RuleBuilder {
    #[must_use]
    pub fn mode(mut self, m: MatchMode) -> Self {
        self.mode = m;
        self
    }
    #[must_use]
    pub fn tools<I: IntoIterator<Item = S>, S: Into<String>>(mut self, tools: I) -> Self {
        self.tools = tools.into_iter().map(Into::into).collect();
        self
    }
    #[must_use]
    pub fn field(mut self, f: impl Into<String>) -> Self {
        self.field = Some(f.into());
        self
    }
    #[must_use]
    pub fn cwd(mut self, c: impl Into<String>) -> Self {
        self.cwd = Some(c.into());
        self
    }
    #[must_use]
    pub fn example_block(mut self, e: Example) -> Self {
        self.examples.block.push(e);
        self
    }
    #[must_use]
    pub fn example_allow(mut self, e: Example) -> Self {
        self.examples.allow.push(e);
        self
    }
    #[must_use]
    pub fn window(mut self, w: impl Into<String>) -> Self {
        self.window = Some(w.into());
        self
    }
    #[must_use]
    pub fn severity(mut self, s: Severity) -> Self {
        self.severity = s;
        self
    }
    #[must_use]
    pub fn message(mut self, m: impl Into<String>) -> Self {
        self.message = m.into();
        self
    }
    #[must_use]
    pub fn category(mut self, c: Category) -> Self {
        self.category = c;
        self
    }
    #[must_use]
    pub fn test_block(mut self, t: impl Into<String>) -> Self {
        self.test_block = Some(t.into());
        self
    }
    #[must_use]
    pub fn test_allow(mut self, t: impl Into<String>) -> Self {
        self.test_allow = Some(t.into());
        self
    }
    #[must_use]
    pub fn build(self) -> Rule {
        Rule {
            name: self.name,
            pattern: self.pattern,
            severity: self.severity,
            message: self.message,
            category: self.category,
            test_block: self.test_block,
            test_allow: self.test_allow,
            window: self.window,
            examples: self.examples,
            tools: self.tools,
            field: self.field,
            cwd: self.cwd,
            mode: self.mode,
        }
    }
}

impl Rule {
    /// Create a builder with name and pattern. Defaults: Block, category `general`, empty message.
    #[must_use]
    pub fn builder(name: impl Into<String>, pattern: impl Into<String>) -> RuleBuilder {
        RuleBuilder {
            name: name.into(),
            pattern: pattern.into(),
            severity: Severity::Block,
            message: String::new(),
            category: Category("general".to_owned()),
            test_block: None,
            test_allow: None,
            window: None,
            examples: RuleExamples::default(),
            tools: Vec::new(),
            field: None,
            cwd: None,
            mode: MatchMode::Text,
        }
    }
}

/// User config file (shikumi convention: ~/.config/guardrail/guardrail.yaml).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GuardrailConfig {
    /// Toggle entire categories. Missing = enabled.
    #[serde(default)]
    pub categories: BTreeMap<String, bool>,
    /// Additional rules merged with compiled-in defaults; an entry that is not a rule is skipped on its own.
    #[serde(default, deserialize_with = "valid_rules")]
    pub extra_rules: Vec<Rule>,
    /// Compiled-in rule names to disable.
    #[serde(default)]
    pub disabled_rules: Vec<String>,
    #[serde(default)]
    pub tool_input_limits: Vec<ToolInputLimit>,
    #[serde(default)]
    pub change_windows: Vec<ChangeWindow>,
    #[serde(default)]
    pub change_window_files: Vec<String>,
    #[serde(default)]
    pub prefilter: PrefilterOverrides,
    /// Shells, wrappers and remote shells added to `rules/lexicon.yaml`.
    #[serde(default)]
    pub lexicon: crate::lexicon::LexiconOverrides,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub hooks: crate::dispatch::HookTable,
    #[serde(default)]
    pub private_terms: PrivateTerms,
    #[serde(default)]
    pub pipeline_lock: PipelineLock,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PipelineLock {
    #[serde(default)]
    pub enable: bool,
    #[serde(default)]
    pub repos: Vec<String>,
    #[serde(default = "pipeline_surfaces")]
    pub surfaces: Vec<String>,
    #[serde(default = "pipeline_locks")]
    pub locks: Vec<String>,
    #[serde(default)]
    pub reference: Option<String>,
    #[serde(default)]
    pub tree_gates: Vec<TreeGate>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TreeGate {
    pub name: String,
    pub repos: Vec<String>,
    pub program: String,
    pub paths: Vec<String>,
    #[serde(default = "tree_gate_command")]
    pub command: Vec<String>,
    pub refuse: String,
}

fn tree_gate_command() -> Vec<String> {
    vec!["blue".to_owned(), "run".to_owned()]
}

fn pipeline_surfaces() -> Vec<String> {
    vec![
        r"^\.github/workflows/[^/]+\.ya?ml$".to_owned(),
        r"(^|/)action\.ya?ml$".to_owned(),
    ]
}

fn pipeline_locks() -> Vec<String> {
    vec![
        r"(^|/)tests?/".to_owned(),
        r"(^|/)checks?/".to_owned(),
        r"[._-]test\.[^/]+$".to_owned(),
        r"\.cases\.tsv$".to_owned(),
    ]
}

impl Default for PipelineLock {
    fn default() -> Self {
        Self {
            enable: false,
            repos: Vec::new(),
            surfaces: pipeline_surfaces(),
            locks: pipeline_locks(),
            reference: None,
            tree_gates: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PrivateTerms {
    #[serde(default = "enabled")]
    pub enable: bool,
    #[serde(default)]
    pub terms: Vec<String>,
    #[serde(default)]
    pub term_files: Vec<String>,
    #[serde(default)]
    pub public_repos: Vec<String>,
    #[serde(default)]
    pub visibility_files: Vec<VisibilityFile>,
}

const fn enabled() -> bool {
    true
}

impl Default for PrivateTerms {
    fn default() -> Self {
        Self {
            enable: true,
            terms: Vec::new(),
            term_files: Vec::new(),
            public_repos: Vec::new(),
            visibility_files: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VisibilityFile {
    pub path: String,
    pub owner: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PrefilterSpec {
    #[serde(default)]
    pub commands: Vec<String>,
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default)]
    pub markers: Vec<String>,
    #[serde(default)]
    pub start_markers: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PrefilterOverrides {
    #[serde(default)]
    pub extra_commands: Vec<String>,
    #[serde(default)]
    pub removed_commands: Vec<String>,
    #[serde(default)]
    pub extra_keywords: Vec<String>,
    #[serde(default)]
    pub extra_markers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangeWindow {
    pub name: String,
    pub tag: String,
    pub start: String,
    pub end: String,
}

/// The run-time window file envelope. It stays open to other keys: the writer (e.g. `carve windows sync`)
/// adds its own metadata, and each window entry is still parsed strictly on its own.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangeWindowFile {
    #[serde(default)]
    pub change_windows: Vec<ChangeWindow>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ToolInputLimit {
    pub name: String,
    pub tools: Vec<String>,
    pub field: String,
    pub max_chars: usize,
    pub message: String,
}

fn valid_rules<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Rule>, D::Error> {
    let entries = Vec::<serde_norway::Value>::deserialize(d)?;
    Ok(entries
        .into_iter()
        .filter_map(|v| serde_norway::from_value(v).ok())
        .collect())
}

/// Each entry of a rule list that is not a rule, named with why.
#[must_use]
pub fn rule_entry_problems(entries: &[serde_norway::Value]) -> Vec<String> {
    entries
        .iter()
        .enumerate()
        .filter_map(|(i, v)| {
            serde_norway::from_value::<Rule>(v.clone()).err().map(|e| {
                let name = v
                    .get("name")
                    .and_then(serde_norway::Value::as_str)
                    .unwrap_or("<unnamed>");
                format!("entry {i} ({name}): {e}")
            })
        })
        .collect()
}

impl GuardrailConfig {
    /// Whether a given category is enabled. Defaults to `true` if not configured.
    #[must_use]
    pub fn is_category_enabled(&self, cat: &Category) -> bool {
        self.categories.get(cat.as_str()).copied().unwrap_or(true)
    }

    /// Whether a rule name is disabled in this config.
    #[must_use]
    pub fn is_rule_disabled(&self, name: &str) -> bool {
        self.disabled_rules.iter().any(|n| n == name)
    }
}

#[cfg(test)]
pub(crate) fn cat(s: &str) -> Category {
    s.parse().expect("valid category")
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── Severity ────────────────────────────────────────────────

    #[test]
    fn severity_display_all_variants() {
        assert_eq!(Severity::Block.to_string(), "block");
        assert_eq!(Severity::Warn.to_string(), "warn");
    }

    #[test]
    fn severity_serde_round_trip() {
        let json = serde_json::to_string(&Severity::Block).unwrap();
        assert_eq!(json, r#""block""#);
        let back: Severity = serde_json::from_str(&json).unwrap();
        assert_eq!(back, Severity::Block);

        let json = serde_json::to_string(&Severity::Warn).unwrap();
        assert_eq!(json, r#""warn""#);
        let back: Severity = serde_json::from_str(&json).unwrap();
        assert_eq!(back, Severity::Warn);
    }

    #[test]
    fn severity_yaml_round_trip() {
        let yaml = serde_norway::to_string(&Severity::Block).unwrap();
        let back: Severity = serde_norway::from_str(&yaml).unwrap();
        assert_eq!(back, Severity::Block);
    }

    #[test]
    fn severity_invalid_deserialize() {
        let result: Result<Severity, _> = serde_json::from_str(r#""invalid""#);
        assert!(
            result.is_err(),
            "invalid severity should fail to deserialize"
        );
    }

    #[test]
    fn severity_ordering() {
        assert!(Severity::Block < Severity::Warn);
    }

    #[test]
    fn severity_is_blocking() {
        assert!(Severity::Block.is_blocking());
        assert!(!Severity::Warn.is_blocking());
    }

    #[test]
    fn severity_fromstr_round_trip() {
        for sev in [Severity::Block, Severity::Warn] {
            let s = sev.to_string();
            let parsed: Severity = s.parse().unwrap();
            assert_eq!(parsed, sev);
        }
    }

    #[test]
    fn severity_fromstr_invalid() {
        let err = "invalid".parse::<Severity>().unwrap_err();
        assert_eq!(err.type_name, "Severity");
        assert_eq!(err.value, "invalid");
        assert!(err.to_string().contains("Severity"));
    }

    // ── Category ────────────────────────────────────────────────

    #[test]
    fn category_is_any_lowercase_name() {
        for name in ["filesystem", "git", "my-suite", "team_x", "v2"] {
            let c: Category = name.parse().unwrap();
            assert_eq!(c.to_string(), name);
            assert_eq!(c.as_str(), name);
        }
    }

    #[test]
    fn category_serde_round_trip() {
        let c = cat("database");
        let json = serde_json::to_string(&c).unwrap();
        assert_eq!(json, r#""database""#);
        let back: Category = serde_json::from_str(&json).unwrap();
        assert_eq!(back, c);
    }

    #[test]
    fn category_refuses_empty_or_non_lowercase_names() {
        for bad in ["", "Git", "has space", "dot.name"] {
            let err = bad.parse::<Category>().unwrap_err();
            assert_eq!(err.type_name, "Category");
            let result: Result<Category, _> = serde_json::from_str(&format!("{bad:?}"));
            assert!(result.is_err(), "{bad:?}");
        }
    }

    #[test]
    fn category_ordering_is_by_name() {
        assert!(cat("filesystem") < cat("git"));
        assert!(cat("network") < cat("nosql"));
    }

    // ── Decision ────────────────────────────────────────────────

    #[test]
    fn decision_display_all_variants() {
        assert_eq!(Decision::Allow.to_string(), "allow");
        assert_eq!(
            Decision::Block {
                rule: "r".into(),
                message: "m".into()
            }
            .to_string(),
            "block [r]: m"
        );
        assert_eq!(
            Decision::Warn {
                rule: "r".into(),
                message: "m".into()
            }
            .to_string(),
            "warn [r]: m"
        );
    }

    #[test]
    fn decision_equality() {
        assert_eq!(Decision::Allow, Decision::Allow);
        assert_ne!(
            Decision::Allow,
            Decision::Block {
                rule: "r".into(),
                message: "m".into()
            }
        );
        assert_ne!(
            Decision::Block {
                rule: "a".into(),
                message: "m".into()
            },
            Decision::Block {
                rule: "b".into(),
                message: "m".into()
            },
        );
    }

    #[test]
    fn decision_debug() {
        let d = Decision::Block {
            rule: "test".into(),
            message: "msg".into(),
        };
        let debug = format!("{d:?}");
        assert!(debug.contains("Block"));
        assert!(debug.contains("test"));
    }

    #[test]
    fn decision_clone() {
        let d = Decision::Warn {
            rule: "r".into(),
            message: "m".into(),
        };
        let cloned = d.clone();
        assert_eq!(d, cloned);
    }

    #[test]
    fn decision_is_allowed() {
        assert!(Decision::Allow.is_allowed());
        assert!(
            !Decision::Block {
                rule: "r".into(),
                message: "m".into()
            }
            .is_allowed()
        );
        assert!(
            !Decision::Warn {
                rule: "r".into(),
                message: "m".into()
            }
            .is_allowed()
        );
    }

    #[test]
    fn decision_is_blocked() {
        assert!(!Decision::Allow.is_blocked());
        assert!(
            Decision::Block {
                rule: "r".into(),
                message: "m".into()
            }
            .is_blocked()
        );
        assert!(
            !Decision::Warn {
                rule: "r".into(),
                message: "m".into()
            }
            .is_blocked()
        );
    }

    #[test]
    fn decision_from_rule_block() {
        let rule = Rule::builder("test", "pat")
            .severity(Severity::Block)
            .message("danger")
            .build();
        let d = Decision::from_rule(&rule);
        assert!(d.is_blocked());
        assert_eq!(
            d,
            Decision::Block {
                rule: "test".into(),
                message: "danger".into()
            }
        );
    }

    #[test]
    fn decision_from_rule_warn() {
        let rule = Rule::builder("test", "pat")
            .severity(Severity::Warn)
            .message("careful")
            .build();
        let d = Decision::from_rule(&rule);
        assert!(!d.is_blocked());
        assert!(!d.is_allowed());
    }

    // ── Rule ────────────────────────────────────────────────────

    #[test]
    fn rule_serde_json_round_trip() {
        let rule = Rule::builder("test-rule", r"rm\s+-rf")
            .severity(Severity::Block)
            .message("danger")
            .category(cat("filesystem"))
            .test_block("rm -rf /")
            .test_allow("rm file.txt")
            .build();

        let json = serde_json::to_string(&rule).unwrap();
        let back: Rule = serde_json::from_str(&json).unwrap();
        assert_eq!(back.name, "test-rule");
        assert_eq!(back.pattern, r"rm\s+-rf");
        assert_eq!(back.severity, Severity::Block);
        assert_eq!(back.message, "danger");
        assert_eq!(back.category, cat("filesystem"));
        assert_eq!(back.test_block.as_deref(), Some("rm -rf /"));
        assert_eq!(back.test_allow.as_deref(), Some("rm file.txt"));
    }

    #[test]
    fn rule_serde_yaml_round_trip() {
        let rule = Rule::builder("yaml-rule", "pattern")
            .severity(Severity::Warn)
            .message("warning")
            .category(cat("git"))
            .build();

        let yaml = serde_norway::to_string(&rule).unwrap();
        let back: Rule = serde_norway::from_str(&yaml).unwrap();
        assert_eq!(back.name, "yaml-rule");
        assert_eq!(back.severity, Severity::Warn);
        assert!(back.test_block.is_none());
        assert!(back.test_allow.is_none());
    }

    #[test]
    fn rule_optional_test_fields_skip_serializing() {
        let rule = Rule::builder("no-test", "pat").build();
        let json = serde_json::to_string(&rule).unwrap();
        assert!(
            !json.contains("test_block"),
            "test_block should be skipped when None"
        );
        assert!(
            !json.contains("test_allow"),
            "test_allow should be skipped when None"
        );
    }

    #[test]
    fn rule_deserialize_missing_optional_fields() {
        let json =
            r#"{"name":"min","pattern":"p","severity":"block","message":"m","category":"git"}"#;
        let rule: Rule = serde_json::from_str(json).unwrap();
        assert!(rule.test_block.is_none());
        assert!(rule.test_allow.is_none());
    }

    #[test]
    fn rule_display() {
        let rule = Rule::builder("rm-rf-root", r"rm\s+-rf")
            .severity(Severity::Block)
            .message("Recursive force-delete from root")
            .build();
        assert_eq!(
            rule.to_string(),
            "[block] rm-rf-root: Recursive force-delete from root"
        );
    }

    #[test]
    fn rule_equality() {
        let r1 = Rule::builder("a", "p").build();
        let r2 = Rule::builder("a", "p").build();
        assert_eq!(r1, r2);
    }

    // ── RuleBuilder ─────────────────────────────────────────────

    #[test]
    fn builder_defaults() {
        let rule = Rule::builder("name", "pattern").build();
        assert_eq!(rule.name, "name");
        assert_eq!(rule.pattern, "pattern");
        assert_eq!(rule.severity, Severity::Block);
        assert_eq!(rule.category, cat("general"));
        assert!(rule.message.is_empty());
        assert!(rule.test_block.is_none());
        assert!(rule.test_allow.is_none());
    }

    #[test]
    fn builder_all_setters() {
        let rule = Rule::builder("n", "p")
            .severity(Severity::Warn)
            .message("msg")
            .category(cat("docker"))
            .test_block("block cmd")
            .test_allow("allow cmd")
            .build();
        assert_eq!(rule.severity, Severity::Warn);
        assert_eq!(rule.message, "msg");
        assert_eq!(rule.category, cat("docker"));
        assert_eq!(rule.test_block.as_deref(), Some("block cmd"));
        assert_eq!(rule.test_allow.as_deref(), Some("allow cmd"));
    }

    #[test]
    fn builder_accepts_string_types() {
        let name = String::from("owned-name");
        let pattern = String::from("owned-pattern");
        let rule = Rule::builder(name, pattern)
            .message(String::from("owned-message"))
            .test_block(String::from("owned-block"))
            .test_allow(String::from("owned-allow"))
            .build();
        assert_eq!(rule.name, "owned-name");
    }

    // ── GuardrailConfig ─────────────────────────────────────────

    #[test]
    fn config_default_is_empty() {
        let config = GuardrailConfig::default();
        assert!(config.categories.is_empty());
        assert!(config.extra_rules.is_empty());
        assert!(config.disabled_rules.is_empty());
    }

    #[test]
    fn config_serde_round_trip() {
        let mut config = GuardrailConfig::default();
        config.categories.insert("git".to_owned(), false);
        config.disabled_rules.push("rm-rf-root".into());
        config
            .extra_rules
            .push(Rule::builder("custom", "pat").build());

        let yaml = serde_norway::to_string(&config).unwrap();
        let back: GuardrailConfig = serde_norway::from_str(&yaml).unwrap();
        assert_eq!(back.categories.get("git"), Some(&false));
        assert_eq!(back.disabled_rules, vec!["rm-rf-root"]);
        assert_eq!(back.extra_rules.len(), 1);
    }

    #[test]
    fn config_deserialize_empty_yaml() {
        let config: GuardrailConfig = serde_norway::from_str("{}").unwrap();
        assert!(config.categories.is_empty());
        assert!(config.extra_rules.is_empty());
        assert!(config.disabled_rules.is_empty());
    }

    #[test]
    fn config_is_category_enabled_default_true() {
        let config = GuardrailConfig::default();
        assert!(config.is_category_enabled(&cat("git")));
        assert!(config.is_category_enabled(&cat("filesystem")));
    }

    #[test]
    fn config_is_category_enabled_explicit_false() {
        let mut config = GuardrailConfig::default();
        config.categories.insert("git".to_owned(), false);
        assert!(!config.is_category_enabled(&cat("git")));
        assert!(config.is_category_enabled(&cat("filesystem")));
    }

    #[test]
    fn config_is_rule_disabled() {
        let mut config = GuardrailConfig::default();
        config.disabled_rules.push("rm-rf-root".into());
        assert!(config.is_rule_disabled("rm-rf-root"));
        assert!(!config.is_rule_disabled("other-rule"));
    }

    #[test]
    fn config_camel_case_field_names() {
        let yaml = r"
disabledRules:
  - some-rule
extraRules: []
";
        let config: GuardrailConfig = serde_norway::from_str(yaml).unwrap();
        assert_eq!(config.disabled_rules, vec!["some-rule"]);
    }

    #[test]
    fn rule_vec_serde_yaml() {
        let rules = vec![
            Rule::builder("r1", "p1").severity(Severity::Block).build(),
            Rule::builder("r2", "p2").severity(Severity::Warn).build(),
        ];
        let yaml = serde_norway::to_string(&rules).unwrap();
        let back: Vec<Rule> = serde_norway::from_str(&yaml).unwrap();
        assert_eq!(back.len(), 2);
        assert_eq!(back[0].name, "r1");
        assert_eq!(back[1].name, "r2");
    }

    // ── Invalid YAML deserialization ─────────────────────────────

    #[test]
    fn rule_invalid_severity_yaml() {
        let yaml = r#"
- name: bad
  pattern: "x"
  severity: panic
  message: "nope"
  category: git
"#;
        let result: Result<Vec<Rule>, _> = serde_norway::from_str(yaml);
        assert!(
            result.is_err(),
            "invalid severity should fail deserialization"
        );
    }

    #[test]
    fn rule_invalid_category_yaml() {
        let yaml = r#"
- name: bad
  pattern: "x"
  severity: block
  message: "nope"
  category: Not Lowercase
"#;
        let result: Result<Vec<Rule>, _> = serde_norway::from_str(yaml);
        assert!(
            result.is_err(),
            "a category that is not a lowercase name should fail deserialization"
        );
    }

    #[test]
    fn rule_missing_required_field_yaml() {
        let yaml = r"
- name: incomplete
  severity: block
";
        let result: Result<Vec<Rule>, _> = serde_norway::from_str(yaml);
        assert!(result.is_err(), "missing required fields should fail");
    }

    #[test]
    fn config_category_toggles_accept_any_suite_category() {
        let yaml = r"
categories:
  my-suite: false
";
        let config: GuardrailConfig = serde_norway::from_str(yaml).unwrap();
        assert!(!config.is_category_enabled(&cat("my-suite")));
        assert!(config.is_category_enabled(&cat("git")));
    }

    #[test]
    fn config_nested_invalid_extra_rule() {
        let yaml = r#"
extraRules:
  - name: bad
    pattern: "x"
    severity: invalid_severity
    message: "nope"
    category: git
"#;
        let (config, problems) = crate::config::parse_user_config(yaml).unwrap();
        assert!(config.extra_rules.is_empty(), "the invalid rule is skipped");
        assert_eq!(problems.len(), 1);
        assert!(problems[0].contains("entry 0 (bad)"), "{problems:?}");
    }

    #[test]
    fn an_invalid_extra_rule_is_refused_alone() {
        let yaml = r"
extraRules:
  - {name: bad, pattern: x, severity: block, message: m, category: git, exmaples: {}}
  - {name: good, pattern: y, severity: block, message: m, category: git}
disabledRules: [rm-rf-root]
";
        let (config, problems) = crate::config::parse_user_config(yaml).unwrap();
        assert_eq!(config.extra_rules.len(), 1);
        assert_eq!(config.extra_rules[0].name, "good");
        assert_eq!(config.disabled_rules, ["rm-rf-root"]);
        assert!(problems[0].contains("exmaples"), "{problems:?}");
    }

    #[test]
    fn an_unknown_key_is_refused_alone() {
        let yaml = "disabledRule: [x]\ndisabledRules: [y]\nprefilter: {extraCommand: [z]}\n";
        assert!(serde_norway::from_str::<GuardrailConfig>(yaml).is_err());
        let (config, problems) = crate::config::parse_user_config(yaml).unwrap();
        assert_eq!(config.disabled_rules, ["y"]);
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems.iter().any(|p| p.contains("disabledRule")));
        assert!(problems.iter().any(|p| p.contains("key prefilter")));
    }

    #[test]
    fn every_config_struct_refuses_an_unknown_key() {
        assert!(
            serde_norway::from_str::<Rule>(
                "{name: a, pattern: b, severity: block, message: c, category: d, extra: 1}"
            )
            .is_err()
        );
        assert!(serde_norway::from_str::<RuleExamples>("{block: [], deny: []}").is_err());
        assert!(serde_norway::from_str::<ExampleCall>("{input: a, tools: b}").is_err());
        assert!(
            serde_norway::from_str::<ToolInputLimit>(
                "{name: a, tools: [b], field: c, maxChars: 1, message: d, max: 2}"
            )
            .is_err()
        );
        assert!(
            serde_norway::from_str::<ChangeWindow>(
                "{name: a, tag: b, start: c, end: d, ticket: e}"
            )
            .is_err()
        );
        assert!(serde_norway::from_str::<PrefilterOverrides>("{extraCommand: []}").is_err());
        assert!(serde_norway::from_str::<PrefilterSpec>("{command: []}").is_err());
    }

    #[test]
    fn a_window_file_envelope_stays_open_to_its_writer() {
        let f: ChangeWindowFile = serde_norway::from_str(
            "{changeWindows: [], generatedAt: '2026-10-06T00:00:00Z', source: jira}",
        )
        .unwrap();
        assert!(f.change_windows.is_empty());
    }

    #[test]
    fn examples_are_text_or_a_call() {
        let rule: Rule = serde_norway::from_str(
            "{name: a, pattern: b, severity: block, message: c, category: d, tools: [Write], field: file_path, cwd: '/x/', examples: {block: [b, {input: b, tool: Edit, cwd: /x/}]}}",
        )
        .unwrap();
        assert_eq!(rule.examples.block[0], Example::Text("b".into()));
        assert_eq!(rule.examples.block[1].tool(), Some("Edit"));
        assert!(rule.is_scoped());
        let back: Rule = serde_norway::from_str(&serde_norway::to_string(&rule).unwrap()).unwrap();
        assert_eq!(back, rule);
    }
}
