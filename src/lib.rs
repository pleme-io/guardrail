pub mod biometric;
pub mod cache;
pub mod config;
pub mod dispatch;
pub mod engine;
pub mod generated;
pub mod genlock;
pub mod gitcall;
pub mod hook;
pub mod journal;
pub mod lexicon;
pub mod limits;
pub mod model;
pub mod pipelinelock;
pub mod privateterms;
pub mod production;
pub mod react;
pub mod schema;
pub mod scope;
pub mod shell;
pub mod testing;
pub mod windows;

// Re-export hayai types that guardrail consumers use
pub use hayai::cache::{CacheStore, Fingerprinter, FixedFingerprinter, MemCache};
pub use hayai::engine::{
    ChainedNormalizer, IdentityNormalizer, Normalizer, NullPrefilter, PathNormalizer, Prefilter,
};

// Re-export domain types
pub use cache::{FsCache, FsFingerprinter};
pub use config::{DefaultsProvider, DirectoryProvider, MockProvider, RuleProvider};
pub use engine::{
    NixStoreNormalizer, PrefixPrefilter, ProductionNormalizer, RegexEngine, RuleEngine,
    SqlCommentStripper,
};
pub use model::{
    Category, Decision, Example, ExampleCall, GuardrailConfig, ParseEnumError, Rule, RuleBuilder,
    RuleExamples, Severity,
};
