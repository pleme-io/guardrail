# guardrail

**Defensive guardrails for AI coding agents.** AI agents execute shell commands.
Some are catastrophic and irreversible — `rm -rf /`, `DROP TABLE`,
`terraform destroy`, `kubectl delete namespace`. Telling an agent to "be careful"
is the honor system. **guardrail replaces the honor system with code.**

`guardrail` is a Rust binary that intercepts every shell command *before*
execution, pattern-matches it against destructive operations, and blocks the
dangerous ones — not with a prompt or a warning, but with a hard rejection the
agent harness honors. A safe command is waved through in ~50 ns without a heap
allocation; a dangerous one is matched against ~2,500 rules in single-digit
microseconds.

> Part of the [pleme-io](https://github.com/pleme-io) substrate. Operates under
> Constructive Substrate Engineering — see `CLAUDE.md`.

---

## Why

Context tells an agent what it knows. Skills tell it what it can do. guardrail is
the other axis: **what the agent must not do** — a defensive boundary enforced in
code rather than prose. Even with zero configuration, the compiled-in defaults
catch the most dangerous operations. Wire the hook once and every command an
agent tries to run is checked.

guardrail is **defensive only**: it blocks dangerous operations, it never
performs them.

---

## How a command gets checked

Every command flows through a three-stage pipeline, fastest first. The engine is
generic over its preprocessing — `RegexEngine<N: Normalizer, P: Prefilter>` —
so production uses zero-cost defaults and tests substitute isolating
implementations through the same type.

```
Agent says: "run this command"
    │
    ▼
┌─────────────────────────────┐
│ 1. NORMALIZE                │  trait Normalizer → Cow<str>
│    Strip /nix/store/ paths  │  NixStoreNormalizer (prod) / IdentityNormalizer (test)
│    Cow::Borrowed when clean │  ZERO ALLOCATION on the 99%+ of commands with no path
└─────────────┬───────────────┘
              ▼
┌─────────────────────────────┐
│ 2. PREFILTER                │  trait Prefilter → bool
│    Scan leading words vs a  │  PrefixPrefilter (prod) / NullPrefilter (test)
│    known-dangerous prefix   │  + byte-level case-insensitive SQL keyword scan
│    set; no Vec, no upper()  │  ZERO ALLOCATION — ~99% of commands exit here in ~50 ns
└─────────────┬───────────────┘
              │ (only dangerous prefixes continue)
              ▼
┌─────────────────────────────┐
│ 3. REGEXSET DFA             │  all rules compiled into ONE DFA
│    Single-pass match across │  O(input_length), not O(pattern_count)
│    every pattern at once    │  early-exit on first Block
│    Block → JSON reject      │
│    Warn  → stderr only      │
│    Allow → silent pass      │
└─────────────────────────────┘
```

Safe commands like `ls`, `cargo test`, `git status` exit at stage 2 — they never
touch the regex engine. Only commands beginning with a known-dangerous prefix
(`rm`, `git`, `kubectl`, `aws`, `psql`, `terraform`, …) reach the full DFA match.

### Beyond single-command matching

- **Write-journal chaining detection** — when a `Write`/`Edit` lands dangerous
  content on disk, it is journaled (`$XDG_RUNTIME_DIR/guardrail/write-journal.json`,
  entries expire after 5 minutes). A later `Bash` call that executes that file is
  caught as a chain, not just per command.
- **Touch ID bypass** (macOS) — when a rule blocks, an interactive user can
  authenticate via Touch ID to override that single block: a hardware-backed
  "are you sure?" that never requires disabling the rule. A no-op on non-macOS
  platforms or in non-TTY contexts.

---

## Install / build

Nix flake (preferred):

```bash
nix build              # build the binary
nix run . -- list      # run a subcommand
```

Cargo:

```bash
cargo build --release
cargo test             # 171 tests, including auto-derived per-rule validation
```

Edition 2024, Rust 1.89.0+, MIT.

---

## CLI

```bash
guardrail check      # read hook JSON from stdin, emit a decision (the hook entrypoint)
guardrail compile    # pre-compile rules to ~/.cache/guardrail/compiled.json
guardrail validate   # validate the config file + all rules
guardrail list       # show every active rule
guardrail hook <EVENT>  # run the actions configured under hooks.<EVENT>; silent when there are none
```

`check` is what an agent's pre-tool hook invokes; the others are operator tools.

---

## What gets blocked

**~2,500 rules.** A category is any lowercase name a suite chooses; the bundled
generic suites use `filesystem`, `git`, `database`, `kubernetes`, `nix`,
`docker`, `secrets`, `terraform`, `cloud`, `flux`, `process`, `network` and
`nosql`. Organisation-specific suites live in their own repos and are added
through `rules.d/`.

### Compiled-in defaults (always active, zero config)

| Category | Examples | Severity |
|----------|----------|----------|
| Filesystem | `rm -rf /`, `dd of=/dev/sda`, `mkfs` | Block |
| Git | force-push to main, `reset --hard`, `clean -f` | Block / Warn |
| Database | `DROP TABLE`, `TRUNCATE`, `DELETE` without `WHERE` | Block |
| Kubernetes | delete namespace, `delete --all`, helm uninstall prod | Block |
| Nix | `collect-garbage -d`, `store gc` | Warn |
| Docker | `system prune`, `volume prune` | Warn |
| Secrets | decrypt-and-pipe, echo of secret vars | Warn |
| Terraform | `destroy`, `force-unlock`, `state rm`, `pulumi destroy` | Block |
| Flux | uninstall, delete source / kustomization | Block / Warn |

### Plugin suites (deployed to `~/.config/guardrail/rules.d/`)

| Suite | Rules | Coverage |
|-------|------:|----------|
| `sql.yaml` | 45 | `DROP` across object types, `ALTER … DROP COLUMN`, `REVOKE`, migration tools (sqlx, diesel, prisma, liquibase, flyway, rails, django) |
| `aws.yaml` | 26 | EC2, S3, RDS, EKS, IAM, Lambda, CloudFormation, Route53, KMS |
| `aws-generated.yaml` | ~2,250 | **every AWS service** — auto-generated from the AWS SDK models |
| `azure.yaml` | 18 | VM, AKS, SQL, CosmosDB, Storage, KeyVault, DNS |
| `gcp.yaml` | 14 | Compute, GKE, SQL, Spanner, Storage, Functions, Pub/Sub |
| `nosql.yaml` | 8 | Redis `FLUSHALL`, MongoDB drop, Elasticsearch delete, Cassandra `DROP KEYSPACE` |
| `process.yaml` | 6 | `kill -9`, `shutdown`, `systemctl stop` of critical units |
| `network.yaml` | 6 | `iptables -F`, `ufw disable`, `nft flush` |

Each suite is independently toggleable; each individual rule is disableable by
name.

### Rule format

```yaml
- name: rm-rf-root
  pattern: 'rm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+/\s*$'
  severity: block
  message: "Recursive force-delete from root"
  category: filesystem
  test_block: "rm -rf /"        # optional: this command MUST match the pattern
  test_allow: "rm -rf ./target" # optional: this command must NOT match
  examples:                     # optional: more cases; an entry is a string or {input, tool, cwd}
    block: ["rm -rf / --no-preserve-root"]
    allow: ["rm -rf build/"]
  window: team-production       # optional: allowed only inside an open change window with this tag
  tools: [Write, Edit]          # optional: exact tool names the rule applies to
  field: file_path              # optional: the tool_input field the pattern reads
  cwd: '/team-repos/'           # optional: regex the call's working directory must match
```

Every key is checked: an unknown key is a parse error for that entry, which is
skipped while its siblings keep working, and `guardrail validate` fails naming it.
`guardrail schema` prints every accepted key by struct.

---

## Auto-generation from API specs

Hand-writing rules doesn't scale to cover every cloud API. The sibling tool
[guardrail-gen](https://github.com/pleme-io/guardrail-gen) generates rules — with
their test cases — straight from OpenAPI specs and AWS SDK models:

```
API spec (OpenAPI / AWS SDK)
    │  parse every operation
    ▼  filter: is_destructive()  (DELETE method, or name contains
    │     delete/destroy/terminate/remove/purge/revoke/drop/truncate/…)
    ▼  classify risk tier        (database/key/secret → block; tag/metric → warn)
    ▼  emit CLI regex pattern    (operationId → kebab-case)
    ▼  emit test_block + test_allow  (deterministic — the generator knows the CLI syntax)
    ▼
rules.d/{service}.yaml
```

Because the generator knows the exact CLI syntax at generation time, the test
commands are deterministic — no regex reverse-engineering. New API coverage is
one `guardrail-gen generate` away.

---

## Configuration

`~/.config/guardrail/guardrail.yaml` (shikumi convention):

```yaml
categories:
  cloud: false              # disable an entire category
disabledRules:
  - rm-rf-root              # disable a specific rule by name
extraRules:
  - name: protect-prod-db
    pattern: 'psql.*production'
    severity: block
    message: "Direct production database access"
    category: database
```

Five scope levels, broad to narrow: master toggle → category → suite → individual
rule → custom additions.

### Hook actions

`guardrail hook <EVENT>` is one entrypoint for every Claude Code hook event
(the list is `hooks/events.json`, with the payload field each event's matcher
tests). It runs the actions under `hooks.<EVENT>` in order and does nothing,
with no output and exit 0, for an event with no actions or an event this build
does not know.

```yaml
hooks:
  PreToolUse:
    - action: check          # the rule engine, same decision as `guardrail check`
      matcher: Bash
    - action: inputLimit     # toolInputLimits, same as `guardrail input-limit`
      matcher: mcp__atlassian__.*
  PostToolUse:
    - action: searchAdvise   # also searchNudge, mintAdvise, genLockTie
      matcher: Grep|Glob
  UserPromptSubmit:
    - action: react          # mark: record the turn start for this session
      reaction: mark
      enabled: true
  Stop:
    - action: react          # sound: afplay when the turn ran at least 90 s
      reaction: sound
      minTurnSecs: 90
      enabled: true
    - action: exec           # payload on stdin; its decision is passed through
      command: [/path/to/tool, --flag]
```

`react` never blocks and never fails the session: a missing session id, an
unwritable state directory or a failed spawn is reported on stderr and skipped.
It is off until `enabled: true`. The turn start lives under
`$XDG_STATE_HOME/guardrail/turns/<session>`.

A matcher follows Claude Code's rules: empty or `*` matches everything, `A|B`
matches those exact names, anything else is a regex. A block or a `decision:
block` / `permissionDecision: deny` / `continue: false` from an exec stops the
remaining actions; exec exit 2 is passed through as a blocking exit, any other
failure is reported and skipped. A malformed entry is skipped on its own and
named by `guardrail validate`.

### Private terms gate

`privateTermsGate` (a `PreToolUse` action for `Bash|Write|Edit`, also
`guardrail private-terms-gate`) keeps private names out of public repos. A
`git commit` is judged on its staged diff (the work tree's for `-a`) and its
`-m` text, a `git push` on every commit no remote ref holds yet, messages
included, and a Write or Edit on the text it writes. Only added lines count, so
a commit that removes a term passes. The repo is the one git resolves from the
command's directory, and it is public when its `origin` slug is in
`publicRepos` or a `visibilityFiles` posture file marks it public.

```yaml
privateTerms:
  enable: true
  terms: [tenant-a]
  termFiles: [~/path/to/denylist.yaml]   # entries: [{term | pattern, scope}]
  publicRepos: [acme/widget]
  visibilityFiles:
    - { path: ~/path/to/org.yaml, owner: acme }
```

The terms belong in private configuration only: a public file that lists them
publishes them. Any read failure (no repo, no remote, an unreadable file)
passes.

### Pipeline lock

`pipelineLock` (a `PreToolUse` action for `Bash`, also `guardrail
pipeline-lock`) makes a commit that changes a pipeline surface say what kind of
change it is. In a repo whose `origin` slug matches `repos`, a `git commit`
that stages a path matching `surfaces` (default: workflows and `action.yml`)
needs one line in its message:

| Line | Meaning | Passes when |
| --- | --- | --- |
| `Red: class <path>` | a pipeline class, fixed where it is declared and locked by a gate | the path is staged and matches `locks` |
| `Red: bug <path>` | a real bug, fixed with a test that fails without the fix | the path is staged and matches `locks` |
| `Red: none` | the change fixes no red | always |

The message is read from the command (`-m`, a heredoc), a `-F` file, a `-C`
or `-c` commit, or `HEAD` for `--amend` with no new message. Staged paths are
the index, plus the work tree's tracked changes for `-a`.

```yaml
pipelineLock:
  enable: true
  repos: ['^acme/(actions|flows)$']
  locks: ['(^|/)tests?/', '[._-]test\.[^/]+$', '\.cases\.tsv$', '^tools/']
  reference: docs/pipeline-reds.md
```

It is off by default, and with no `repos` it never blocks. Any read failure
passes.

`treeGates` run a repo's own gate program on the tree the commit would make,
whatever its `Red:` line says. When a staged path matches `paths`, every
tracked match is exported from the index (the work tree for `-a`) to
`$INPUT_ROOT`, and `command` (default `blue run`) runs `program` from the repo
top. A failing run blocks only when an output line matches `refuse`, and the
block names those lines. A repo without the program, a spawn failure or a run
over 30 s passes.

```yaml
  treeGates:
    - name: composite-graph-lint
      repos: ['^acme/actions$']
      program: composite-graph-lint/run.b
      paths: ['(^|/)action\.ya?ml$']
      refuse: '^(CYCLE|TOO DEEP) '
```

---

## Performance

The binary runs on every command, so it must be fast.

| Path | Time | Allocation |
|------|------|-----------|
| Safe command (prefilter rejects at prefix) | ~50 ns | zero |
| Dangerous command, cached rules (DFA) | ~1–13 ms | zero in the matcher (`Cow::Borrowed`) |
| Full compile (~2,500 rules) | ~300 ms | `RegexSet` DFA build + cache write |
| First invocation (cold) | ~320 ms | full compile, then cached |

`RegexSet` compiles every pattern into a single DFA: one pass through the input
regardless of rule count — O(input_length), not O(pattern_count). Compiled rules
are cached at `~/.cache/guardrail/compiled.json` and invalidated by a fingerprint
over the config + rule-directory mtimes, so steady-state startup is a single JSON
deserialize.

---

## Testing

**171 tests** validate every rule at two levels — and the test commands are
**auto-derived from the patterns**, so a new rule is exercised without anyone
writing a test by hand:

| Level | Validates | Coverage |
|-------|-----------|----------|
| Regex | the (derived or declared) test command matches each pattern | every rule |
| Engine | the test command produces the right decision through the full pipeline | every rule |
| Benchmark | compile time + per-rule match time stay within thresholds | every rule |
| Unit | normalizer, prefilter, `Display`, edge cases (empty, unicode, long) | all code paths |
| CLI integration | hook JSON → decision, end-to-end | many scenarios |

Rules with explicit `test_block` / `test_allow` take priority; otherwise a
matching command is synthesized from the regex. `Rule::builder("name", "pattern")
.severity(Warn).build()` keeps test construction terse.

---

## Agent integration

guardrail is agent-agnostic — the same binary, config, suites, and cache protect
any agent with a pre-execution hook:

| Agent | Hook event |
|-------|------------|
| Claude Code | `PreToolUse` (Bash matcher) |
| Cursor | `preToolUse` |

Adding guardrail to a new agent is one line of hook wiring; everything else is
shared.

In the pleme-io fleet the wiring is declarative: this flake's home-manager
module (one module-trio spec, typed options mirroring the Rust config 1:1)
renders `guardrail.yaml` and the enabled suites into `rules.d/` through a
derivation that runs `guardrail validate`, and runs `guardrail compile` from a
`home.activation` hook; `blackmatter-claude` imports it and wires the hooks into
the agent's settings — so every workstation gets the same guardrails by
construction.

---

## Architecture

The matching primitives — `Normalizer`, `Prefilter`, `RuleEngine`, `CacheStore`,
`Fingerprinter` — come from the shared [`hayai`](https://crates.io/crates/hayai)
crate and are re-exported from `guardrail`'s root, so production and test wiring
differ only by type parameter:

```rust
RegexEngine::new(rules)                                             // production
RegexEngine::with_plugins(rules, IdentityNormalizer, NullPrefilter) // full-DFA test
```

| Trait | Purpose | Production | Testing |
|-------|---------|-----------|---------|
| `Normalizer` | command preprocessing (`Cow<str>`, zero-alloc) | `NixStoreNormalizer` | `IdentityNormalizer` |
| `Prefilter` | fast-reject safe commands (zero-alloc byte scan) | `PrefixPrefilter` | `NullPrefilter` |
| `RuleEngine` | match commands against rules | `RegexEngine<N, P>` | via `with_plugins` |
| `RuleProvider` | composable rule sources | `DefaultsProvider`, `DirectoryProvider` | `MockProvider` |
| `CacheStore` | persist compiled rules | `FsCache` | `MemCache` |
| `Fingerprinter` | detect config staleness | `FsFingerprinter` | `FixedFingerprinter` |

| Module | Responsibility |
|--------|----------------|
| `model` | data types, builder, `Display` impls (`Rule`, `Decision`, `Severity`, `Category`) |
| `engine` | matching pipeline + traits (`RegexEngine`, `NixStoreNormalizer`, `PrefixPrefilter`) |
| `config` | rule resolution + providers (`DefaultsProvider`, `DirectoryProvider`) |
| `cache` | fingerprint-based caching of compiled rules |
| `hook` | agent hook-JSON parsing (`HookInput`, `parse_reader`, `extract_command`) |
| `journal` | write-journal for chained-execution detection |
| `biometric` | Touch ID bypass on macOS |
| `testing` | auto-derived per-rule validation + benchmarks |

---

## Design principles

- **Defense in depth** — compiled-in defaults (always active) + plugin suites
  (deployed) + custom rules (user-defined). Even with zero config the defaults
  catch the worst operations.
- **Zero-config protection** — the binary ships with working compiled-in rules.
  Install, wire the hook, done.
- **Performance by construction** — one DFA for all patterns; a zero-alloc
  prefilter that skips the DFA for ~99% of commands; a cache that eliminates YAML
  parsing after first run. The ceiling is process startup, not matching.
- **Fully testable** — every external dependency (filesystem, cache, rule source,
  normalizer, prefilter) sits behind a trait with a test implementation; every
  rule is validated at regex + engine level.
- **Auto-generatable** — rules and their test cases are emitted from any OpenAPI
  spec or SDK model by a deterministic filter + risk classifier.

---

## Related

| Repo | Purpose |
|------|---------|
| [guardrail](https://github.com/pleme-io/guardrail) | the binary — `check` / `compile` / `validate` / `list` |
| [guardrail-gen](https://github.com/pleme-io/guardrail-gen) | auto-generate rules + test cases from OpenAPI / SDK specs |

---

## License

MIT.
