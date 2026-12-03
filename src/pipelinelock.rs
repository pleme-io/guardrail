use std::collections::BTreeSet;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use crate::genlock::parse_commit;
use crate::gitcall::{self, git_text};
use crate::hook::HookInput;
use crate::model::PipelineLock;
use crate::privateterms::slug_of;

pub const RULE: &str = "pipeline-red-kind";

static CLAIM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:^|[\s"'(])Red:[ \t]*(class|bug|none)\b(?:[ \t]+([^\s"'`)]+))?"#)
        .expect("valid regex")
});

static MESSAGE_FLAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|\s)(?:-[a-zA-Z]*[mF]|--message|--file)(?:[\s=]|$)").expect("valid regex")
});

static FILE_FLAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|\s)(?:-[a-zA-Z]*F|--file)(?:=|\s+)(\S+)").expect("valid regex")
});

static REUSE_FLAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|\s)(?:-[cC]|--reuse-message|--reedit-message)(?:=|\s+)(\S+)")
        .expect("valid regex")
});

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Class,
    Bug,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    pub kind: Kind,
    pub path: Option<String>,
}

#[must_use]
pub fn claims(message: &str) -> Vec<Claim> {
    CLAIM
        .captures_iter(message)
        .map(|c| Claim {
            kind: match &c[1] {
                "class" => Kind::Class,
                "bug" => Kind::Bug,
                _ => Kind::None,
            },
            path: c
                .get(2)
                .map(|p| p.as_str().trim_start_matches("./").to_string()),
        })
        .collect()
}

fn compile(patterns: &[String]) -> Vec<Regex> {
    patterns.iter().filter_map(|p| Regex::new(p).ok()).collect()
}

fn any(res: &[Regex], text: &str) -> bool {
    res.iter().any(|re| re.is_match(text))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Unclassified(Vec<String>),
    Unlocked {
        surfaces: Vec<String>,
        problems: Vec<String>,
    },
}

#[must_use]
pub fn judge(cfg: &PipelineLock, staged: &BTreeSet<String>, message: &str) -> Verdict {
    let surface_res = compile(&cfg.surfaces);
    let surfaces: Vec<String> = staged
        .iter()
        .filter(|p| any(&surface_res, p))
        .cloned()
        .collect();
    if surfaces.is_empty() {
        return Verdict::Pass;
    }
    let claims = claims(message);
    if claims.is_empty() {
        return Verdict::Unclassified(surfaces);
    }
    if claims.iter().any(|c| c.kind == Kind::None) {
        return Verdict::Pass;
    }
    let lock_res = compile(&cfg.locks);
    let mut problems = Vec::new();
    for claim in &claims {
        let kind = if claim.kind == Kind::Class {
            "class"
        } else {
            "bug"
        };
        match &claim.path {
            None => problems.push(format!("`Red: {kind}` names no path")),
            Some(p) if !staged.contains(p) => {
                problems.push(format!("`Red: {kind} {p}`: {p} is not staged in this commit"));
            }
            Some(p) if !any(&lock_res, p) => problems.push(format!(
                "`Red: {kind} {p}`: {p} is not a test or gate file (pipelineLock.locks)"
            )),
            Some(_) => return Verdict::Pass,
        }
    }
    Verdict::Unlocked { surfaces, problems }
}

fn lines(text: Option<String>) -> Option<BTreeSet<String>> {
    Some(
        text?
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect(),
    )
}

#[must_use]
pub fn staged(top: &Path, all: bool) -> Option<BTreeSet<String>> {
    let mut paths = lines(git_text(top, &["diff", "--cached", "--name-only", "--no-renames"]))?;
    if all {
        paths.extend(lines(git_text(top, &["diff", "--name-only", "--no-renames"]))?);
    }
    Some(paths)
}

fn message(top: &Path, dir: &Path, command: &str, args: &str) -> String {
    let mut text = command.to_string();
    for c in FILE_FLAG.captures_iter(args) {
        let file = gitcall::unquote(&c[1]);
        if file == "-" {
            continue;
        }
        if let Ok(body) = std::fs::read_to_string(dir.join(gitcall::expand_home(file))) {
            text.push('\n');
            text.push_str(&body);
        }
    }
    for c in REUSE_FLAG.captures_iter(args) {
        if let Some(body) = git_text(top, &["log", "-1", "--format=%B", gitcall::unquote(&c[1])]) {
            text.push('\n');
            text.push_str(&body);
        }
    }
    if args.contains("--amend") && !MESSAGE_FLAG.is_match(args) {
        if let Some(body) = git_text(top, &["log", "-1", "--format=%B", "HEAD"]) {
            text.push('\n');
            text.push_str(&body);
        }
    }
    text
}

fn in_scope(cfg: &PipelineLock, top: &Path) -> bool {
    let repos = compile(&cfg.repos);
    if repos.is_empty() {
        return false;
    }
    git_text(top, &["remote", "get-url", "origin"])
        .and_then(|url| slug_of(&url))
        .is_some_and(|slug| any(&repos, &slug))
}

fn reference(cfg: &PipelineLock) -> String {
    cfg.reference
        .as_deref()
        .map(|r| format!(" Rule: {r}"))
        .unwrap_or_default()
}

#[must_use]
pub fn block(cfg: &PipelineLock, input: &HookInput) -> Option<(String, String)> {
    if !cfg.enable {
        return None;
    }
    let command = input.tool_input.as_ref()?.command.as_deref()?;
    let call = parse_commit(command)?;
    let dir = gitcall::dir(input.cwd.as_deref(), &call.call);
    let top = gitcall::toplevel(&dir)?;
    if !in_scope(cfg, &top) {
        return None;
    }
    let staged = staged(&top, call.all)?;
    let text = message(&top, &dir, command, &call.call.args);
    match judge(cfg, &staged, &text) {
        Verdict::Pass => None,
        Verdict::Unclassified(surfaces) => Some((
            RULE.to_string(),
            format!(
                "This commit changes the pipeline surfaces {}. Say in the commit message which kind of change it is: `Red: class <gate path>` for a pipeline class fixed the forge-gen way (declare once, generate the surface, lock it with a gate that was red once), `Red: bug <test path>` for a real bug with a test that fails without the fix, or `Red: none` when it fixes no red. Name a repo-relative path that this commit stages. A hand patch to a workflow or action.yml never fixes a red.{}",
                surfaces.join(", "),
                reference(cfg)
            ),
        )),
        Verdict::Unlocked { surfaces, problems } => Some((
            RULE.to_string(),
            format!(
                "This commit changes {} and says it fixes a red, but no staged lock backs it: {}. Stage the gate or test that fails without this change and name its repo-relative path after `Red: class` or `Red: bug`.{}",
                surfaces.join(", "),
                problems.join("; "),
                reference(cfg)
            ),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gitcall::fixture::{sh, write};
    use crate::hook::ToolInput;

    fn cfg() -> PipelineLock {
        PipelineLock {
            enable: true,
            repos: vec![r"^acme/(actions|flows)$".to_string()],
            reference: Some("docs/rule.md".to_string()),
            ..PipelineLock::default()
        }
    }

    fn repo(slug: &str) -> tempfile::TempDir {
        let t = tempfile::tempdir().expect("tempdir");
        let d = t.path();
        sh(d, &["init", "-q"]);
        sh(
            d,
            &["remote", "add", "origin", &format!("git@github.com:{slug}.git")],
        );
        write(d, "nix-setup/action.yml", "name: nix-setup\n");
        write(d, "nix-setup/run.tlisp", "(run)\n");
        write(d, "nix-setup/run.test.tlisp", "(deftest a)\n");
        write(d, "tatara-script/action.yml", "name: tatara-script\n");
        write(d, "output-contract-catalog.tsv", "a\tb\n");
        write(d, ".github/workflows/x.yml", "on: push\n");
        write(d, ".github/workflows/x.cases.tsv", "job\tcase\n");
        write(d, "README.md", "x\n");
        sh(d, &["add", "-A"]);
        sh(d, &["commit", "-qm", "init"]);
        t
    }

    fn change(t: &tempfile::TempDir, paths: &[&str]) {
        for p in paths {
            write(t.path(), p, &format!("{p} changed\n"));
            sh(t.path(), &["add", p]);
        }
    }

    fn input(cwd: &Path, command: &str) -> HookInput {
        HookInput {
            tool_name: Some("Bash".into()),
            tool_input: Some(ToolInput {
                command: Some(command.into()),
                ..ToolInput::default()
            }),
            cwd: Some(cwd.to_string_lossy().into_owned()),
        }
    }

    fn run(t: &tempfile::TempDir, command: &str) -> Option<(String, String)> {
        block(&cfg(), &input(t.path(), command))
    }

    #[test]
    fn the_4820f1a_shape_with_no_kind_is_refused_and_names_every_surface() {
        let t = repo("acme/actions");
        change(
            &t,
            &[
                "nix-setup/action.yml",
                "nix-setup/run.tlisp",
                "nix-setup/run.test.tlisp",
                "tatara-script/action.yml",
                "output-contract-catalog.tsv",
            ],
        );
        let (rule, msg) = run(
            &t,
            "git commit -m 'nix-setup: present the token only to private inputs. Lock: run.test.tlisp, 5/5'",
        )
        .expect("blocks");
        assert_eq!(rule, RULE);
        assert!(
            msg.contains("nix-setup/action.yml, tatara-script/action.yml"),
            "{msg}"
        );
        assert!(msg.contains("Rule: docs/rule.md"), "{msg}");
    }

    #[test]
    fn the_86da696_shape_naming_the_patched_surface_as_its_lock_is_refused() {
        let t = repo("acme/actions");
        change(&t, &["nix-setup/action.yml", "output-contract-catalog.tsv"]);
        let (_, msg) = run(
            &t,
            "git commit -m 'nix-setup: call no tatara-script step' -m 'Red: class nix-setup/action.yml'",
        )
        .expect("blocks");
        assert!(msg.contains("is not a test or gate file"), "{msg}");
        assert!(
            run(&t, "git commit -m 'nix-setup: call no tatara-script step'").is_some()
        );
    }

    #[test]
    fn the_2be53bf_shape_with_its_staged_test_passes() {
        let t = repo("acme/actions");
        change(
            &t,
            &[
                "nix-setup/action.yml",
                "nix-setup/run.tlisp",
                "nix-setup/run.test.tlisp",
            ],
        );
        assert_eq!(
            run(
                &t,
                "git commit -m 'nix-setup: scope the token again' -m 'Red: bug nix-setup/run.test.tlisp'"
            ),
            None
        );
    }

    #[test]
    fn a_named_test_that_is_not_staged_is_refused() {
        let t = repo("acme/actions");
        change(&t, &["nix-setup/action.yml"]);
        let (_, msg) = run(&t, "git commit -m 'x' -m 'Red: bug nix-setup/run.test.tlisp'")
            .expect("blocks");
        assert!(msg.contains("is not staged"), "{msg}");
        let (_, msg) = run(&t, "git commit -m 'x' -m 'Red: bug'").expect("blocks");
        assert!(msg.contains("names no path"), "{msg}");
    }

    #[test]
    fn red_none_passes_and_a_commit_with_no_surface_needs_no_kind() {
        let t = repo("acme/actions");
        change(&t, &["tatara-script/action.yml"]);
        assert_eq!(run(&t, "git commit -m 'tatara-script: new input' -m 'Red: none'"), None);
        let t = repo("acme/actions");
        change(&t, &["README.md", "nix-setup/run.tlisp"]);
        assert_eq!(run(&t, "git commit -m 'docs'"), None);
    }

    #[test]
    fn a_workflow_locked_by_its_case_table_passes() {
        let t = repo("acme/flows");
        change(&t, &[".github/workflows/x.yml", ".github/workflows/x.cases.tsv"]);
        assert_eq!(
            run(&t, "git commit -m 'x: a job' -m 'Red: class ./.github/workflows/x.cases.tsv'"),
            None
        );
        assert!(run(&t, "git commit -m 'x: a job'").is_some());
    }

    #[test]
    fn a_repo_out_of_scope_or_a_disabled_lock_passes() {
        let t = repo("acme/widget");
        change(&t, &["nix-setup/action.yml"]);
        assert_eq!(run(&t, "git commit -m x"), None);
        let t = repo("acme/actions");
        change(&t, &["nix-setup/action.yml"]);
        let off = PipelineLock {
            enable: false,
            ..cfg()
        };
        assert_eq!(block(&off, &input(t.path(), "git commit -m x")), None);
        let unscoped = PipelineLock {
            repos: Vec::new(),
            ..cfg()
        };
        assert_eq!(block(&unscoped, &input(t.path(), "git commit -m x")), None);
        assert!(run(&t, "git commit -m x").is_some());
    }

    #[test]
    fn the_message_is_read_from_a_heredoc_a_file_and_an_amend() {
        let t = repo("acme/actions");
        change(&t, &["nix-setup/action.yml", "nix-setup/run.test.tlisp"]);
        let heredoc = "git commit -q -m \"$(cat <<'EOF'\nnix-setup: x\n\nRed: bug nix-setup/run.test.tlisp\nEOF\n)\"";
        assert_eq!(run(&t, heredoc), None);
        write(t.path(), "msg.txt", "x\n\nRed: none\n");
        assert_eq!(run(&t, "git commit -F msg.txt"), None);
        assert!(run(&t, "git commit -F absent.txt").is_some());
        sh(t.path(), &["commit", "-qm", "base\n\nRed: none"]);
        write(t.path(), "nix-setup/action.yml", "name: nix-setup\nsteps: 2\n");
        sh(t.path(), &["add", "nix-setup/action.yml"]);
        assert_eq!(run(&t, "git commit --amend --no-edit"), None);
        assert!(run(&t, "git commit --amend -m 'new subject'").is_some());
    }

    #[test]
    fn commit_all_counts_tracked_worktree_changes() {
        let t = repo("acme/actions");
        write(t.path(), "nix-setup/action.yml", "changed\n");
        assert_eq!(run(&t, "git commit -m x"), None);
        assert!(run(&t, "git commit -am x").is_some());
    }

    #[test]
    fn a_command_that_is_not_a_commit_passes() {
        let t = repo("acme/actions");
        change(&t, &["nix-setup/action.yml"]);
        assert_eq!(run(&t, "git status"), None);
        assert_eq!(run(&t, "echo git commit -m x"), None);
    }

    #[test]
    fn claims_parse_kind_and_path() {
        assert_eq!(
            claims("subject\n\nRed: class tools/cycle.b\nRed: none"),
            vec![
                Claim {
                    kind: Kind::Class,
                    path: Some("tools/cycle.b".into())
                },
                Claim {
                    kind: Kind::None,
                    path: None
                }
            ]
        );
        assert!(claims("Redo: class x").is_empty());
        assert!(claims("Red: maybe x").is_empty());
        assert_eq!(claims("-m \"Red: bug a/b.test.b\"")[0].path.as_deref(), Some("a/b.test.b"));
    }
}
