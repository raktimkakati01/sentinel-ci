//! Failure triage: turn a failed step's log tail into a probable cause and a concrete next action.
//! Pure heuristics (no network, no LLM) so it is deterministic, instant and testable.
use serde::Serialize;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Hint {
    pub cause: &'static str,
    pub confidence: &'static str,
    pub evidence: String,
    pub fix: &'static str,
}

struct Rule {
    cause: &'static str,
    needles: &'static [&'static str],
    fix: &'static str,
    strong: bool,
}

const RULES: &[Rule] = &[
    Rule { cause: "out of memory", needles: &["out of memory", "oom-kill", "cannot allocate memory", "java.lang.outofmemoryerror", "killed"], fix: "Raise the step's memory (container `memory:` limit or host RAM), or reduce parallelism (fewer matrix jobs / sbt/gradle workers).", strong: true },
    Rule { cause: "command not found", needles: &["command not found", ": not found", "no such file or directory (os error 2)", "is not recognized as"], fix: "The tool isn't installed in this environment. Add an install step, or run the step in a container `image:` that includes it.", strong: true },
    Rule { cause: "permission denied", needles: &["permission denied", "eacces", "operation not permitted"], fix: "Check file modes and the user the step runs as; containers run as non-root with all capabilities dropped.", strong: true },
    Rule { cause: "network / DNS failure", needles: &["could not resolve host", "temporary failure in name resolution", "connection refused", "connection timed out", "econnreset", "etimedout", "network is unreachable", "tls handshake"], fix: "The step could not reach the network. If it uses `network: false`, remove that; otherwise check proxy/DNS/firewall and retry (`retries: 2`).", strong: true },
    Rule { cause: "disk full", needles: &["no space left on device", "enospc", "disk quota exceeded"], fix: "Free disk on the runner (old workspaces under `<data>/workspaces`) or cache fewer paths.", strong: true },
    Rule { cause: "dependency resolution", needles: &["unresolved dependency", "could not resolve dependencies", "no matching distribution", "err! 404", "npm err! code e404", "version conflict", "could not find artifact"], fix: "A package/version could not be resolved. Pin a version that exists, check registry credentials (use a secret), and prefer a lockfile.", strong: true },
    Rule { cause: "authentication failure", needles: &["401 unauthorized", "403 forbidden", "authentication failed", "permission to", "bad credentials", "invalid token", "access denied"], fix: "Credentials were rejected. Verify the secret exists (Secrets page), hasn't expired, and has the needed scope.", strong: true },
    Rule { cause: "timeout", needles: &["step timed out", "timeout exceeded", "timed out after"], fix: "Raise the step `timeout:` or find what is hanging (an interactive prompt? add `-y`/`--no-input`).", strong: true },
    Rule { cause: "compilation error", needles: &["error[e", "error: could not compile", "syntaxerror", "compilation failed", "cannot find symbol", "[error] (compile"], fix: "The code doesn't build. Fix the first compiler error in the log (later ones are usually follow-ups).", strong: false },
    Rule { cause: "test failure", needles: &["tests failed", "test failed", "failing", "assertionerror", "assertion failed", "failed tests", "expected:"], fix: "One or more tests failed. Start with the first failing test; re-run it locally with the same env vars.", strong: false },
    Rule { cause: "policy gate", needles: &["gate failed"], fix: "Security policy rejected the run. See the Findings tab; fix, or add a justified `.sentinelignore` / `# sentinel:ignore` for false positives.", strong: true },
];

pub fn analyze(lines: &[String], exit_code: Option<i32>) -> Vec<Hint> {
    let mut hints: Vec<Hint> = vec![];
    // later lines matter more: scan from the end
    for rule in RULES {
        let hit = lines.iter().rev().find(|l| {
            let low = l.to_ascii_lowercase();
            rule.needles.iter().any(|n| low.contains(n))
        });
        if let Some(l) = hit {
            hints.push(Hint { cause: rule.cause, confidence: if rule.strong { "high" } else { "medium" }, evidence: l.trim().chars().take(160).collect(), fix: rule.fix });
        }
    }
    match exit_code {
        Some(137) if !hints.iter().any(|h| h.cause == "out of memory") => {
            hints.push(Hint { cause: "killed (SIGKILL)", confidence: "medium", evidence: "exit code 137".into(), fix: "The process was killed — usually out of memory or a timeout/cancel. Check memory limits." })
        }
        Some(127) if !hints.iter().any(|h| h.cause == "command not found") => {
            hints.push(Hint { cause: "command not found", confidence: "high", evidence: "exit code 127".into(), fix: "The shell could not find a command. Install it or use an `image:` that has it." })
        }
        Some(126) => hints.push(Hint { cause: "permission denied", confidence: "medium", evidence: "exit code 126".into(), fix: "The file is not executable (chmod +x) or is on a noexec mount." }),
        _ => {}
    }
    hints.sort_by_key(|h| match h.confidence { "high" => 0, _ => 1 });
    hints.truncate(3);
    hints
}

#[cfg(test)]
mod tests {
    use super::*;
    fn l(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }
    #[test]
    fn classifies_common_failures() {
        let h = analyze(&l(&["$ sbt compile", "sh: sbt: command not found"]), Some(127));
        assert_eq!(h[0].cause, "command not found");
        assert!(h[0].fix.contains("image"));
        let h = analyze(&l(&["npm ERR! code E404", "npm ERR! 404 Not Found"]), Some(1));
        assert_eq!(h[0].cause, "dependency resolution");
        let h = analyze(&l(&["curl: (6) Could not resolve host: registry.example.com"]), Some(6));
        assert_eq!(h[0].cause, "network / DNS failure");
        let h = analyze(&l(&["java.lang.OutOfMemoryError: Java heap space"]), Some(1));
        assert_eq!(h[0].cause, "out of memory");
    }
    #[test]
    fn explains_security_gate_failures() {
        for line in ["✗ GATE FAILED", "POLICY GATE FAILED (implicit — pipeline had no explicit gate step)"] {
            assert_eq!(analyze(&l(&[line]), Some(1))[0].cause, "policy gate", "{line}");
        }
    }
    #[test]
    fn exit_codes_alone_are_enough_and_unknowns_stay_quiet() {
        assert_eq!(analyze(&l(&["something"]), Some(137))[0].cause, "killed (SIGKILL)");
        assert_eq!(analyze(&l(&["something"]), Some(127))[0].cause, "command not found");
        assert!(analyze(&l(&["all good"]), Some(1)).is_empty(), "no guessing without evidence");
    }
    #[test]
    fn ranks_high_confidence_first_and_caps_at_three() {
        let h = analyze(&l(&["error: could not compile `x`", "Permission denied (publickey)", "401 Unauthorized", "tests failed", "no space left on device"]), Some(1));
        assert!(h.len() <= 3);
        assert!(h.iter().all(|x| x.confidence == "high") || h[0].confidence == "high");
        assert!(h.iter().any(|x| x.cause == "permission denied"));
    }
}
