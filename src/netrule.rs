//! Connection rules made from the Network tab: "block / ask / allow this program to this host, or everywhere".
//! The rule is appended to the user's configuration file (their text and comments stay) and then enforced by
//! `gatewizz firewall apply`, which asks for administrator rights through UAC like any firewall change.

// Used by the Windows UI and monitor only, but tested everywhere.
#![cfg_attr(not(windows), allow(dead_code))]

use crate::config::Config;
use crate::connections::LiveConnection;
use crate::firewall::{Net, Rule, RuleAction};
use crate::process::Process;
use std::path::Path;

/// How wide a rule from the Network tab is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// This program to this host (its name if a DNS lookup named it, else its IP), any port.
    Host,
    /// This program, any address.
    Anywhere,
}

/// The rule for `conn`, or `None` when its program is unknown (WFP needs a program path). `stamp_ms` keeps ids unique.
pub fn rule(
    conn: &LiveConnection,
    action: RuleAction,
    scope: Scope,
    stamp_ms: u128,
) -> Option<Rule> {
    let Process::Known { image, .. } = &conn.process else {
        return None;
    };
    let verb = match action {
        RuleAction::Allow => "allow",
        RuleAction::Block => "block",
        RuleAction::Ask => "ask",
    };
    let (host, ip) = match (scope, &conn.hostname) {
        (Scope::Anywhere, _) => (Vec::new(), Vec::new()),
        (Scope::Host, Some(name)) => (vec![name.clone()], Vec::new()),
        (Scope::Host, None) => (Vec::new(), vec![Net::single(conn.remote.ip())]),
    };
    Some(Rule {
        id: format!(
            "network-{verb}-{}-{stamp_ms}",
            crate::firewall::file_name(image).to_ascii_lowercase()
        ),
        process: vec![image.clone()],
        host,
        ip,
        port: Vec::new(),
        protocol: Default::default(),
        action,
        expires: None,
    })
}

/// What a rule does, in words: `Block chrome.exe → example.com`.
pub fn describe(rule: &Rule) -> String {
    let verb = match rule.action {
        RuleAction::Allow => "Allow",
        RuleAction::Block => "Block",
        RuleAction::Ask => "Ask about",
    };
    let program = rule
        .process
        .first()
        .map_or("?", |p| crate::firewall::file_name(p));
    let target = match (rule.host.first(), rule.ip.first()) {
        (Some(host), _) => host.clone(),
        (None, Some(ip)) => ip.to_string(),
        (None, None) => "anywhere".into(),
    };
    format!("{verb} {program} → {target}")
}

/// `text` with `rule` appended, if the result is still a valid configuration. Unlike the firewall service, this never
/// rewrites the user's file: if appending does not parse (rules written inline), the user adds the rule by hand.
pub fn appended(text: &str, rule: &Rule) -> Result<String, String> {
    let new = format!(
        "{text}{}",
        crate::prompt::rule_toml(rule, "the Network tab")
    );
    Config::parse(&new)
        .map_err(|e| format!("the rule would make the configuration invalid: {e}"))?;
    Ok(new)
}

/// Appends `rule` to the configuration file at `path`, replacing it in one step.
pub fn add_to_file(path: &Path, rule: &Rule) -> Result<(), String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let new = appended(&text, rule)?;
    let tmp = path.with_extension("toml.tmp");
    std::fs::write(&tmp, new).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("cannot replace {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn conn(hostname: Option<&str>) -> LiveConnection {
        LiveConnection {
            process: Process::Known {
                pid: 7,
                start: 1,
                image: r"C:\Tools\curl.exe".into(),
                user: String::new(),
            },
            local: "10.0.0.2:50000".parse().unwrap(),
            remote: "93.184.216.34:443".parse().unwrap(),
            hostname: hostname.map(str::to_string),
            direction: crate::connections::Direction::Outbound,
            first_seen: false,
            opened: Instant::now(),
            bytes: None,
            geo: None,
            flags: Vec::new(),
        }
    }

    #[test]
    fn rules_pin_the_program_path_and_name_or_ip() {
        let named = rule(
            &conn(Some("example.com")),
            RuleAction::Block,
            Scope::Host,
            5,
        )
        .unwrap();
        assert_eq!(named.id, "network-block-curl.exe-5");
        assert_eq!(named.process, [r"C:\Tools\curl.exe"]);
        assert_eq!(named.host, ["example.com"]);
        assert!(named.ip.is_empty() && named.port.is_empty());
        assert_eq!(describe(&named), "Block curl.exe → example.com");

        let by_ip = rule(&conn(None), RuleAction::Ask, Scope::Host, 6).unwrap();
        assert_eq!(by_ip.ip, [Net::single("93.184.216.34".parse().unwrap())]);
        assert_eq!(describe(&by_ip), "Ask about curl.exe → 93.184.216.34");

        let everywhere = rule(
            &conn(Some("example.com")),
            RuleAction::Allow,
            Scope::Anywhere,
            7,
        )
        .unwrap();
        assert!(everywhere.host.is_empty() && everywhere.ip.is_empty());
        assert_eq!(describe(&everywhere), "Allow curl.exe → anywhere");

        let mut unknown = conn(None);
        unknown.process = Process::Unknown("WSL or VM");
        assert!(rule(&unknown, RuleAction::Block, Scope::Host, 8).is_none());
    }

    #[test]
    fn appending_keeps_the_text_and_validates() {
        let text = "# my settings\n[monitor]\nenabled = true\n";
        let r = rule(
            &conn(Some("example.com")),
            RuleAction::Block,
            Scope::Host,
            9,
        )
        .unwrap();
        let new = appended(text, &r).unwrap();
        assert!(new.starts_with(text), "the user's text stays as it is");
        assert!(new.contains("# Added from the Network tab."));
        let parsed = Config::parse(&new).unwrap();
        assert_eq!(parsed.connection_rules.len(), 1);
        assert_eq!(parsed.connection_rules[0].id, "network-block-curl.exe-9");
        // The same id twice is refused by validation, and the file is left alone.
        assert!(appended(&new, &r).is_err());
    }

    #[test]
    fn add_to_file_replaces_the_file() {
        let dir = std::env::temp_dir().join(format!("gatewizz-netrule-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("gatewizz.toml");
        std::fs::write(&path, "[monitor]\nenabled = true\n").unwrap();
        let r = rule(&conn(None), RuleAction::Block, Scope::Anywhere, 10).unwrap();
        add_to_file(&path, &r).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("network-block-curl.exe-10"));
        assert!(!path.with_extension("toml.tmp").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
