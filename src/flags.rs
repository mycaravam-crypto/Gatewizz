//! Signs that a monitored connection deserves a look, for the Network tab: the program is unsigned or badly signed,
//! is named like a Windows system file outside its folder, runs from a throwaway folder, talks to a country it had
//! not talked to since Gatewizz started, or connects to an address no DNS lookup named. They are hints, not verdicts.

use crate::connections::LiveConnection;
use crate::geo::{Db, Geo};
use crate::process::Process;
use crate::signature::Sig;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Flag {
    Unsigned,
    /// A signature that is there but not trusted; why.
    BadSignature(String),
    /// Named like a Windows system file but not in that file's folder.
    SystemName,
    /// Runs from a folder programs are rarely installed in: `Temp`, `Downloads`, `Public` or `Recycle Bin`.
    Folder(&'static str),
    /// The program's first connection to this country since Gatewizz started (ISO code).
    NewCountry(String),
    /// No DNS lookup named the address: a hard-coded IP, DNS over HTTPS or an expired cache entry.
    IpOnly,
}

impl Flag {
    /// About the program rather than this one connection; the Network tab shows these once per program.
    pub fn program_level(&self) -> bool {
        matches!(
            self,
            Flag::Unsigned | Flag::BadSignature(_) | Flag::SystemName | Flag::Folder(_)
        )
    }

    /// Worth a look on its own. "IP only" is common (browsers use DNS over HTTPS), so it is shown but not counted.
    pub fn suspicious(&self) -> bool {
        !matches!(self, Flag::IpOnly)
    }

    /// Strong signs, shown in red; the rest in amber.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn severe(&self) -> bool {
        matches!(self, Flag::BadSignature(_) | Flag::SystemName)
    }

    pub fn label(&self) -> String {
        match self {
            Flag::Unsigned => "Unsigned".into(),
            Flag::BadSignature(_) => "Bad signature".into(),
            Flag::SystemName => "Fake system name".into(),
            Flag::Folder(f) => format!("Runs from {f}"),
            Flag::NewCountry(c) => format!("New country {c}"),
            Flag::IpOnly => "IP only".into(),
        }
    }

    pub fn why(&self) -> String {
        match self {
            Flag::Unsigned => {
                "The program file has no Authenticode signature. Normal for self-built tools, rare \
                               for installed software."
                    .into()
            }
            Flag::BadSignature(why) => format!("The program's signature is not trusted: {why}."),
            Flag::SystemName => {
                "Named like a Windows system file but not in its usual folder: a common \
                                 disguise."
                    .into()
            }
            Flag::Folder(f) => format!(
                "The program runs from {f}. Installers do this; programs that stay there and connect out are worth \
                 a look."
            ),
            Flag::NewCountry(c) => {
                format!(
                    "This program's first connection to an address in {c} since Gatewizz started."
                )
            }
            Flag::IpOnly => {
                "No DNS lookup named this address: a hard-coded IP, DNS over HTTPS or an expired \
                             cache entry."
                    .into()
            }
        }
    }
}

/// Windows binaries malware likes to name itself after, with their real folder.
const SYSTEM_NAMES: &[(&str, &str)] = &[
    ("svchost.exe", "\\windows\\system32"),
    ("lsass.exe", "\\windows\\system32"),
    ("csrss.exe", "\\windows\\system32"),
    ("smss.exe", "\\windows\\system32"),
    ("services.exe", "\\windows\\system32"),
    ("wininit.exe", "\\windows\\system32"),
    ("winlogon.exe", "\\windows\\system32"),
    ("spoolsv.exe", "\\windows\\system32"),
    ("taskhostw.exe", "\\windows\\system32"),
    ("dllhost.exe", "\\windows\\system32"),
    ("conhost.exe", "\\windows\\system32"),
    ("rundll32.exe", "\\windows\\system32"),
    ("explorer.exe", "\\windows"),
];

/// Flags about the program file itself: its path and its signature (`None` = could not be checked).
// ponytail: path heuristics; AppData is left out because per-user installs (Teams, VS Code, Discord) live there.
pub fn program_flags(image: &str, sig: Option<Sig>) -> Vec<Flag> {
    let mut flags = Vec::new();
    match sig {
        Some(Sig::Unsigned) => flags.push(Flag::Unsigned),
        Some(Sig::Bad(why)) => flags.push(Flag::BadSignature(why)),
        Some(Sig::Signed(_)) | None => {}
    }
    let low = image.to_lowercase();
    let (dir, name) = low.rsplit_once(['\\', '/']).unwrap_or(("", &low));
    if let Some((_, home)) = SYSTEM_NAMES.iter().find(|(n, _)| *n == name) {
        let at_home = dir.ends_with(home)
            || (home.ends_with("system32") && dir.ends_with("\\windows\\syswow64"));
        if !at_home {
            flags.push(Flag::SystemName);
        }
    }
    let folder = if low.contains("\\temp\\") || low.contains("\\tmp\\") {
        Some("Temp")
    } else if low.contains("\\downloads\\") {
        Some("Downloads")
    } else if low.contains("\\users\\public\\") {
        Some("Public")
    } else if low.contains("\\$recycle.bin\\") {
        Some("Recycle Bin")
    } else {
        None
    };
    flags.extend(folder.map(Flag::Folder));
    flags
}

type ConnKey = (u32, SocketAddr, SocketAddr);

/// Adds country, network owner and flags to each new connection once, and keeps them while it stays open.
pub struct Enricher {
    geo: Option<Db>,
    /// Program path (lower case) -> its program-level flags; the signature check is slow, so each file is checked once.
    programs: HashMap<String, Vec<Flag>>,
    /// (program file name, country) pairs seen since start.
    countries: HashSet<(String, String)>,
    /// Per open connection (pid, local, remote): its country and flags, worked out once.
    done: HashMap<ConnKey, (Option<Geo>, Vec<Flag>)>,
    /// The first sample is the baseline: what is already connected at startup is not a "new country".
    baseline: bool,
}

impl Enricher {
    pub fn new(geo: Option<Db>) -> Self {
        Self {
            geo,
            programs: HashMap::new(),
            countries: HashSet::new(),
            done: HashMap::new(),
            baseline: true,
        }
    }

    /// Fills `geo` and `flags` on every connection. `signature` checks a program file the first time it is seen.
    // ponytail: signature checks run on the monitor thread, so the first sample after start can take a few seconds
    // with many programs; move them to a worker if that shows.
    pub fn apply(
        &mut self,
        list: &mut [LiveConnection],
        mut signature: impl FnMut(&str) -> Option<Sig>,
    ) {
        let mut live = HashSet::new();
        for conn in list.iter_mut() {
            let pid = match conn.process {
                Process::Known { pid, .. } => pid,
                Process::Unknown(_) => 0,
            };
            let key = (pid, conn.local, conn.remote);
            live.insert(key);
            if !self.done.contains_key(&key) {
                let geo = self.geo.as_ref().map(|db| db.lookup(conn.remote.ip()));
                let mut flags = Vec::new();
                if let Process::Known { image, .. } = &conn.process {
                    flags.extend(
                        self.programs
                            .entry(image.to_lowercase())
                            .or_insert_with(|| program_flags(image, signature(image)))
                            .iter()
                            .cloned(),
                    );
                    let name = crate::connections::program(&conn.process).unwrap_or_default();
                    if let Some(country) = geo.as_ref().and_then(|g| g.country.clone())
                        && self.countries.insert((name, country.clone()))
                        && !self.baseline
                    {
                        flags.push(Flag::NewCountry(country));
                    }
                }
                if conn.hostname.is_none() {
                    flags.push(Flag::IpOnly);
                }
                self.done.insert(key, (geo, flags));
            }
            let (geo, flags) = &self.done[&key];
            conn.geo = geo.clone();
            conn.flags = flags.clone();
        }
        self.done.retain(|k, _| live.contains(k));
        self.baseline = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn conn(image: &str, remote: &str, hostname: Option<&str>) -> LiveConnection {
        LiveConnection {
            process: Process::Known {
                pid: 7,
                start: 1,
                image: image.into(),
                user: String::new(),
            },
            local: "10.0.0.2:50000".parse().unwrap(),
            remote: remote.parse().unwrap(),
            hostname: hostname.map(str::to_string),
            direction: crate::connections::Direction::Outbound,
            first_seen: true,
            opened: Instant::now(),
            bytes: None,
            geo: None,
            flags: Vec::new(),
        }
    }

    #[test]
    fn program_flags_catch_odd_folders_fake_system_names_and_signatures() {
        assert!(program_flags(r"C:\Windows\System32\svchost.exe", None).is_empty());
        assert!(program_flags(r"C:\Windows\SysWOW64\rundll32.exe", None).is_empty());
        assert!(
            program_flags(
                r"C:\Program Files\Foo\foo.exe",
                Some(Sig::Signed("Foo".into()))
            )
            .is_empty()
        );
        assert!(
            program_flags(r"C:\Users\me\AppData\Local\Programs\x\x.exe", None).is_empty(),
            "AppData is too common to flag"
        );
        assert_eq!(
            program_flags(
                r"C:\Users\me\AppData\Local\Temp\svchost.exe",
                Some(Sig::Unsigned)
            ),
            [Flag::Unsigned, Flag::SystemName, Flag::Folder("Temp")]
        );
        assert_eq!(
            program_flags(
                r"C:\Users\me\Downloads\setup.exe",
                Some(Sig::Bad("expired".into()))
            ),
            [
                Flag::BadSignature("expired".into()),
                Flag::Folder("Downloads")
            ]
        );
        assert_eq!(
            program_flags(r"C:\Users\Public\a.exe", None),
            [Flag::Folder("Public")]
        );
    }

    #[test]
    fn enricher_checks_each_program_once_and_keeps_results_per_connection() {
        let mut e = Enricher::new(None);
        let mut checks = 0;
        let mut list = vec![
            conn(r"C:\Tools\a.exe", "1.1.1.1:443", Some("one.one.one.one")),
            conn(r"C:\Tools\a.exe", "8.8.8.8:443", None),
        ];
        list[1].local = "10.0.0.2:50001".parse().unwrap();
        e.apply(&mut list, |_| {
            checks += 1;
            Some(Sig::Unsigned)
        });
        assert_eq!(checks, 1, "one check per program file");
        assert_eq!(list[0].flags, [Flag::Unsigned]);
        assert_eq!(list[1].flags, [Flag::Unsigned, Flag::IpOnly]);
        assert!(list[0].geo.is_none(), "no databases, no geo");
        // Later samples reuse the results; the check never runs again.
        let mut again = list.clone();
        again.iter_mut().for_each(|c| c.flags.clear());
        e.apply(&mut again, |_| panic!("checked twice"));
        assert_eq!(again[1].flags, [Flag::Unsigned, Flag::IpOnly]);
    }

    #[test]
    fn flag_kinds_sort_into_program_and_connection_level() {
        assert!(Flag::Unsigned.program_level() && Flag::Unsigned.suspicious());
        assert!(!Flag::NewCountry("DE".into()).program_level());
        assert!(!Flag::IpOnly.suspicious());
        assert!(Flag::SystemName.severe() && !Flag::Folder("Temp").severe());
        assert_eq!(Flag::NewCountry("DE".into()).label(), "New country DE");
    }

    /// New-country flags need the real databases; CI fetches them into `GATEWIZZ_GEO_DIR`.
    #[test]
    fn a_new_country_is_flagged_after_the_baseline_only() {
        let Some(dir) = std::env::var_os("GATEWIZZ_GEO_DIR") else {
            eprintln!("skipped: GATEWIZZ_GEO_DIR is not set");
            return;
        };
        let db = Db::open(std::path::Path::new(&dir)).unwrap();
        let mut e = Enricher::new(db);
        let signed = |_: &str| Some(Sig::Signed("x".into()));
        // Deutsche Telekom's resolver (DE) is the baseline; Google's (US) comes later.
        let mut first = vec![conn(
            r"C:\Tools\a.exe",
            "194.25.0.60:53",
            Some("dns.t-online.de"),
        )];
        e.apply(&mut first, signed);
        assert!(
            first[0].flags.is_empty(),
            "the baseline flags nothing: {:?}",
            first[0].flags
        );
        let country = |c: &LiveConnection| c.geo.as_ref().and_then(|g| g.country.clone());
        let mut later = vec![
            conn(r"C:\Tools\a.exe", "8.8.8.8:443", Some("dns.google")),
            conn(r"C:\Tools\b.exe", "194.25.0.60:53", Some("dns.t-online.de")),
        ];
        later[1].local = "10.0.0.2:50001".parse().unwrap();
        e.apply(&mut later, signed);
        assert_ne!(
            country(&first[0]),
            country(&later[0]),
            "the test needs two countries"
        );
        assert_eq!(
            later[0].flags,
            [Flag::NewCountry(country(&later[0]).unwrap())]
        );
        assert_eq!(
            later[1].flags,
            [Flag::NewCountry(country(&later[1]).unwrap())],
            "countries are new per program"
        );
        // The same country again for the same program is not new.
        let mut again = vec![conn(r"C:\Tools\a.exe", "8.8.4.4:443", Some("dns.google"))];
        again[0].local = "10.0.0.2:50002".parse().unwrap();
        e.apply(&mut again, signed);
        assert_eq!(country(&again[0]), country(&later[0]));
        assert!(again[0].flags.is_empty(), "{:?}", again[0].flags);
    }
}
