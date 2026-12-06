//! Country and network owner (ASN) of remote addresses for the connection monitor, from the DB-IP Lite databases
//! (CC BY 4.0) that the installer puts next to gatewizz.exe. Lookups are offline: Gatewizz itself never asks a
//! service where an address is.

use maxminddb::{Reader, geoip2};
use std::net::IpAddr;
use std::path::Path;

pub const COUNTRY_FILE: &str = "dbip-country-lite.mmdb";
pub const ASN_FILE: &str = "dbip-asn-lite.mmdb";

/// The attribution DB-IP's licence asks for wherever its data is shown (the Network tab, Windows only).
#[cfg_attr(not(windows), allow(dead_code))]
pub const ATTRIBUTION: &str = "IP Geolocation by DB-IP (db-ip.com), CC BY 4.0";

/// What the databases know about one address. Every field is optional: private and unlisted addresses have none.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Geo {
    /// ISO 3166-1 alpha-2, e.g. `US`.
    pub country: Option<String>,
    /// The English country name.
    pub country_name: Option<String>,
    pub asn: Option<u32>,
    /// The network's owner, e.g. `Cloudflare, Inc.`.
    pub org: Option<String>,
}

pub struct Db {
    country: Option<Reader<Vec<u8>>>,
    asn: Option<Reader<Vec<u8>>>,
}

impl Db {
    /// Opens whichever of the two databases is in `dir`. `Ok(None)` when neither is installed; `Err` when a file is
    /// there but cannot be read.
    pub fn open(dir: &Path) -> Result<Option<Db>, String> {
        let read = |name: &str| -> Result<Option<Reader<Vec<u8>>>, String> {
            let path = dir.join(name);
            if !path.is_file() {
                return Ok(None);
            }
            Reader::open_readfile(&path)
                .map(Some)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))
        };
        let db = Db {
            country: read(COUNTRY_FILE)?,
            asn: read(ASN_FILE)?,
        };
        Ok((db.country.is_some() || db.asn.is_some()).then_some(db))
    }

    /// The opened databases next to the running executable, as installed by `scripts/install.ps1`.
    pub fn installed() -> Result<Option<Db>, String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        match exe.parent() {
            Some(dir) => Db::open(dir),
            None => Ok(None),
        }
    }

    /// Never fails: an address the databases do not list, or a damaged record, gives empty fields.
    pub fn lookup(&self, ip: IpAddr) -> Geo {
        let mut geo = Geo::default();
        if let Some(Ok(Some(c))) = self
            .country
            .as_ref()
            .map(|r| r.lookup(ip).and_then(|l| l.decode::<geoip2::Country>()))
        {
            geo.country = c.country.iso_code.map(str::to_string);
            geo.country_name = c.country.names.english.map(str::to_string);
        }
        if let Some(Ok(Some(a))) = self
            .asn
            .as_ref()
            .map(|r| r.lookup(ip).and_then(|l| l.decode::<geoip2::Asn>()))
        {
            geo.asn = a.autonomous_system_number;
            geo.org = a.autonomous_system_organization.map(str::to_string);
        }
        geo
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_databases_are_not_an_error() {
        let dir = std::env::temp_dir().join(format!("gatewizz-geo-none-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(Db::open(&dir).unwrap().is_none());
        std::fs::write(dir.join(COUNTRY_FILE), b"not a database").unwrap();
        let err = Db::open(&dir).err().expect("a damaged file is reported");
        assert!(err.contains(COUNTRY_FILE), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The real DB-IP Lite files, fetched by CI into `GATEWIZZ_GEO_DIR` (see `.github/scripts/fetch-dbip.sh`). Skipped
    /// when the variable is not set.
    #[test]
    fn looks_up_real_databases() {
        let Some(dir) = std::env::var_os("GATEWIZZ_GEO_DIR") else {
            eprintln!("skipped: GATEWIZZ_GEO_DIR is not set");
            return;
        };
        let db = Db::open(Path::new(&dir)).unwrap().expect("both databases");
        let cloudflare = db.lookup("1.1.1.1".parse().unwrap());
        assert_eq!(cloudflare.asn, Some(13335), "{cloudflare:?}");
        assert!(cloudflare.country.is_some(), "{cloudflare:?}");
        let google = db.lookup("2001:4860:4860::8888".parse().unwrap());
        assert_eq!(google.asn, Some(15169), "{google:?}");
        assert_eq!(db.lookup("192.168.1.1".parse().unwrap()).asn, None);
    }
}
