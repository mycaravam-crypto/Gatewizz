//! Authenticode check of a program file (embedded signature, then the system catalogs), for the connection
//! monitor's flags. Ported from reswizz. Revocation is not checked online: Gatewizz makes no network calls of its own.

// Used by the Windows UI and monitor only, but tested everywhere.
#![cfg_attr(not(windows), allow(dead_code))]

/// The outcome for one file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Sig {
    /// Valid; the signer's display name.
    Signed(String),
    Unsigned,
    /// A signature is there but not trusted; why.
    Bad(String),
}

/// `None` when the file could not be checked (gone, or access denied).
#[cfg(not(windows))]
pub fn check(_exe: &str) -> Option<Sig> {
    None
}

#[cfg(windows)]
pub use imp::check;

#[cfg(windows)]
mod imp {
    use super::Sig;
    use std::mem::size_of;
    use std::ptr::{null, null_mut};

    /// `None` when the file could not be checked (gone, or access denied).
    pub fn check(exe: &str) -> Option<Sig> {
        use windows_sys::Win32::Foundation::*;
        use windows_sys::Win32::Security::Cryptography::Catalog::*;
        use windows_sys::Win32::Security::Cryptography::{
            BCRYPT_SHA1_ALGORITHM, BCRYPT_SHA256_ALGORITHM,
        };
        use windows_sys::Win32::Security::WinTrust::*;
        use windows_sys::Win32::Storage::FileSystem::*;

        let path: Vec<u16> = exe.encode_utf16().chain([0]).collect();
        let mut file = WINTRUST_FILE_INFO {
            cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: path.as_ptr(),
            ..Default::default()
        };
        let (r, signer) = verify(WTD_CHOICE_FILE, WINTRUST_DATA_0 { pFile: &mut file });
        if !matches!(r, TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN) {
            return sig(r, signer);
        }
        // Most of System32 is signed through catalogs, not in the file.
        // SAFETY: handles checked and released; buffers outlive every call that reads them.
        unsafe {
            let h = CreateFileW(
                path.as_ptr(),
                FILE_GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                0,
                null_mut(),
            );
            if h == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut out = Some(Sig::Unsigned);
            for alg in [BCRYPT_SHA256_ALGORITHM, BCRYPT_SHA1_ALGORITHM] {
                let mut admin = 0isize;
                if CryptCATAdminAcquireContext2(&mut admin, null(), alg, null(), 0) == 0 {
                    continue;
                }
                let (mut hash, mut n) = ([0u8; 64], 64u32);
                let cat =
                    if CryptCATAdminCalcHashFromFileHandle2(admin, h, &mut n, hash.as_mut_ptr(), 0)
                        != 0
                    {
                        CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), n, 0, null_mut())
                    } else {
                        0
                    };
                let mut info = CATALOG_INFO {
                    cbStruct: size_of::<CATALOG_INFO>() as u32,
                    ..Default::default()
                };
                if cat != 0 && CryptCATCatalogInfoFromContext(cat, &mut info, 0) != 0 {
                    let tag: Vec<u16> = hash[..n as usize]
                        .iter()
                        .map(|b| format!("{b:02X}"))
                        .collect::<String>()
                        .encode_utf16()
                        .chain([0])
                        .collect();
                    let mut c = WINTRUST_CATALOG_INFO {
                        cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
                        pcwszCatalogFilePath: info.wszCatalogFile.as_ptr(),
                        pcwszMemberTag: tag.as_ptr(),
                        pcwszMemberFilePath: path.as_ptr(),
                        hMemberFile: h,
                        pbCalculatedFileHash: hash.as_mut_ptr(),
                        cbCalculatedFileHash: n,
                        hCatAdmin: admin,
                        ..Default::default()
                    };
                    let (r, signer) =
                        verify(WTD_CHOICE_CATALOG, WINTRUST_DATA_0 { pCatalog: &mut c });
                    out = sig(r, signer);
                }
                if cat != 0 {
                    CryptCATAdminReleaseCatalogContext(admin, cat, 0);
                }
                CryptCATAdminReleaseContext(admin, 0);
                if cat != 0 {
                    break;
                }
            }
            CloseHandle(h);
            out
        }
    }

    /// One WinVerifyTrust round trip: (status, signer display name).
    fn verify(
        choice: u32,
        what: windows_sys::Win32::Security::WinTrust::WINTRUST_DATA_0,
    ) -> (i32, Option<String>) {
        use windows_sys::Win32::Security::Cryptography::{
            CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW,
        };
        use windows_sys::Win32::Security::WinTrust::*;
        let mut d = WINTRUST_DATA {
            cbStruct: size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: choice,
            Anonymous: what,
            dwStateAction: WTD_STATEACTION_VERIFY,
            dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
            ..Default::default()
        };
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        // SAFETY: `d` and what it points to outlive both calls; state is closed below.
        unsafe {
            let r = WinVerifyTrust(
                null_mut(),
                &mut action,
                (&mut d as *mut WINTRUST_DATA).cast(),
            );
            let mut signer = None;
            let pd = WTHelperProvDataFromStateData(d.hWVTStateData);
            if !pd.is_null() {
                let s = WTHelperGetProvSignerFromChain(pd, 0, 0, 0);
                if !s.is_null() && (*s).csCertChain > 0 {
                    let cert = (*(*s).pasCertChain).pCert;
                    let mut buf = [0u16; 256];
                    let n = CertGetNameStringW(
                        cert,
                        CERT_NAME_SIMPLE_DISPLAY_TYPE,
                        0,
                        null(),
                        buf.as_mut_ptr(),
                        buf.len() as u32,
                    );
                    if n > 1 {
                        signer = Some(String::from_utf16_lossy(&buf[..n as usize - 1]));
                    }
                }
            }
            d.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(
                null_mut(),
                &mut action,
                (&mut d as *mut WINTRUST_DATA).cast(),
            );
            (r, signer)
        }
    }

    fn sig(r: i32, signer: Option<String>) -> Option<Sig> {
        use windows_sys::Win32::Foundation::*;
        let why = match r {
            0 => {
                return Some(Sig::Signed(
                    signer.unwrap_or_else(|| "unknown signer".into()),
                ));
            }
            TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN => return Some(Sig::Unsigned),
            // 0x8007xxxx = plain Win32 error (access denied, file locked): could not check.
            CRYPT_E_FILE_ERROR => return None,
            _ if (r as u32) >> 16 == 0x8007 => return None,
            TRUST_E_BAD_DIGEST => "file changed after signing".into(),
            CERT_E_UNTRUSTEDROOT => "untrusted root, self-signed?".into(),
            TRUST_E_EXPLICIT_DISTRUST => "certificate explicitly distrusted".into(),
            CERT_E_REVOKED => "certificate revoked".into(),
            CERT_E_EXPIRED => "certificate expired".into(),
            _ => format!("error 0x{:08X}", r as u32),
        };
        Some(Sig::Bad(match signer {
            Some(s) => format!("{why}, signer {s}"),
            None => why,
        }))
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn verifies_embedded_and_catalog_signatures() {
        for exe in [
            r"C:\Windows\System32\svchost.exe",
            r"C:\Windows\System32\curl.exe",
            r"C:\Windows\explorer.exe",
        ] {
            let s = check(exe);
            assert!(
                matches!(s, Some(Sig::Signed(ref p)) if p.contains("Microsoft")),
                "{exe}: {s:?}"
            );
        }
        let fake = std::env::temp_dir().join(format!("gatewizz-sig-{}.exe", std::process::id()));
        std::fs::write(&fake, b"MZ not a real program").unwrap();
        let s = check(&fake.display().to_string());
        std::fs::remove_file(&fake).ok();
        assert_eq!(s, Some(Sig::Unsigned));
        assert_eq!(check(r"C:\no\such\file.exe"), None);
    }
}
