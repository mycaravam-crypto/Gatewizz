//! Bytes per TCP connection from the Microsoft-Windows-Kernel-Network ETW provider, for the connection monitor's
//! Network tab. Metadata only: the events carry sizes and addresses, never content. Starting a trace session needs
//! administrator rights, so without them the tab shows no byte counts.

// Decoders are only called by the Windows path but tested everywhere.
#![cfg_attr(not(windows), allow(dead_code))]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{LazyLock, Mutex};

/// Both ends of a connection, in a fixed order so send and receive events (and either address order) meet.
pub type Pair = ((IpAddr, u16), (IpAddr, u16));

/// The key for a connection's two ends. Scope ids and flow info are dropped: the events do not carry them.
pub fn pair(a: SocketAddr, b: SocketAddr) -> Pair {
    let (a, b) = ((a.ip(), a.port()), (b.ip(), b.port()));
    if a <= b { (a, b) } else { (b, a) }
}

/// Connection -> (bytes sent, bytes received) by the local program since the trace started.
static COUNTS: LazyLock<Mutex<HashMap<Pair, (u64, u64)>>> = LazyLock::new(Default::default);

/// One send or receive: whether it was a send, its size and the connection.
#[derive(Debug, PartialEq, Eq)]
struct Transfer {
    sent: bool,
    size: u32,
    pair: Pair,
}

/// Decodes a Kernel-Network TCP event. TCPv4 send/receive are ids 10/11, TCPv6 26/27. Their payload starts with PID
/// (u32), size (u32), daddr, saddr (4 or 16 bytes each), dport, sport (u16, network byte order).
fn decode(id: u16, data: &[u8]) -> Option<Transfer> {
    let (sent, v6) = match id {
        10 => (true, false),
        11 => (false, false),
        26 => (true, true),
        27 => (false, true),
        _ => return None,
    };
    let len = if v6 { 16 } else { 4 };
    let size = u32::from_le_bytes(data.get(4..8)?.try_into().ok()?);
    let addr = |at: usize| -> Option<IpAddr> {
        let b = data.get(at..at + len)?;
        Some(if v6 {
            IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(b).ok()?))
        } else {
            IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(b).ok()?))
        })
    };
    let port = |at: usize| -> Option<u16> {
        Some(u16::from_be_bytes(data.get(at..at + 2)?.try_into().ok()?))
    };
    let (daddr, saddr) = (addr(8)?, addr(8 + len)?);
    let (dport, sport) = (port(8 + 2 * len)?, port(10 + 2 * len)?);
    Some(Transfer {
        sent,
        size,
        pair: pair(SocketAddr::new(saddr, sport), SocketAddr::new(daddr, dport)),
    })
}

fn add(t: Transfer) {
    let mut m = COUNTS.lock().unwrap_or_else(|e| e.into_inner());
    let e = m.entry(t.pair).or_default();
    if t.sent {
        e.0 += u64::from(t.size);
    } else {
        e.1 += u64::from(t.size);
    }
}

/// The totals for `pairs`; counts for every other connection are dropped, so the map stays as small as the live
/// list. Connections without traffic yet get `(0, 0)`.
pub fn totals(pairs: &[Pair]) -> Vec<(u64, u64)> {
    let mut m = COUNTS.lock().unwrap_or_else(|e| e.into_inner());
    let keep: std::collections::HashSet<&Pair> = pairs.iter().collect();
    m.retain(|k, _| keep.contains(k));
    pairs
        .iter()
        .map(|p| m.get(p).copied().unwrap_or_default())
        .collect()
}

#[cfg(not(windows))]
pub fn start() -> Result<(), String> {
    Err("byte counts need Windows".into())
}

#[cfg(not(windows))]
pub fn stop() {}

#[cfg(windows)]
pub use imp::{start, stop};

#[cfg(windows)]
mod imp {
    use std::mem::{offset_of, size_of, zeroed};
    use std::ptr::null;
    use windows_sys::Win32::System::Diagnostics::Etw::*;
    use windows_sys::core::GUID;

    /// Microsoft-Windows-Kernel-Network.
    const PROVIDER: GUID = GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);
    /// KERNEL_NETWORK_KEYWORD_IPV4 | KERNEL_NETWORK_KEYWORD_IPV6.
    const KEYWORD_IPV4_IPV6: u64 = 0x30;

    fn name() -> Vec<u16> {
        "gatewizz-net".encode_utf16().chain([0]).collect()
    }

    /// The API wants the session name stored right after the properties struct.
    #[repr(C)]
    struct Props {
        p: EVENT_TRACE_PROPERTIES,
        name: [u16; 64],
    }

    fn props() -> Box<Props> {
        // SAFETY: plain C structs; all-zero is the documented starting state.
        let mut b: Box<Props> = Box::new(unsafe { zeroed() });
        b.p.Wnode.BufferSize = size_of::<Props>() as u32;
        b.p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        b.p.Wnode.ClientContext = 1; // QPC timestamps
        b.p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        b.p.LoggerNameOffset = offset_of!(Props, name) as u32;
        b
    }

    /// Real-time sessions outlive the process, so this also cleans up after a crash.
    pub fn stop() {
        let mut p = props();
        // SAFETY: valid name and properties buffer; failure (no session) is fine.
        unsafe {
            ControlTraceW(
                CONTROLTRACE_HANDLE { Value: 0 },
                name().as_ptr(),
                &mut p.p,
                EVENT_TRACE_CONTROL_STOP,
            )
        };
    }

    pub fn start() -> Result<(), String> {
        stop();
        let mut h = CONTROLTRACE_HANDLE { Value: 0 };
        let mut p = props();
        // SAFETY: out-handle, NUL-terminated name and a correctly sized properties buffer.
        match unsafe { StartTraceW(&mut h, name().as_ptr(), &mut p.p) } {
            0 => {}
            5 => return Err("they need administrator rights".into()),
            e => return Err(format!("StartTrace error {e}")),
        }
        // SAFETY: h is the session just started; PROVIDER outlives the call.
        let e = unsafe {
            EnableTraceEx2(
                h,
                &PROVIDER,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_INFORMATION as u8,
                KEYWORD_IPV4_IPV6,
                0,
                0,
                null(),
            )
        };
        if e != 0 {
            stop();
            return Err(format!("EnableTrace error {e}"));
        }
        std::thread::Builder::new()
            .name("etw".into())
            .spawn(|| {
                let mut n = name();
                // SAFETY: logfile struct zeroed then filled per OpenTraceW docs; `n` outlives the trace.
                unsafe {
                    let mut log: EVENT_TRACE_LOGFILEW = zeroed();
                    log.LoggerName = n.as_mut_ptr();
                    log.Anonymous1.ProcessTraceMode =
                        PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
                    log.Anonymous2.EventRecordCallback = Some(on_event);
                    let t = OpenTraceW(&mut log);
                    if t.Value != u64::MAX {
                        ProcessTrace(&t, 1, null(), null()); // blocks until stop()
                        CloseTrace(t);
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    unsafe extern "system" fn on_event(r: *mut EVENT_RECORD) {
        // SAFETY: ETW passes a valid record for the duration of the callback.
        let r = unsafe { &*r };
        if r.UserData.is_null() {
            return;
        }
        // SAFETY: UserData points to UserDataLength bytes for the duration of the callback.
        let data = unsafe {
            std::slice::from_raw_parts(r.UserData as *const u8, usize::from(r.UserDataLength))
        };
        if let Some(t) = super::decode(r.EventHeader.EventDescriptor.Id, data) {
            super::add(t);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4_payload(size: u32, daddr: [u8; 4], saddr: [u8; 4], dport: u16, sport: u16) -> Vec<u8> {
        let mut d = 1234u32.to_le_bytes().to_vec();
        d.extend(size.to_le_bytes());
        d.extend(daddr);
        d.extend(saddr);
        d.extend(dport.to_be_bytes());
        d.extend(sport.to_be_bytes());
        d.extend([0; 16]); // startime, endtime, seqnum, connid
        d
    }

    #[test]
    fn decodes_v4_send_and_receive_into_one_pair() {
        let local: SocketAddr = "192.168.1.2:50000".parse().unwrap();
        let remote: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let send = decode(
            10,
            &v4_payload(100, [93, 184, 216, 34], [192, 168, 1, 2], 443, 50000),
        )
        .unwrap();
        let recv = decode(
            11,
            &v4_payload(40, [93, 184, 216, 34], [192, 168, 1, 2], 443, 50000),
        )
        .unwrap();
        assert_eq!(
            send,
            Transfer {
                sent: true,
                size: 100,
                pair: pair(local, remote)
            }
        );
        assert_eq!(
            recv,
            Transfer {
                sent: false,
                size: 40,
                pair: pair(remote, local)
            }
        );
    }

    #[test]
    fn decodes_v6_and_ignores_other_events_and_short_payloads() {
        let mut d = 1u32.to_le_bytes().to_vec();
        d.extend(7u32.to_le_bytes());
        d.extend(Ipv6Addr::LOCALHOST.octets());
        d.extend("2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        d.extend(443u16.to_be_bytes());
        d.extend(50001u16.to_be_bytes());
        let t = decode(26, &d).unwrap();
        assert_eq!(t.size, 7);
        assert_eq!(
            t.pair,
            pair(
                "[2001:db8::1]:50001".parse().unwrap(),
                "[::1]:443".parse().unwrap()
            )
        );
        assert_eq!(decode(42, &d), None, "UDP is not shown");
        assert_eq!(decode(26, &d[..20]), None);
    }

    #[test]
    fn totals_report_live_pairs_and_drop_the_rest() {
        let a = pair("10.0.0.1:1".parse().unwrap(), "10.0.0.2:2".parse().unwrap());
        let gone = pair("10.0.0.3:3".parse().unwrap(), "10.0.0.4:4".parse().unwrap());
        let quiet = pair("10.0.0.5:5".parse().unwrap(), "10.0.0.6:6".parse().unwrap());
        add(Transfer {
            sent: true,
            size: 100,
            pair: a,
        });
        add(Transfer {
            sent: false,
            size: 40,
            pair: a,
        });
        add(Transfer {
            sent: true,
            size: 1,
            pair: a,
        });
        add(Transfer {
            sent: true,
            size: 9,
            pair: gone,
        });
        assert_eq!(totals(&[a, quiet]), vec![(101, 40), (0, 0)]);
        assert_eq!(
            totals(&[gone]),
            vec![(0, 0)],
            "dropped once it was no longer live"
        );
    }

    /// Live: needs administrator rights, which the Windows CI runner has. Elsewhere it is skipped unless `CI` is set.
    #[cfg(windows)]
    #[test]
    fn counts_bytes_of_a_real_connection() {
        use std::io::{Read, Write};
        if let Err(e) = start() {
            assert!(
                std::env::var_os("CI").is_none(),
                "ETW trace did not start: {e}"
            );
            eprintln!("skipped: {e}");
            return;
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let key = pair(client.local_addr().unwrap(), client.peer_addr().unwrap());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        let mut buf = [0u8; 4096];
        let mut seen = (0, 0);
        // Real-time ETW delivers in batches; keep the connection busy until its bytes show up.
        while std::time::Instant::now() < deadline {
            client.write_all(&[7u8; 4096]).unwrap();
            server.read_exact(&mut buf).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(200));
            seen = COUNTS
                .lock()
                .unwrap()
                .get(&key)
                .copied()
                .unwrap_or_default();
            if seen.0 >= 4096 {
                break;
            }
        }
        stop();
        assert!(seen.0 >= 4096, "sent bytes for {key:?}: {seen:?}");
    }
}
