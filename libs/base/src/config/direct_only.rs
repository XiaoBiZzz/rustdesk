use hbb_common::config::Config;
use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

fn enabled(value: &str) -> bool {
    value == "Y"
}

pub fn is_direct_only() -> bool {
    enabled(&Config::get_option(super::keys::OPTION_DIRECT_ONLY))
}

/// A hostname requires an explicit port so a RustDesk ID cannot enter DNS resolution.
fn is_direct_host_port(peer: &str) -> bool {
    let Some((host, port)) = peer.rsplit_once(':') else {
        return false;
    };
    if !matches!(port.parse::<u16>(), Ok(1..=u16::MAX))
        || host.len() > 253
        || host.bytes().all(|c| c.is_ascii_digit())
    {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-')
    })
}

pub fn direct_tcp_target(peer: &str) -> Option<String> {
    if let Ok(ip) = peer.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, (hbb_common::config::RELAY_PORT + 1) as u16).to_string());
    }
    if peer
        .parse::<SocketAddr>()
        .is_ok_and(|addr| addr.port() != 0)
        || is_direct_host_port(peer)
    {
        return Some(peer.to_owned());
    }
    None
}

pub async fn wait_for_direct_only() {
    while !is_direct_only() {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Drop pending signaling work on a live mode change, including DNS/connect futures.
pub async fn rendezvous_only<F: Future>(future: F) -> Option<F::Output> {
    tokio::select! {
        biased;
        _ = wait_for_direct_only() => None,
        result = future => Some(result),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_only_is_explicitly_opt_in() {
        for value in ["", "N", "false", "true", "y"] {
            assert!(
                !enabled(value),
                "{:?} must not enable direct-only mode",
                value
            );
        }
        assert!(enabled("Y"));
        assert!(super::super::keys::KEYS_SETTINGS.contains(&super::super::keys::OPTION_DIRECT_ONLY));
    }

    #[tokio::test]
    async fn signaling_is_skipped_canceled_and_resumed() {
        use hbb_common::config::OVERWRITE_SETTINGS;
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };
        const KEY: &str = super::super::keys::OPTION_DIRECT_ONLY;
        struct RestoreOption(Option<String>);
        impl Drop for RestoreOption {
            fn drop(&mut self) {
                let mut options = OVERWRITE_SETTINGS.write().unwrap();
                if let Some(value) = self.0.take() {
                    options.insert(KEY.to_owned(), value);
                } else {
                    options.remove(KEY);
                }
            }
        }
        struct Dropped(Arc<AtomicBool>);
        impl Drop for Dropped {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        // Override only in memory; never change the user's saved configuration.
        let _restore = RestoreOption(
            OVERWRITE_SETTINGS
                .write()
                .unwrap()
                .insert(KEY.to_owned(), "Y".to_owned()),
        );
        assert_eq!(
            rendezvous_only(async { panic!("signaling must not start") }).await,
            None::<()>
        );
        OVERWRITE_SETTINGS
            .write()
            .unwrap()
            .insert(KEY.to_owned(), "N".to_owned());
        let dropped = Arc::new(AtomicBool::new(false));
        let guard = Dropped(dropped.clone());
        let (started, start) = tokio::sync::oneshot::channel();
        let toggle = tokio::spawn(async move {
            start.await.unwrap();
            OVERWRITE_SETTINGS
                .write()
                .unwrap()
                .insert(KEY.to_owned(), "Y".to_owned());
        });
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            rendezvous_only(async move {
                let _guard = guard;
                started.send(()).unwrap();
                std::future::pending::<()>().await;
            }),
        )
        .await;
        toggle.await.unwrap();
        assert_eq!(result.unwrap(), None);
        assert!(
            dropped.load(Ordering::SeqCst),
            "canceled work must release its resources"
        );
        OVERWRITE_SETTINGS
            .write()
            .unwrap()
            .insert(KEY.to_owned(), "N".to_owned());
        assert_eq!(rendezvous_only(async { 42 }).await, Some(42));
    }

    #[test]
    fn direct_targets_preserve_ports_and_default_to_21118() {
        for peer in [
            "workstation:21118",
            "localhost:21118",
            "pc-1.local:12345",
            "example.com:21118",
            "192.168.1.10:23456",
            "[::1]:23456",
        ] {
            assert_eq!(direct_tcp_target(peer).as_deref(), Some(peer));
        }
        assert_eq!(
            direct_tcp_target("192.168.1.10").as_deref(),
            Some("192.168.1.10:21118")
        );
        assert_eq!(direct_tcp_target("::1").as_deref(), Some("[::1]:21118"));
    }

    #[test]
    fn ids_and_malformed_hosts_are_not_direct_hosts() {
        for peer in [
            "123456789",
            "123456789:21118",
            "123456789/r",
            "123456789@server:21116",
            "host",
            "host:0",
            "host:65536",
            "host/path:21118",
            "-host:21118",
            "host..local:21118",
            "[::1]:0",
        ] {
            assert_eq!(direct_tcp_target(peer), None, "{}", peer);
        }
    }
}
