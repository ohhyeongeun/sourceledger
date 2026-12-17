use crate::{AppResult, DEFAULT_TIMEOUT_SECS, MAX_BODY_BYTES, USER_AGENT, robots};
use reqwest::blocking::{Client, Response};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header;
use reqwest::redirect::Policy;
use std::future::Future;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::pin::Pin;
use std::sync::{Arc, Mutex, mpsc};
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use url::{Host, Url};

const MAX_REDIRECTS: usize = 5;

/// Options controlling HTTP fetching and SSRF/status policies.
#[derive(Debug, Clone)]
pub struct FetchOptions {
    pub timeout_secs: u64,
    pub allow_private: bool,
    pub allow_error_status: bool,
    pub max_body_bytes: u64,
}

impl Default for FetchOptions {
    fn default() -> Self {
        Self {
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            allow_private: false,
            allow_error_status: false,
            max_body_bytes: MAX_BODY_BYTES,
        }
    }
}

/// Result of a validated HTTP fetch.
#[derive(Debug, Clone)]
pub struct FetchedPage {
    pub url: Url,
    pub final_url: Url,
    pub http_status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

/// Returns `true` if `ip` is loopback, private (RFC 1918 / ULA), link-local
/// (including cloud metadata `169.254.169.254`), unspecified, multicast, broadcast,
/// CGNAT, or otherwise non-public.
pub fn is_private_or_reserved_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_or_reserved_v4(v4),
        IpAddr::V6(v6) => is_private_or_reserved_v6(v6),
    }
}

fn is_private_or_reserved_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
        // 0.0.0.0/8 ("this network")
        || o[0] == 0
        // 100.64.0.0/10 (RFC 6598 shared/CGNAT)
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        // 198.18.0.0/15 (benchmarking)
        || (o[0] == 198 && (o[1] & 0xfe) == 18)
        // 240.0.0.0/4 (reserved)
        || o[0] >= 240
}

fn is_private_or_reserved_v6(v6: Ipv6Addr) -> bool {
    if let Some(mapped_v4) = v6.to_ipv4_mapped() {
        return is_private_or_reserved_v4(mapped_v4);
    }
    let seg0 = v6.segments()[0];
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        // Unique Local Addresses (fc00::/7)
        || (seg0 & 0xfe00) == 0xfc00
        // Link-local (fe80::/10)
        || (seg0 & 0xffc0) == 0xfe80
        // Site-local deprecated (fec0::/10)
        || (seg0 & 0xffc0) == 0xfec0
}

/// Validate URL scheme and syntactic host against SSRF rules without performing DNS lookups.
pub fn validate_url(url: &Url, allow_private: bool) -> Result<(), String> {
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err(format!(
            "Only HTTP and HTTPS URLs are supported (got '{}')",
            url.scheme()
        ));
    }

    let Some(host) = url.host() else {
        return Err("URL must include a host".to_string());
    };

    if allow_private {
        return Ok(());
    }

    match host {
        Host::Ipv4(v4) => {
            if is_private_or_reserved_ip(IpAddr::V4(v4)) {
                return Err(format!(
                    "Refusing to access private or reserved IP address {v4} \
                     (pass --allow-private to override)"
                ));
            }
        }
        Host::Ipv6(v6) => {
            if is_private_or_reserved_ip(IpAddr::V6(v6)) {
                return Err(format!(
                    "Refusing to access private or reserved IP address [{v6}] \
                     (pass --allow-private to override)"
                ));
            }
        }
        Host::Domain(domain) => {
            let normalized = domain.trim_end_matches('.').to_ascii_lowercase();
            if normalized == "localhost" || normalized.ends_with(".localhost") {
                return Err(format!(
                    "Refusing to access loopback host '{domain}' \
                     (pass --allow-private to override)"
                ));
            }
        }
    }

    Ok(())
}

/// Validate URL scheme, host, and (when `!allow_private`) every DNS-resolved IP address.
///
/// Note: a standalone pre-check like this cannot by itself prevent DNS
/// rebinding, because a later lookup could return different addresses.
/// `fetch_page` therefore does not rely on it; it installs
/// `ValidatingResolver` so the addresses reqwest actually connects to are
/// the ones that were validated.
pub fn validate_url_and_resolve(url: &Url, allow_private: bool) -> Result<(), String> {
    validate_url(url, allow_private)?;
    if allow_private {
        return Ok(());
    }

    if let Some(Host::Domain(domain)) = url.host() {
        resolve_and_validate(domain, allow_private)?;
    }

    Ok(())
}

/// Resolve `host` and, unless `allow_private`, reject the result if any
/// resolved address is private or reserved (fail closed on mixed answers).
fn resolve_and_validate(host: &str, allow_private: bool) -> Result<Vec<SocketAddr>, String> {
    // Port 0 is replaced by reqwest with the URL's explicit port, or the
    // scheme's conventional port when the URL has none.
    let addrs: Vec<SocketAddr> = (host, 0)
        .to_socket_addrs()
        .map_err(|err| format!("Failed to resolve host '{host}': {err}"))?
        .collect();
    validate_resolved_addrs(host, addrs, allow_private)
}

fn validate_resolved_addrs(
    host: &str,
    addrs: Vec<SocketAddr>,
    allow_private: bool,
) -> Result<Vec<SocketAddr>, String> {
    if addrs.is_empty() {
        return Err(format!("Host '{host}' resolved to no addresses"));
    }
    if !allow_private {
        for addr in &addrs {
            if is_private_or_reserved_ip(addr.ip()) {
                return Err(format!(
                    "Host '{host}' resolved to private or reserved IP {} \
                     (pass --allow-private to override)",
                    addr.ip()
                ));
            }
        }
    }
    Ok(addrs)
}

/// DNS resolver installed on the reqwest client so that validation happens
/// on the exact addresses used for each connection (initial request,
/// `robots.txt`, and every redirect hop), closing the DNS-rebinding /
/// TOCTOU gap between a pre-flight lookup and reqwest's own lookup.
#[derive(Debug)]
struct ValidatingResolver {
    allow_private: bool,
}

impl Resolve for ValidatingResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        let allow_private = self.allow_private;
        // getaddrinfo is blocking; run it off the async runtime thread.
        Box::pin(LookupFuture::spawn(move || {
            resolve_and_validate(&host, allow_private)
        }))
    }
}

/// Minimal future bridging a blocking lookup on a worker thread back into
/// reqwest's async resolver interface.
struct LookupFuture {
    rx: mpsc::Receiver<Result<Vec<SocketAddr>, String>>,
    waker: Arc<Mutex<Option<Waker>>>,
}

impl LookupFuture {
    fn spawn<F>(lookup: F) -> Self
    where
        F: FnOnce() -> Result<Vec<SocketAddr>, String> + Send + 'static,
    {
        let (tx, rx) = mpsc::channel();
        let waker: Arc<Mutex<Option<Waker>>> = Arc::new(Mutex::new(None));
        let worker_waker = Arc::clone(&waker);
        std::thread::spawn(move || {
            let _ = tx.send(lookup());
            if let Some(waker) = lock_waker(&worker_waker).take() {
                waker.wake();
            }
        });
        Self { rx, waker }
    }
}

fn lock_waker(slot: &Mutex<Option<Waker>>) -> std::sync::MutexGuard<'_, Option<Waker>> {
    slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl Future for LookupFuture {
    type Output = Result<Addrs, Box<dyn std::error::Error + Send + Sync>>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // Register the waker before the final check so a lookup completing
        // concurrently cannot be missed (the worker sends before waking).
        *lock_waker(&self.waker) = Some(cx.waker().clone());
        match self.rx.try_recv() {
            Ok(Ok(addrs)) => Poll::Ready(Ok(Box::new(addrs.into_iter()) as Addrs)),
            Ok(Err(err)) => Poll::Ready(Err(err.into())),
            Err(mpsc::TryRecvError::Empty) => Poll::Pending,
            Err(mpsc::TryRecvError::Disconnected) => {
                Poll::Ready(Err("DNS lookup thread terminated".into()))
            }
        }
    }
}

fn build_redirect_policy(allow_private: bool) -> Policy {
    Policy::custom(move |attempt| {
        if attempt.previous().len() >= MAX_REDIRECTS {
            return attempt.error(format!("Too many redirects (limit {MAX_REDIRECTS})"));
        }
        // Syntactic check only: ValidatingResolver validates the addresses
        // actually connected to for this redirect hop.
        if let Err(err) = validate_url(attempt.url(), allow_private) {
            return attempt.error(err);
        }
        attempt.follow()
    })
}

/// Fetch a single HTML page with SSRF protection, `robots.txt` enforcement (including redirects),
/// status verification, case-insensitive `Content-Type` checking, and bounded streaming reads.
pub fn fetch_page(raw_url: &str, options: &FetchOptions) -> AppResult<FetchedPage> {
    let url = Url::parse(raw_url)?;
    validate_url(&url, options.allow_private)?;

    let client = Client::builder()
        .user_agent(USER_AGENT)
        .timeout(Duration::from_secs(options.timeout_secs))
        .redirect(build_redirect_policy(options.allow_private))
        // Validate DNS answers at connection time (see ValidatingResolver)
        // instead of trusting a separate pre-flight lookup.
        .dns_resolver(Arc::new(ValidatingResolver {
            allow_private: options.allow_private,
        }))
        .build()?;

    robots::check_robots(&client, &url)?;

    let mut response = client.get(url.clone()).send()?;
    let final_url = response.url().clone();
    validate_url(&final_url, options.allow_private)?;

    if redirect_changed_target(&url, &final_url) {
        robots::check_robots(&client, &final_url)?;
    }

    let http_status = response.status().as_u16();
    if http_status >= 400 && !options.allow_error_status {
        return Err(format!(
            "HTTP request returned error status {http_status} for {final_url} \
             (pass --allow-error-status to collect error pages)"
        )
        .into());
    }

    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);

    validate_content_type(content_type.as_deref())?;
    check_content_length(&response, options.max_body_bytes)?;

    let body = read_bounded_body(&mut response, options.max_body_bytes)?;

    Ok(FetchedPage {
        url,
        final_url,
        http_status,
        content_type,
        body,
    })
}

fn redirect_changed_target(original: &Url, final_url: &Url) -> bool {
    original.origin() != final_url.origin()
        || original.path() != final_url.path()
        || original.query() != final_url.query()
}

/// Verify that the base media type is `text/html` (case-insensitive).
pub fn validate_content_type(content_type: Option<&str>) -> Result<(), String> {
    let base = content_type
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
    if !base.eq_ignore_ascii_case("text/html") {
        return Err(format!("Unsupported content type: {base}"));
    }
    Ok(())
}

fn check_content_length(response: &Response, max_body_bytes: u64) -> AppResult<()> {
    if let Some(length) = response.content_length()
        && length > max_body_bytes
    {
        return Err(format!("Response exceeds the {max_body_bytes}-byte collection limit").into());
    }
    Ok(())
}

fn read_bounded_body(response: &mut Response, max_body_bytes: u64) -> AppResult<Vec<u8>> {
    let mut body = Vec::new();
    let limit = max_body_bytes.saturating_add(1);
    response.take(limit).read_to_end(&mut body)?;
    if body.len() as u64 > max_body_bytes {
        return Err(format!("Response exceeds the {max_body_bytes}-byte collection limit").into());
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_validator_rejects_private_loopback_link_local_and_unspecified() {
        let blocked = [
            "http://127.0.0.1/",
            "http://127.0.0.42:8080/admin",
            "http://localhost/secret",
            "http://sub.localhost/secret",
            "http://10.0.0.1/",
            "http://172.16.0.1/",
            "http://172.31.255.254/",
            "http://192.168.1.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://0.0.0.0/",
            "http://100.64.0.1/",
            "http://[::1]/",
            "http://[::]/",
            "http://[fe80::1]/",
            "http://[fc00::1]/",
            "http://[fd12:3456::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:169.254.169.254]/",
            "file:///etc/passwd",
            "ftp://example.com/",
        ];

        for raw in blocked {
            let url = Url::parse(raw).expect("valid url syntax");
            assert!(
                validate_url(&url, false).is_err(),
                "expected {raw} to be rejected by default"
            );
        }
    }

    #[test]
    fn ssrf_validator_allows_public_and_honors_allow_private() {
        let public_urls = [
            "https://example.com/article",
            "http://93.184.216.34/page",
            "https://[2606:2800:220:1:248:1893:25c8:1946]/",
        ];
        for raw in public_urls {
            let url = Url::parse(raw).expect("valid url");
            assert!(
                validate_url(&url, false).is_ok(),
                "expected {raw} to be allowed"
            );
        }

        let local = Url::parse("http://127.0.0.1:8080/test").expect("valid url");
        assert!(validate_url(&local, true).is_ok());

        // Non-HTTP schemes remain blocked even with allow_private = true.
        let file_url = Url::parse("file:///tmp/x").expect("valid url");
        assert!(validate_url(&file_url, true).is_err());
    }

    #[test]
    fn resolved_addrs_validation_fails_closed() {
        let public: SocketAddr = "93.184.216.34:0".parse().expect("addr");
        let loopback: SocketAddr = "127.0.0.1:0".parse().expect("addr");
        let metadata: SocketAddr = "169.254.169.254:0".parse().expect("addr");

        assert_eq!(
            validate_resolved_addrs("example.com", vec![public], false).expect("public ok"),
            vec![public]
        );
        // A single private address in the answer poisons the whole result,
        // so a rebinding answer cannot slip a private target past validation.
        assert!(validate_resolved_addrs("evil.example", vec![public, loopback], false).is_err());
        assert!(validate_resolved_addrs("evil.example", vec![metadata], false).is_err());
        assert!(validate_resolved_addrs("empty.example", Vec::new(), false).is_err());
        assert!(validate_resolved_addrs("empty.example", Vec::new(), true).is_err());
        assert_eq!(
            validate_resolved_addrs("localhost", vec![loopback], true).expect("allow-private"),
            vec![loopback]
        );
    }

    #[test]
    fn validating_resolver_rejects_loopback_at_connection_time() {
        fn resolve_blocking(allow_private: bool, host: &str) -> Result<Vec<SocketAddr>, String> {
            let resolver = ValidatingResolver { allow_private };
            let name: Name = host.parse().expect("valid DNS name");
            let mut resolving = resolver.resolve(name);
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            loop {
                match resolving.as_mut().poll(&mut cx) {
                    Poll::Ready(Ok(addrs)) => return Ok(addrs.collect()),
                    Poll::Ready(Err(err)) => return Err(err.to_string()),
                    Poll::Pending => std::thread::sleep(Duration::from_millis(1)),
                }
            }
        }

        // The resolver reqwest actually connects through must refuse a name
        // that resolves to loopback, not just a discarded pre-flight lookup.
        let rejected = resolve_blocking(false, "localhost");
        assert!(
            rejected.is_err(),
            "expected localhost to be rejected, got {rejected:?}"
        );

        let allowed = resolve_blocking(true, "localhost").expect("allow-private resolves");
        assert!(!allowed.is_empty());
        assert!(allowed.iter().all(|addr| addr.ip().is_loopback()));
    }

    #[test]
    fn content_type_validation_is_case_insensitive() {
        assert!(validate_content_type(Some("text/html")).is_ok());
        assert!(validate_content_type(Some("TEXT/HTML; charset=UTF-8")).is_ok());
        assert!(validate_content_type(Some(" Text/Html ; charset=iso-8859-1")).is_ok());
        assert!(validate_content_type(Some("application/json")).is_err());
        assert!(validate_content_type(None).is_err());
    }
}
