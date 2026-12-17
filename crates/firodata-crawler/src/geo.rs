//! Pluggable IP geolocation: defaults to `ip-api.com` batch API cached in
//! `crawler.redb` (7-day TTL, zero footer attribution required), with optional
//! local `.mmdb` overrides (MaxMind / DB-IP / PDDL) via `maxminddb`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use firodata_db::{CrawlerStore, GeoRecord};
use reqwest::Client;
use serde::Deserialize;
use tokio::sync::watch;
use tracing::{debug, info, warn};

/// Default TTL for cached `ip-api.com` geolocation entries (7 days).
pub const DEFAULT_GEO_TTL_SECS: u64 = 7 * 24 * 60 * 60;

/// Maximum IPs allowed per `ip-api.com/batch` POST request.
const IP_API_BATCH_SIZE: usize = 100;
/// Upper bound on `X-Ttl` rate-limit sleep duration (seconds) accepted from `ip-api.com`.
const MAX_RATE_LIMIT_TTL_SECS: u64 = 300;
/// Maximum HTTP response body size accepted from `ip-api.com` (512 KiB).
const MAX_GEO_RESPONSE_BYTES: usize = 512 * 1024;
/// Maximum byte length of a country code string persisted in `GeoRecord`.
const MAX_COUNTRY_CODE_LEN: usize = 8;
/// Maximum byte length of `country`, `city`, or `asn` strings persisted in `GeoRecord`.
const MAX_GEO_FIELD_LEN: usize = 128;

/// Free-tier `ip-api.com` batch endpoint (HTTPS returns 403 on the free tier, so
/// plaintext HTTP is required and responses are treated as untrusted: redirects
/// are disabled, response size is capped, and all fields are strictly validated).
const IP_API_BATCH_URL: &str =
    "http://ip-api.com/batch?fields=status,query,country,countryCode,city,lat,lon,as";

#[derive(Debug, Deserialize)]
struct IpApiBatchRow {
    status: String,
    query: String,
    #[serde(default)]
    country: String,
    #[serde(default, rename = "countryCode")]
    country_code: String,
    #[serde(default)]
    city: String,
    #[serde(default)]
    lat: f64,
    #[serde(default)]
    lon: f64,
    #[serde(default, rename = "as")]
    asn: String,
}

/// Resolves IP geolocation either from local `.mmdb` files or via cached `ip-api.com` batches.
pub struct GeoLocator {
    city_reader: Option<maxminddb::Reader<Vec<u8>>>,
    asn_reader: Option<maxminddb::Reader<Vec<u8>>>,
    http: Client,
    api_url: String,
    cache_ttl_secs: u64,
}

impl GeoLocator {
    /// Constructs a [`GeoLocator`]. When neither `.mmdb` path is given, falls back to
    /// `ip-api.com` batch lookups cached in `crawler.redb`.
    pub fn new(
        city_mmdb: Option<&Path>,
        asn_mmdb: Option<&Path>,
        cache_ttl_secs: u64,
    ) -> Result<Self, String> {
        let city_reader = city_mmdb
            .map(|p| {
                maxminddb::Reader::open_readfile(p)
                    .map_err(|e| format!("failed opening city mmdb {}: {e}", p.display()))
            })
            .transpose()?;
        let asn_reader = asn_mmdb
            .map(|p| {
                maxminddb::Reader::open_readfile(p)
                    .map_err(|e| format!("failed opening asn mmdb {}: {e}", p.display()))
            })
            .transpose()?;

        let http = Client::builder()
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(format!("firodata/{}", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| format!("failed building HTTP client: {e}"))?;

        Ok(Self {
            city_reader,
            asn_reader,
            http,
            api_url: IP_API_BATCH_URL.to_string(),
            cache_ttl_secs,
        })
    }

    /// Returns `true` if offline `.mmdb` files are configured.
    #[inline]
    pub const fn uses_mmdb(&self) -> bool {
        self.city_reader.is_some() || self.asn_reader.is_some()
    }

    /// Resolves geolocation for every unique IP in `ips`, reading from `.mmdb` or `crawler.redb`
    /// cache first and only calling `ip-api.com` for uncached/stale entries.
    pub async fn resolve_batch(
        &self,
        ips: &[String],
        store: &CrawlerStore,
        shutdown: &watch::Receiver<bool>,
    ) -> HashMap<String, GeoRecord> {
        let now = unix_now();
        let mut results: HashMap<String, GeoRecord> = HashMap::with_capacity(ips.len());

        if self.uses_mmdb() {
            for ip_str in ips {
                if let Ok(ip) = ip_str.parse::<IpAddr>()
                    && let Some(rec) = self.lookup_mmdb(ip, now)
                {
                    results.insert(ip_str.clone(), rec);
                }
            }
            return results;
        }

        // Check `crawler.redb` cache first.
        let mut missing: Vec<String> = Vec::new();
        for ip_str in ips {
            if ip_str.parse::<IpAddr>().is_err() {
                continue;
            }
            match store.get_geo(ip_str) {
                Ok(Some(rec)) if now.saturating_sub(rec.fetched_at) < self.cache_ttl_secs => {
                    results.insert(ip_str.clone(), rec);
                }
                Ok(Some(stale)) => {
                    results.insert(ip_str.clone(), stale);
                    missing.push(ip_str.clone());
                }
                Ok(None) | Err(_) => {
                    missing.push(ip_str.clone());
                }
            }
        }

        if missing.is_empty() {
            return results;
        }

        info!(
            "geolocating {} uncached IPs via ip-api.com ({} batches)",
            missing.len(),
            missing.len().div_ceil(IP_API_BATCH_SIZE)
        );

        let mut to_cache: Vec<(String, GeoRecord)> = Vec::new();

        for chunk in missing.chunks(IP_API_BATCH_SIZE) {
            if *shutdown.borrow() {
                break;
            }

            let resp = match self.http.post(&self.api_url).json(chunk).send().await {
                Ok(r) => r,
                Err(e) => {
                    warn!("ip-api.com batch request failed: {e}");
                    break;
                }
            };

            // Respect ip-api.com free-tier rate-limit headers (`X-Rl`, `X-Ttl`).
            let remaining = resp
                .headers()
                .get("x-rl")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok());
            let ttl_secs = resp
                .headers()
                .get("x-ttl")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
                .map_or(60, |v| v.min(MAX_RATE_LIMIT_TTL_SECS));

            if !resp.status().is_success() {
                warn!("ip-api.com returned HTTP {}", resp.status());
                break;
            }

            let body = match read_bounded_body(resp, MAX_GEO_RESPONSE_BYTES).await {
                Ok(b) => b,
                Err(e) => {
                    warn!("failed reading ip-api.com batch response: {e}");
                    break;
                }
            };

            match serde_json::from_slice::<Vec<IpApiBatchRow>>(&body) {
                Ok(rows) => {
                    for row in rows {
                        if is_valid_geo_row(&row, chunk) {
                            let rec = GeoRecord {
                                country_code: row.country_code,
                                country_name: row.country,
                                city: row.city,
                                lat: row.lat,
                                lon: row.lon,
                                asn: row.asn,
                                fetched_at: now,
                            };
                            results.insert(row.query.clone(), rec.clone());
                            to_cache.push((row.query, rec));
                        }
                    }
                }
                Err(e) => {
                    warn!("failed decoding ip-api.com batch response: {e}");
                    break;
                }
            }

            if remaining == Some(0) && !*shutdown.borrow() {
                let sleep_secs = ttl_secs.saturating_add(1);
                debug!("ip-api.com rate window reached; sleeping {sleep_secs}s");
                let mut wait = shutdown.clone();
                tokio::select! {
                    () = tokio::time::sleep(Duration::from_secs(sleep_secs)) => {}
                    _ = wait.changed() => break,
                }
            }
        }

        if !to_cache.is_empty()
            && let Err(e) = store.put_geo_batch(&to_cache)
        {
            warn!("failed saving {} geo cache entries: {e}", to_cache.len());
        }

        results
    }

    fn lookup_mmdb(&self, ip: IpAddr, now: u64) -> Option<GeoRecord> {
        let mut country_code = String::new();
        let mut country_name = String::new();
        let mut city = String::new();
        let mut lat = 0.0;
        let mut lon = 0.0;
        let mut asn = String::new();
        let mut found = false;

        if let Some(reader) = &self.city_reader
            && let Ok(res) = reader.lookup(ip)
            && let Ok(Some(c)) = res.decode::<maxminddb::geoip2::City<'_>>()
        {
            found = true;
            if let Some(iso) = c.country.iso_code {
                country_code = iso.to_string();
            }
            if let Some(en) = c.country.names.english {
                country_name = en.to_string();
            }
            if let Some(en) = c.city.names.english {
                city = en.to_string();
            }
            lat = c.location.latitude.unwrap_or(0.0);
            lon = c.location.longitude.unwrap_or(0.0);
        }

        if let Some(reader) = &self.asn_reader
            && let Ok(res) = reader.lookup(ip)
            && let Ok(Some(a)) = res.decode::<maxminddb::geoip2::Asn<'_>>()
        {
            found = true;
            match (a.autonomous_system_number, a.autonomous_system_organization) {
                (Some(num), Some(org)) => asn = format!("AS{num} {org}"),
                (Some(num), None) => asn = format!("AS{num}"),
                (None, Some(org)) => asn = org.to_string(),
                (None, None) => {}
            }
        }

        found.then_some(GeoRecord {
            country_code,
            country_name,
            city,
            lat,
            lon,
            asn,
            fetched_at: now,
        })
    }
}

fn is_valid_geo_row(row: &IpApiBatchRow, requested: &[String]) -> bool {
    if row.status != "success"
        || !requested.iter().any(|ip| ip == &row.query)
        || !(-90.0..=90.0).contains(&row.lat)
        || !(-180.0..=180.0).contains(&row.lon)
    {
        return false;
    }
    if row.country_code.len() > MAX_COUNTRY_CODE_LEN
        || row.country_code.chars().any(char::is_control)
    {
        return false;
    }
    [&row.country, &row.city, &row.asn]
        .into_iter()
        .all(|s| s.len() <= MAX_GEO_FIELD_LEN && !s.chars().any(char::is_control))
}

async fn read_bounded_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(format!(
            "response Content-Length {len} exceeds {max_bytes} bytes"
        ));
    }
    let initial_cap = resp
        .content_length()
        .map_or(4096, |n| (n as usize).min(max_bytes));
    let mut buf = Vec::with_capacity(initial_cap);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("body stream error: {e}"))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!("response body exceeds {max_bytes} bytes"));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn resolve_batch_clamps_max_x_ttl_and_ignores_unrequested_queries() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let body = r#"[
                {"status":"success","query":"1.1.1.1","country":"Australia","countryCode":"AU","city":"Sydney","lat":-33.86,"lon":151.20,"as":"AS13335 Cloudflare"},
                {"status":"success","query":"8.8.8.8","country":"United States","countryCode":"US","city":"Mountain View","lat":37.38,"lon":-122.08,"as":"AS15169 Google"}
            ]"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Rl: 0\r\nX-Ttl: 18446744073709551615\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(response.as_bytes()).await;
            let _ = sock.shutdown().await;
        });

        let dir = tempdir().unwrap();
        let store = CrawlerStore::open(dir.path()).unwrap();
        let mut locator = GeoLocator::new(None, None, DEFAULT_GEO_TTL_SECS).unwrap();
        locator.api_url = format!("http://{addr}/batch");

        let (tx, rx) = watch::channel(false);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let _ = tx.send(true);
        });

        let results = locator
            .resolve_batch(&["1.1.1.1".to_string()], &store, &rx)
            .await;

        assert!(
            results.contains_key("1.1.1.1"),
            "requested IP must be cached"
        );
        assert!(
            !results.contains_key("8.8.8.8"),
            "unrequested IP must not be accepted into results"
        );
        assert!(
            store.get_geo("8.8.8.8").unwrap().is_none(),
            "unrequested IP must not be persisted into GEO_CACHE"
        );
    }

    #[tokio::test]
    async fn resolve_batch_rejects_redirects_oversized_bodies_and_oversized_fields() {
        // 1. HTTP 307 redirect must not be followed.
        let redirect_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect_addr = redirect_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = redirect_listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let resp = "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:1/evil\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        });

        let dir = tempdir().unwrap();
        let store = CrawlerStore::open(dir.path()).unwrap();
        let mut locator = GeoLocator::new(None, None, DEFAULT_GEO_TTL_SECS).unwrap();
        locator.api_url = format!("http://{redirect_addr}/batch");
        let (_tx, rx) = watch::channel(false);
        let res = locator
            .resolve_batch(&["1.1.1.1".to_string()], &store, &rx)
            .await;
        assert!(res.is_empty(), "redirected response must be rejected");

        // 2. Oversized response body (> MAX_GEO_RESPONSE_BYTES) must be rejected.
        let big_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let big_addr = big_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = big_listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let oversized = " ".repeat(MAX_GEO_RESPONSE_BYTES + 1024);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                oversized.len(),
                oversized
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        });
        locator.api_url = format!("http://{big_addr}/batch");
        let res_big = locator
            .resolve_batch(&["1.1.1.1".to_string()], &store, &rx)
            .await;
        assert!(res_big.is_empty(), "oversized body must be rejected");

        // 3. Oversized string field in a row must be rejected and not cached.
        let long_city = "A".repeat(MAX_GEO_FIELD_LEN + 10);
        let field_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let field_addr = field_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = field_listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let body = format!(
                r#"[{{"status":"success","query":"1.1.1.1","country":"Australia","countryCode":"AU","city":"{long_city}","lat":-33.86,"lon":151.20,"as":"AS13335"}}]"#
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        });
        locator.api_url = format!("http://{field_addr}/batch");
        let res_field = locator
            .resolve_batch(&["1.1.1.1".to_string()], &store, &rx)
            .await;
        assert!(
            res_field.is_empty() && store.get_geo("1.1.1.1").unwrap().is_none(),
            "row with oversized city field must be rejected"
        );
    }
}
