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
                .unwrap_or(60);

            if !resp.status().is_success() {
                warn!("ip-api.com returned HTTP {}", resp.status());
                break;
            }

            match resp.json::<Vec<IpApiBatchRow>>().await {
                Ok(rows) => {
                    for row in rows {
                        if row.status == "success" {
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
                debug!("ip-api.com rate window reached; sleeping {}s", ttl_secs + 1);
                let mut wait = shutdown.clone();
                tokio::select! {
                    () = tokio::time::sleep(Duration::from_secs(ttl_secs + 1)) => {}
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
            && let Ok(c) = reader.lookup::<maxminddb::geoip2::City<'_>>(ip)
        {
            found = true;
            if let Some(co) = c.country {
                if let Some(iso) = co.iso_code {
                    country_code = iso.to_string();
                }
                if let Some(names) = co.names
                    && let Some(en) = names.get("en")
                {
                    country_name = (*en).to_string();
                }
            }
            if let Some(ci) = c.city
                && let Some(names) = ci.names
                && let Some(en) = names.get("en")
            {
                city = (*en).to_string();
            }
            if let Some(loc) = c.location {
                lat = loc.latitude.unwrap_or(0.0);
                lon = loc.longitude.unwrap_or(0.0);
            }
        }

        if let Some(reader) = &self.asn_reader
            && let Ok(a) = reader.lookup::<maxminddb::geoip2::Asn<'_>>(ip)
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

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
