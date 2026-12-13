//! Clock governance and asymmetric `trust_bundle` staleness policy (v1.0 §4.3, §4.5, v1.3 §4, v1.5).
//!
//! Key guarantees:
//! - `±300s` (±5 minute) drift tolerance against `trust_bundle.issued_at` before flagging a clock anomaly.
//! - Clock anomalies and trust bundle expiration (`> 365 days`) block `sign()` ONLY — `verify()` NEVER blocks.
//! - `ClockAnomalyBlocked` intentionally omits the expected exact minute/timestamp (v1.3 §4.3).

use chrono::{DateTime, Timelike, Utc};

use crate::error::{AcapError, Result};
use crate::model::{ClockStatus, StalenessTier, TrustBundlePayload, TrustDataReport};

/// Allowed backward clock drift tolerance in seconds (`±5 minutes`, v1.5 §5).
pub const CLOCK_DRIFT_TOLERANCE_SECS: i64 = 300;

/// Threshold (days) where routine short-term update notices begin (v1.0 §4.3).
pub const STALENESS_NOTICE_AFTER_DAYS: i64 = 30;

/// Threshold (days) above which `trust_data.stale` becomes `true` (v1.0 §4.3: 46..=365d).
pub const STALENESS_MEDIUM_AFTER_DAYS: i64 = 45;

/// Threshold (days) above which `sign()` is hard-blocked until trust bundle reinstallation (> 365d).
pub const STALENESS_SIGN_BLOCK_AFTER_DAYS: i64 = 365;

/// Abstraction over wall-clock time and OS clock-governance state (enables deterministic testing
/// and future Milestone 3 `timerfd_create` / `WM_TIMECHANGE` daemon integration).
pub trait ClockProvider: Send + Sync {
    /// Returns the current UTC timestamp.
    fn now(&self) -> DateTime<Utc>;

    /// Returns `true` if active OS clock monitoring detected an unauthorized jump or rollback.
    fn monotonic_anomaly_detected(&self) -> bool {
        false
    }
}

/// Production clock backed by the operating system's UTC wall clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl ClockProvider for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// Deterministic clock implementation for unit tests and simulations.
#[derive(Debug, Clone, Copy)]
pub struct FixedClock {
    now: DateTime<Utc>,
    anomaly: bool,
}

impl FixedClock {
    /// Creates a healthy fixed clock pinned to `now`.
    pub fn new(now: DateTime<Utc>) -> Self {
        Self {
            now,
            anomaly: false,
        }
    }

    /// Creates a fixed clock pinned to `now` with an active OS clock-tamper flag.
    pub fn with_anomaly(now: DateTime<Utc>) -> Self {
        Self { now, anomaly: true }
    }
}

impl ClockProvider for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        self.now
    }

    fn monotonic_anomaly_detected(&self) -> bool {
        self.anomaly
    }
}

/// Truncates a UTC timestamp to whole seconds so digital (`signed_at`) and printed
/// (`issued_at` / `index_timestamp` epoch seconds) representations match identically.
pub fn truncate_to_whole_seconds(dt: DateTime<Utc>) -> DateTime<Utc> {
    dt.with_nanosecond(0).unwrap_or(dt)
}

/// Evaluates wall-clock sanity against `trust_bundle.issued_at` with ±300s drift tolerance.
pub fn evaluate_clock_status(
    now: DateTime<Utc>,
    bundle_issued_at: DateTime<Utc>,
    external_anomaly: bool,
) -> ClockStatus {
    if external_anomaly {
        return ClockStatus::AnomalyDetected;
    }

    let delta_secs = (now - bundle_issued_at).num_seconds();
    if delta_secs >= 0 {
        ClockStatus::Ok
    } else if delta_secs >= -CLOCK_DRIFT_TOLERANCE_SECS {
        ClockStatus::DriftWithinTolerance
    } else {
        ClockStatus::AnomalyDetected
    }
}

/// Computes the v1.0 §4.3 asymmetric freshness report for a `TrustBundlePayload`.
pub fn evaluate_trust_bundle_freshness(
    now: DateTime<Utc>,
    bundle: &TrustBundlePayload,
) -> TrustDataReport {
    let age_days = (now - bundle.issued_at).num_days().max(0);
    let (staleness_tier, stale) = if age_days <= STALENESS_NOTICE_AFTER_DAYS {
        (StalenessTier::Fresh, false)
    } else if age_days <= STALENESS_MEDIUM_AFTER_DAYS {
        (StalenessTier::ShortNotice, false)
    } else if age_days <= STALENESS_SIGN_BLOCK_AFTER_DAYS {
        (StalenessTier::MediumStale, true)
    } else {
        (StalenessTier::ExpiredForSign, true)
    };

    TrustDataReport {
        version: bundle.version.clone(),
        sequence: bundle.sequence,
        issued_at: bundle.issued_at,
        age_days,
        stale,
        staleness_tier,
    }
}

/// Enforces signing-time clock governance and staleness rules.
///
/// Blocks `sign()` if:
/// - Clock anomaly is detected (`now + 300s < trust_bundle.issued_at` or active OS tamper flag)
/// - Trust bundle is older than 365 days (`StalenessTier::ExpiredForSign`)
pub fn check_signing_policy(
    clock: &dyn ClockProvider,
    bundle: &TrustBundlePayload,
) -> Result<(DateTime<Utc>, TrustDataReport, ClockStatus)> {
    let raw_now = clock.now();
    let clock_status = evaluate_clock_status(
        raw_now,
        bundle.issued_at,
        clock.monotonic_anomaly_detected(),
    );
    if clock_status == ClockStatus::AnomalyDetected {
        return Err(AcapError::ClockAnomalyBlocked);
    }

    let report = evaluate_trust_bundle_freshness(raw_now, bundle);
    if report.staleness_tier == StalenessTier::ExpiredForSign {
        return Err(AcapError::TrustBundleExpiredForSigning {
            age_days: report.age_days,
        });
    }

    Ok((truncate_to_whole_seconds(raw_now), report, clock_status))
}

/// Evaluates verification-time clock governance and staleness metadata.
///
/// Per v1.0 §4.3 and v1.3 §4.3, `verify()` is NEVER blocked by clock anomalies or bundle age.
pub fn check_verification_policy(
    clock: &dyn ClockProvider,
    bundle: &TrustBundlePayload,
) -> (DateTime<Utc>, TrustDataReport, ClockStatus) {
    let raw_now = clock.now();
    let clock_status = evaluate_clock_status(
        raw_now,
        bundle.issued_at,
        clock.monotonic_anomaly_detected(),
    );
    let report = evaluate_trust_bundle_freshness(raw_now, bundle);
    (truncate_to_whole_seconds(raw_now), report, clock_status)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use chrono::{Duration, TimeZone};

    use super::*;

    fn sample_bundle(issued_at: DateTime<Utc>) -> TrustBundlePayload {
        TrustBundlePayload {
            version: "2026-10-14".into(),
            sequence: 1,
            issued_at,
            organizations: Vec::new(),
            revoked_kids: BTreeMap::new(),
            revoked_mandate_ids: BTreeMap::new(),
        }
    }

    #[test]
    fn staleness_tiers_block_sign_only_after_365_days_never_verify() {
        let issued = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let bundle = sample_bundle(issued);

        // Day 15: Fresh
        let c15 = FixedClock::new(issued + Duration::days(15));
        let (_, r15, _) = check_signing_policy(&c15, &bundle).unwrap();
        assert_eq!(r15.staleness_tier, StalenessTier::Fresh);
        assert!(!r15.stale);

        // Day 40: ShortNotice
        let c40 = FixedClock::new(issued + Duration::days(40));
        let (_, r40, _) = check_signing_policy(&c40, &bundle).unwrap();
        assert_eq!(r40.staleness_tier, StalenessTier::ShortNotice);
        assert!(!r40.stale);

        // Day 120: MediumStale (sign allowed, verify stale: true)
        let c120 = FixedClock::new(issued + Duration::days(120));
        let (_, r120, _) = check_signing_policy(&c120, &bundle).unwrap();
        assert_eq!(r120.staleness_tier, StalenessTier::MediumStale);
        assert!(r120.stale);

        // Day 400: ExpiredForSign -> blocks sign(), NEVER blocks verify()
        let c400 = FixedClock::new(issued + Duration::days(400));
        let sign_err = check_signing_policy(&c400, &bundle).unwrap_err();
        assert!(matches!(
            sign_err,
            AcapError::TrustBundleExpiredForSigning { age_days: 400 }
        ));
        let (_, vr400, _) = check_verification_policy(&c400, &bundle);
        assert_eq!(vr400.staleness_tier, StalenessTier::ExpiredForSign);
        assert!(vr400.stale);
        assert_eq!(vr400.age_days, 400);
    }

    #[test]
    fn clock_drift_tolerance_and_rollback_blocking() {
        let issued = Utc.with_ymd_and_hms(2026, 10, 14, 12, 0, 0).unwrap();
        let bundle = sample_bundle(issued);

        // -2 minutes: passes within ±300s tolerance
        let minus_2m = FixedClock::new(issued - Duration::seconds(120));
        let (_, _, st) = check_signing_policy(&minus_2m, &bundle).unwrap();
        assert_eq!(st, ClockStatus::DriftWithinTolerance);

        // Exact -300s boundary: passes
        let minus_5m = FixedClock::new(issued - Duration::seconds(300));
        let (_, _, st5) = check_signing_policy(&minus_5m, &bundle).unwrap();
        assert_eq!(st5, ClockStatus::DriftWithinTolerance);

        // -2 hours: blocks sign() WITHOUT disclosing exact expected timestamp; verify() still allowed
        let minus_2h = FixedClock::new(issued - Duration::hours(2));
        let err = check_signing_policy(&minus_2h, &bundle).unwrap_err();
        assert!(matches!(err, AcapError::ClockAnomalyBlocked));
        assert!(!err.to_string().contains("2026-10-14"));

        let (_, _, v_st) = check_verification_policy(&minus_2h, &bundle);
        assert_eq!(v_st, ClockStatus::AnomalyDetected);

        // Explicit OS monotonic anomaly flag blocks sign() even with future wall time
        let flagged = FixedClock::with_anomaly(issued + Duration::hours(1));
        assert!(matches!(
            check_signing_policy(&flagged, &bundle).unwrap_err(),
            AcapError::ClockAnomalyBlocked
        ));
    }
}
