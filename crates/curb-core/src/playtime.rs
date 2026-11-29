use std::collections::HashMap;

use chrono::{DateTime, Datelike, Duration, Local, NaiveDate};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

fn default_true() -> bool {
    true
}

fn default_max_overtime_minutes() -> u32 {
    30
}

/// Maximum accumulated overtime debt expressed as a multiple of one day's budget.
pub const MAX_OVERTIME_DEBT_DAYS: u64 = 7;

/// Controls how steeply overtime on non-match-aware games reduces future playtime.
///
/// Currently only [`Self::Standard`] is used by default (no UI selector is exposed yet),
/// while `Lenient` and `Strict` are wired in code for future admin configuration.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum OvertimePenaltyStrength {
    Lenient,
    #[default]
    Standard,
    Strict,
}

impl OvertimePenaltyStrength {
    /// Progressive marginal tiers as `(tier_duration_secs, multiplier_percent)`.
    /// `u64::MAX` marks the final open-ended tier. `100` = 1.0x, `150` = 1.5x, etc.
    const fn tiers(self) -> &'static [(u64, u64)] {
        match self {
            Self::Lenient => &[
                (20 * 60, 100), // 0 - 20m:   1.00x
                (25 * 60, 125), // 20 - 45m:  1.25x
                (45 * 60, 175), // 45 - 90m:  1.75x
                (60 * 60, 225), // 90 - 150m: 2.25x
                (u64::MAX, 300), // 150m+:    3.00x
            ],
            Self::Standard => &[
                (15 * 60, 100), // 0 - 15m:   1.0x (match grace)
                (15 * 60, 150), // 15 - 30m:  1.5x
                (30 * 60, 250), // 30 - 60m:  2.5x
                (60 * 60, 350), // 60 - 120m: 3.5x
                (u64::MAX, 450), // 120m+:    4.5x
            ],
            Self::Strict => &[
                (15 * 60, 100), // 0 - 15m:   1.0x
                (15 * 60, 200), // 15 - 30m:  2.0x
                (30 * 60, 400), // 30 - 60m:  4.0x
                (60 * 60, 600), // 60 - 120m: 6.0x
                (u64::MAX, 800), // 120m+:    8.0x
            ],
        }
    }
}

/// Computes the penalty-adjusted debt (in seconds) for `overtime_secs` spent past the
/// daily budget in a non-match-aware game using progressive marginal tiers.
pub fn overtime_debt_for_secs(overtime_secs: u64, strength: OvertimePenaltyStrength) -> u64 {
    let mut remaining = overtime_secs;
    let mut weighted_hundredths: u128 = 0;

    for &(tier_secs, mult_pct) in strength.tiers() {
        if remaining == 0 {
            break;
        }
        let in_tier = remaining.min(tier_secs);
        weighted_hundredths += (in_tier as u128) * (mult_pct as u128);
        remaining -= in_tier;
    }

    // Round to nearest whole second.
    ((weighted_hundredths + 50) / 100) as u64
}

/// Per-rule playtime limit configuration attached to a [`crate::config::Rule`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PlaytimeLimitConfig {
    pub enabled: bool,
    pub budget: PlaytimeBudget,
    /// When `true` and a first-class match-state plugin exists for this game,
    /// Curb delays cutting internet access until the active match finishes.
    #[serde(default = "default_true")]
    pub wait_for_match_end: bool,
    /// Hard safety ceiling on overtime while waiting for a match to finish.
    #[serde(default = "default_max_overtime_minutes")]
    pub max_overtime_minutes: u32,
    /// Deduct overtime spent finishing a match or session from future days' budgets.
    #[serde(default = "default_true")]
    pub carry_over_debt: bool,
    /// Penalty curve strength for non-match-aware overtime (defaults to `Standard`).
    #[serde(default)]
    pub penalty_strength: OvertimePenaltyStrength,
}

impl Default for PlaytimeLimitConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            budget: PlaytimeBudget::Daily { hours: 2.0 },
            wait_for_match_end: true,
            max_overtime_minutes: default_max_overtime_minutes(),
            carry_over_debt: true,
            penalty_strength: OvertimePenaltyStrength::Standard,
        }
    }
}

/// Budget specification for a game's playtime limit.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum PlaytimeBudget {
    /// Simple daily cap in hours (fractional hours allowed, e.g. `1.5`).
    Daily { hours: f32 },
    /// Simple weekly cap in hours.
    Weekly { hours: f32 },
    /// Natural-language AND rule set, e.g. `"5h per day, 10h per week, except sunday"`.
    Custom {
        expression: String,
        #[serde(default)]
        parsed: CustomBudgetPolicy,
    },
}

impl PlaytimeBudget {
    /// Returns the effective structured policy (caps + exempt weekdays) for this budget.
    pub fn effective_policy(&self) -> CustomBudgetPolicy {
        match self {
            Self::Daily { hours } => CustomBudgetPolicy {
                caps: vec![IntervalCap {
                    minutes: ((*hours).max(0.0) * 60.0).round() as u32,
                    window: CapWindow::Daily,
                }],
                exempt_weekdays: Vec::new(),
            },
            Self::Weekly { hours } => CustomBudgetPolicy {
                caps: vec![IntervalCap {
                    minutes: ((*hours).max(0.0) * 60.0).round() as u32,
                    window: CapWindow::Weekly,
                }],
                exempt_weekdays: Vec::new(),
            },
            Self::Custom { expression, parsed } => {
                if !parsed.caps.is_empty() || !parsed.exempt_weekdays.is_empty() {
                    parsed.clone()
                } else {
                    parse_custom_budget(expression).unwrap_or_default()
                }
            }
        }
    }
}

/// Parsed set of AND constraints and day-of-week exemptions.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CustomBudgetPolicy {
    /// All caps apply simultaneously (logical AND).
    pub caps: Vec<IntervalCap>,
    /// Exempt weekdays (`0 = Sunday .. 6 = Saturday`).
    pub exempt_weekdays: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IntervalCap {
    pub minutes: u32,
    pub window: CapWindow,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CapWindow {
    Daily,
    Weekly,
    RollingHours { hours: u32 },
}

/// Parses a human-friendly custom playtime expression into a [`CustomBudgetPolicy`].
///
/// Supported examples:
/// - `"5h per day, 10h per week, except sunday"`
/// - `"1.5h/day, 8h/week, except sat, sun"`
/// - `"90m daily and 45m per 4h"`
/// - `"2 hours per day, except weekends"`
pub fn parse_custom_budget(input: &str) -> std::result::Result<CustomBudgetPolicy, String> {
    let mut policy = CustomBudgetPolicy::default();
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("Budget expression cannot be empty".into());
    }

    // Split on commas or standalone " and ".
    let mut raw_clauses = Vec::new();
    for part in trimmed.split(',') {
        let mut current = String::new();
        let tokens: Vec<&str> = part.split_whitespace().collect();
        for tok in tokens {
            if tok.eq_ignore_ascii_case("and") && !current.is_empty() {
                raw_clauses.push(current.trim().to_string());
                current.clear();
            } else {
                if !current.is_empty() {
                    current.push(' ');
                }
                current.push_str(tok);
            }
        }
        if !current.trim().is_empty() {
            raw_clauses.push(current.trim().to_string());
        }
    }

    let mut in_except_list = false;
    for clause in raw_clauses {
        let lower = clause.to_ascii_lowercase();

        if let Some(rest) = lower.strip_prefix("except ") {
            in_except_list = true;
            parse_weekday_list(rest.trim(), &mut policy.exempt_weekdays)?;
            continue;
        }

        // Allow comma-separated weekdays immediately following an `except` clause,
        // e.g. `"5h per day, except sat, sun"`.
        if in_except_list && parse_weekday_list(&lower, &mut policy.exempt_weekdays).is_ok() {
            continue;
        }
        in_except_list = false;

        let cap = parse_cap_clause(&lower).map_err(|_| format!("Unrecognized rule: \"{clause}\""))?;
        policy.caps.push(cap);
    }

    if policy.caps.is_empty() {
        return Err("At least one time limit is required (e.g. \"2h per day\")".into());
    }

    policy.exempt_weekdays.sort_unstable();
    policy.exempt_weekdays.dedup();
    Ok(policy)
}

fn parse_weekday_list(text: &str, out: &mut Vec<u8>) -> std::result::Result<(), String> {
    let mut matched_any = false;
    for token in text.split(|c: char| c.is_whitespace() || c == '/' || c == '&') {
        let t = token.trim().trim_matches(',');
        if t.is_empty() || t == "and" {
            continue;
        }
        match t {
            "sun" | "sunday" | "sundays" => {
                out.push(0);
                matched_any = true;
            }
            "mon" | "monday" | "mondays" => {
                out.push(1);
                matched_any = true;
            }
            "tue" | "tues" | "tuesday" | "tuesdays" => {
                out.push(2);
                matched_any = true;
            }
            "wed" | "wednesday" | "wednesdays" => {
                out.push(3);
                matched_any = true;
            }
            "thu" | "thur" | "thurs" | "thursday" | "thursdays" => {
                out.push(4);
                matched_any = true;
            }
            "fri" | "friday" | "fridays" => {
                out.push(5);
                matched_any = true;
            }
            "sat" | "saturday" | "saturdays" => {
                out.push(6);
                matched_any = true;
            }
            "weekend" | "weekends" => {
                out.push(0);
                out.push(6);
                matched_any = true;
            }
            "weekday" | "weekdays" => {
                out.extend_from_slice(&[1, 2, 3, 4, 5]);
                matched_any = true;
            }
            _ => return Err(format!("Unknown weekday \"{t}\"")),
        }
    }
    if matched_any {
        Ok(())
    } else {
        Err("Expected weekday name after 'except'".into())
    }
}

fn parse_cap_clause(lower: &str) -> std::result::Result<IntervalCap, String> {
    // Normalize "/" into " per " so "5h/day" and "5h per day" follow the same path.
    let normalized = lower.replace('/', " per ");
    let tokens: Vec<&str> = normalized.split_whitespace().collect();
    if tokens.is_empty() {
        return Err("empty clause".into());
    }

    // Parse leading duration token(s): e.g. "5h", "1.5", "hours", "90m"
    let (minutes, next_idx) = parse_duration_tokens(&tokens)?;
    if minutes == 0 {
        return Err("duration must be positive".into());
    }

    let rest = &tokens[next_idx..];
    let rest = match rest.first().copied() {
        Some("per") | Some("every") => &rest[1..],
        _ => rest,
    };

    let window = match rest {
        ["day"] | ["daily"] | ["a", "day"] | ["1", "day"] => CapWindow::Daily,
        ["week"] | ["weekly"] | ["a", "week"] | ["1", "week"] => CapWindow::Weekly,
        [rolling] => {
            let h = parse_hours_token(rolling)?;
            CapWindow::RollingHours { hours: h }
        }
        [num, unit] if is_hour_unit(unit) => {
            let h: u32 = num.parse().map_err(|_| "invalid rolling hours")?;
            if h == 0 {
                return Err("rolling hours must be > 0".into());
            }
            CapWindow::RollingHours { hours: h }
        }
        _ => return Err("unrecognized interval window".into()),
    };

    Ok(IntervalCap { minutes, window })
}

fn parse_duration_tokens(tokens: &[&str]) -> std::result::Result<(u32, usize), String> {
    let first = tokens[0];
    // Inline unit form: "5h", "1.5h", "90m", "30min"
    let split_pos = first
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(first.len());

    if split_pos > 0 && split_pos < first.len() {
        let num: f32 = first[..split_pos].parse().map_err(|_| "invalid number")?;
        let unit = &first[split_pos..];
        let mins = scale_duration(num, unit)?;
        return Ok((mins, 1));
    }

    // Separate unit form: "5 hours", "90 mins"
    if tokens.len() >= 2 {
        let num: f32 = first.parse().map_err(|_| "invalid number")?;
        let mins = scale_duration(num, tokens[1])?;
        return Ok((mins, 2));
    }

    Err("missing duration unit".into())
}

fn scale_duration(num: f32, unit: &str) -> std::result::Result<u32, String> {
    if is_hour_unit(unit) {
        Ok((num * 60.0).round() as u32)
    } else if is_minute_unit(unit) {
        Ok(num.round() as u32)
    } else {
        Err(format!("unknown duration unit '{unit}'"))
    }
}

fn parse_hours_token(tok: &str) -> std::result::Result<u32, String> {
    let split_pos = tok.find(|c: char| !c.is_ascii_digit()).unwrap_or(tok.len());
    if split_pos == 0 || split_pos == tok.len() {
        return Err("invalid rolling hours token".into());
    }
    let h: u32 = tok[..split_pos].parse().map_err(|_| "invalid hours")?;
    let unit = &tok[split_pos..];
    if h > 0 && is_hour_unit(unit) {
        Ok(h)
    } else {
        Err("invalid rolling hours".into())
    }
}

fn is_hour_unit(u: &str) -> bool {
    matches!(u, "h" | "hr" | "hrs" | "hour" | "hours")
}

fn is_minute_unit(u: &str) -> bool {
    matches!(u, "m" | "min" | "mins" | "minute" | "minutes")
}

/// Simplified UI status chip state for a game with playtime limits.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum PlaytimeChipState {
    #[default]
    Playing,
    FinishingMatch,
    /// Non-match-aware game continuing past today's budget (still online, borrowing future playtime).
    ExtraTime,
    /// Internet access cut until future days pay down debt or an admin resets the balance.
    Overtime,
}

/// Awareness tier governing how Curb delays or enforces playtime cutoffs for a title.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AwarenessLevel {
    /// Confidently distinguishes active matches from lobby/menus (`Match` protected; `Lobby`/`Menu` cut).
    MatchAware,
    /// Confidently distinguishes active multiplayer lobby/session from main menu (`Match`/`Lobby` protected; `Menu` cut).
    LobbyAware,
    /// No active presence detector — relies on process tracking and non-linear Overtime Debt.
    #[default]
    ProcessOnly,
}

impl AwarenessLevel {
    /// Returns `true` when presence-based smart cutoff is available (`MatchAware` or `LobbyAware`).
    pub fn is_presence_aware(self) -> bool {
        !matches!(self, Self::ProcessOnly)
    }
}

/// Live runtime playtime status returned in [`crate::ipc::ServiceSnapshot`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlaytimeRuleStatus {
    pub rule_id: Uuid,
    pub chip_state: PlaytimeChipState,
    /// `true` if global playtime limits AND this rule's playtime limit are enabled.
    pub limits_active: bool,
    pub is_exempt_today: bool,
    pub daily_budget_secs: u64,
    pub remaining_today_secs: u64,
    pub used_today_secs: u64,
    pub overtime_debt_secs: u64,
    /// `true` when Curb has an active presence detector (`MatchAware` or `LobbyAware`)
    /// for this Steam AppID and a presence account is connected.
    pub first_class: bool,
    /// Effective awareness tier (`MatchAware`, `LobbyAware`, or `ProcessOnly`).
    #[serde(default)]
    pub awareness: AwarenessLevel,
    #[serde(default)]
    pub detector_name: Option<String>,
    #[serde(default)]
    pub live_telemetry: Option<String>,
    /// `true` when at least one matching process for this rule is currently running.
    #[serde(default)]
    pub is_running: bool,
}

/// 1-minute usage bucket for rolling-hour interval caps.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UsageBucket {
    pub minute_epoch: i64,
    pub secs: u32,
}

/// Persisted playtime tracking record for a single rule.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuleUsageRecord {
    pub day_key: String,
    pub week_key: String,
    pub used_today_secs: u64,
    pub used_week_secs: u64,
    #[serde(default)]
    pub rolling_buckets: Vec<UsageBucket>,
    /// Overtime debt carried in from previous interval(s), deducted from today's budget.
    #[serde(default)]
    pub overtime_debt_secs: u64,
    /// Overtime accumulated during today's `FinishingMatch` grace period (1x, rolls into tomorrow's debt).
    #[serde(default)]
    pub active_overtime_secs: u64,
    /// Raw overtime seconds spent during today's non-match-aware `ExtraTime`.
    #[serde(default)]
    pub active_extra_time_secs: u64,
    /// Penalty-adjusted debt seconds for today's `ExtraTime` (rolls into tomorrow's debt).
    #[serde(default)]
    pub active_extra_debt_secs: u64,
    #[serde(default)]
    pub draining_match: bool,
    #[serde(default)]
    pub in_extra_time: bool,
    #[serde(default)]
    pub expired_today: bool,
}

impl RuleUsageRecord {
    /// Total carried + pending overtime debt (in seconds) for UI status display.
    pub fn total_pending_debt_secs(&self) -> u64 {
        self.overtime_debt_secs
            .saturating_add(self.active_overtime_secs)
            .saturating_add(self.active_extra_debt_secs)
    }
}

/// Persistent playtime ledger stored in `usage.json` inside Curb's admin-only data dir.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UsageLedger {
    pub version: u32,
    #[serde(default)]
    pub rules: HashMap<Uuid, RuleUsageRecord>,
}

impl Default for UsageLedger {
    fn default() -> Self {
        Self {
            version: 1,
            rules: HashMap::new(),
        }
    }
}

fn day_key(now: DateTime<Local>) -> String {
    now.format("%Y-%m-%d").to_string()
}

fn week_key(now: DateTime<Local>) -> String {
    let iso = now.iso_week();
    format!("{:04}-W{:02}", iso.year(), iso.week())
}

/// Nominal daily budget (seconds) used for the progress bar denominator.
fn nominal_daily_budget_secs(policy: &CustomBudgetPolicy) -> u64 {
    let mut nominal_daily_secs = u64::MAX;
    for cap in &policy.caps {
        let cap_secs = (cap.minutes as u64) * 60;
        match cap.window {
            CapWindow::Daily | CapWindow::RollingHours { .. } => {
                nominal_daily_secs = nominal_daily_secs.min(cap_secs);
            }
            CapWindow::Weekly => {
                if nominal_daily_secs == u64::MAX {
                    nominal_daily_secs = cap_secs;
                }
            }
        }
    }
    if nominal_daily_secs == u64::MAX {
        2 * 3600
    } else {
        nominal_daily_secs
    }
}

/// Daily paydown credit (seconds) applied per elapsed non-exempt day to amortize multi-day debt.
fn daily_paydown_secs(policy: &CustomBudgetPolicy) -> u64 {
    let mut daily = u64::MAX;
    let mut weekly = u64::MAX;
    for cap in &policy.caps {
        let cap_secs = (cap.minutes as u64) * 60;
        match cap.window {
            CapWindow::Daily | CapWindow::RollingHours { .. } => {
                daily = daily.min(cap_secs);
            }
            CapWindow::Weekly => {
                weekly = weekly.min(cap_secs);
            }
        }
    }
    if daily != u64::MAX {
        daily.max(60)
    } else if weekly != u64::MAX {
        (weekly / 7).max(60)
    } else {
        2 * 3600
    }
}

impl UsageLedger {
    /// Rolls daily/weekly counters when the local calendar day or ISO week changes,
    /// amortizing existing debt across elapsed non-exempt days and committing any
    /// newly accrued overtime debt when enabled.
    pub fn roll_windows_if_needed(
        &mut self,
        rule_id: Uuid,
        limit: &PlaytimeLimitConfig,
        now: DateTime<Local>,
    ) -> &mut RuleUsageRecord {
        let today = day_key(now);
        let this_week = week_key(now);
        let policy = limit.budget.effective_policy();
        let paydown_secs = daily_paydown_secs(&policy);
        let max_debt_secs = paydown_secs.saturating_mul(MAX_OVERTIME_DEBT_DAYS);
        let rec = self.rules.entry(rule_id).or_default();

        if rec.day_key.is_empty() {
            rec.day_key = today;
            rec.week_key = this_week;
            return rec;
        }

        if rec.day_key != today {
            let today_date = now.date_naive();
            let prev_date = NaiveDate::parse_from_str(&rec.day_key, "%Y-%m-%d").ok();

            if limit.carry_over_debt {
                let pending_new_debt = rec
                    .active_overtime_secs
                    .saturating_add(rec.active_extra_debt_secs);

                if let Some(prev) = prev_date {
                    if today_date > prev {
                        // 1. Previous day's budget absorbed up to `paydown_secs` of pre-existing debt
                        //    (unless that day was exempt).
                        let prev_wd = prev.weekday().num_days_from_sunday() as u8;
                        if !policy.exempt_weekdays.contains(&prev_wd) {
                            rec.overtime_debt_secs =
                                rec.overtime_debt_secs.saturating_sub(paydown_secs);
                        }

                        // 2. Commit overtime debt newly incurred on `prev`.
                        rec.overtime_debt_secs = rec
                            .overtime_debt_secs
                            .saturating_add(pending_new_debt)
                            .min(max_debt_secs);

                        // 3. Pay down debt for any strictly intermediate non-exempt days
                        //    that elapsed (e.g. while the PC was turned off).
                        let elapsed = (today_date - prev).num_days();
                        let intermediate_days = (elapsed - 1).min(365);
                        for offset in 1..=intermediate_days {
                            if rec.overtime_debt_secs == 0 {
                                break;
                            }
                            let d = prev + Duration::days(offset);
                            let wd = d.weekday().num_days_from_sunday() as u8;
                            if !policy.exempt_weekdays.contains(&wd) {
                                rec.overtime_debt_secs =
                                    rec.overtime_debt_secs.saturating_sub(paydown_secs);
                            }
                        }
                    } else {
                        // Clock moved backwards: preserve existing debt and still commit pending debt.
                        rec.overtime_debt_secs = rec
                            .overtime_debt_secs
                            .saturating_add(pending_new_debt)
                            .min(max_debt_secs);
                    }
                } else {
                    // Fallback if day_key could not be parsed.
                    rec.overtime_debt_secs = rec
                        .overtime_debt_secs
                        .saturating_sub(paydown_secs)
                        .saturating_add(pending_new_debt)
                        .min(max_debt_secs);
                }
            } else {
                rec.overtime_debt_secs = 0;
            }

            rec.day_key = today;
            rec.used_today_secs = 0;
            rec.active_overtime_secs = 0;
            rec.active_extra_time_secs = 0;
            rec.active_extra_debt_secs = 0;
            rec.draining_match = false;
            rec.in_extra_time = false;
            rec.expired_today = false;
        }

        if rec.week_key != this_week {
            rec.week_key = this_week;
            rec.used_week_secs = 0;
        }

        // Prune rolling buckets older than 7 days.
        let cutoff_min = (now.timestamp() / 60) - (7 * 24 * 60);
        rec.rolling_buckets.retain(|b| b.minute_epoch >= cutoff_min);

        rec
    }

    /// Computes `(remaining_today_secs, effective_daily_budget_secs, is_exempt_today)` for a rule.
    pub fn remaining_today(
        &mut self,
        rule_id: Uuid,
        limit: &PlaytimeLimitConfig,
        now: DateTime<Local>,
    ) -> (u64, u64, bool) {
        let policy = limit.budget.effective_policy();
        let weekday = now.weekday().num_days_from_sunday() as u8;
        let nominal_daily_secs = nominal_daily_budget_secs(&policy);
        let rec = self.roll_windows_if_needed(rule_id, limit, now);

        if policy.exempt_weekdays.contains(&weekday) {
            return (nominal_daily_secs, nominal_daily_secs, true);
        }

        let debt = if limit.carry_over_debt {
            rec.overtime_debt_secs
        } else {
            0
        };

        let mut min_remaining = u64::MAX;
        let now_min = now.timestamp() / 60;
        for cap in &policy.caps {
            let cap_secs = (cap.minutes as u64) * 60;
            let rem = match cap.window {
                CapWindow::Daily => cap_secs.saturating_sub(rec.used_today_secs.saturating_add(debt)),
                CapWindow::Weekly => cap_secs.saturating_sub(rec.used_week_secs.saturating_add(debt)),
                CapWindow::RollingHours { hours } => {
                    let window_start = now_min - (hours as i64 * 60);
                    let used_in_window: u64 = rec
                        .rolling_buckets
                        .iter()
                        .filter(|b| b.minute_epoch >= window_start)
                        .map(|b| b.secs as u64)
                        .sum();
                    cap_secs.saturating_sub(used_in_window.saturating_add(debt))
                }
            };
            min_remaining = min_remaining.min(rem);
        }

        if min_remaining == u64::MAX {
            min_remaining = nominal_daily_secs;
        }

        (min_remaining, nominal_daily_secs, false)
    }

    /// Advances usage by `delta_secs` while the game is running and returns the updated [`PlaytimeChipState`].
    pub fn record_tick(
        &mut self,
        rule_id: Uuid,
        limit: &PlaytimeLimitConfig,
        delta_secs: u64,
        in_match: bool,
        has_first_class_detector: bool,
        now: DateTime<Local>,
    ) -> PlaytimeChipState {
        let (remaining_before, _, exempt) = self.remaining_today(rule_id, limit, now);
        if exempt {
            let rec = self.rules.entry(rule_id).or_default();
            rec.draining_match = false;
            rec.in_extra_time = false;
            rec.expired_today = false;
            return PlaytimeChipState::Playing;
        }

        let policy = limit.budget.effective_policy();
        let max_debt_secs = daily_paydown_secs(&policy).saturating_mul(MAX_OVERTIME_DEBT_DAYS);
        let max_overtime_secs = (limit.max_overtime_minutes as u64) * 60;
        let rec = self.rules.entry(rule_id).or_default();

        if rec.expired_today {
            return PlaytimeChipState::Overtime;
        }

        // Launch gate: if a non-match-aware (or non-draining) game is started when there is
        // already 0m remaining today, block immediately instead of granting ExtraTime.
        if remaining_before == 0 && !rec.draining_match && !rec.in_extra_time {
            rec.expired_today = true;
            return PlaytimeChipState::Overtime;
        }

        // Accumulate usage into today, week, and rolling minute buckets.
        if delta_secs > 0 {
            rec.used_today_secs = rec.used_today_secs.saturating_add(delta_secs);
            rec.used_week_secs = rec.used_week_secs.saturating_add(delta_secs);
            let minute_epoch = now.timestamp() / 60;
            if let Some(last) = rec.rolling_buckets.last_mut() {
                if last.minute_epoch == minute_epoch {
                    last.secs = last.secs.saturating_add(delta_secs as u32);
                } else {
                    rec.rolling_buckets.push(UsageBucket {
                        minute_epoch,
                        secs: delta_secs as u32,
                    });
                }
            } else {
                rec.rolling_buckets.push(UsageBucket {
                    minute_epoch,
                    secs: delta_secs as u32,
                });
            }
        }

        let remaining_after = remaining_before.saturating_sub(delta_secs);
        if remaining_after > 0 {
            rec.draining_match = false;
            rec.in_extra_time = false;
            return PlaytimeChipState::Playing;
        }

        // Budget exhausted.
        // 1. Match-aware games: wait cleanly for the active match to finish, then cut immediately.
        if limit.wait_for_match_end && has_first_class_detector {
            if in_match {
                let overtime_delta = delta_secs.saturating_sub(remaining_before);
                rec.active_overtime_secs = rec.active_overtime_secs.saturating_add(overtime_delta);
                if rec.active_overtime_secs >= max_overtime_secs && max_overtime_secs > 0 {
                    rec.draining_match = false;
                    rec.expired_today = true;
                    return PlaytimeChipState::Overtime;
                }
                rec.draining_match = true;
                rec.in_extra_time = false;
                return PlaytimeChipState::FinishingMatch;
            }
            rec.draining_match = false;
            rec.in_extra_time = false;
            rec.expired_today = true;
            return PlaytimeChipState::Overtime;
        }

        // 2. Non-match-aware games: no hard cut mid-session; accrue non-linear debt for future days.
        if limit.carry_over_debt {
            let overtime_delta = delta_secs.saturating_sub(remaining_before);
            rec.active_extra_time_secs = rec.active_extra_time_secs.saturating_add(overtime_delta);
            rec.active_extra_debt_secs =
                overtime_debt_for_secs(rec.active_extra_time_secs, limit.penalty_strength)
                    .min(max_debt_secs);
            rec.draining_match = false;
            rec.in_extra_time = true;
            return PlaytimeChipState::ExtraTime;
        }

        // If debt carry-over is explicitly disabled, cut immediately.
        rec.draining_match = false;
        rec.in_extra_time = false;
        rec.expired_today = true;
        PlaytimeChipState::Overtime
    }

    /// Called when a limited game process exits cleanly. If it was draining a match
    /// or running in non-match-aware `ExtraTime`, mark it expired so relaunching stays
    /// blocked until the next day / admin reset.
    pub fn on_game_exit(&mut self, rule_id: Uuid) {
        if let Some(rec) = self.rules.get_mut(&rule_id) {
            if rec.draining_match || rec.in_extra_time {
                rec.draining_match = false;
                rec.in_extra_time = false;
                rec.expired_today = true;
            }
        }
    }

    /// Resets today's usage and carried overtime debt for a single rule (admin action).
    pub fn reset_rule(&mut self, rule_id: Uuid, now: DateTime<Local>) {
        let rec = self.rules.entry(rule_id).or_default();
        rec.day_key = day_key(now);
        rec.week_key = week_key(now);
        rec.used_today_secs = 0;
        rec.used_week_secs = 0;
        rec.rolling_buckets.clear();
        rec.overtime_debt_secs = 0;
        rec.active_overtime_secs = 0;
        rec.active_extra_time_secs = 0;
        rec.active_extra_debt_secs = 0;
        rec.draining_match = false;
        rec.in_extra_time = false;
        rec.expired_today = false;
    }

    /// Resets usage and debt across all rules (admin action).
    pub fn reset_all(&mut self, now: DateTime<Local>) {
        let ids: Vec<Uuid> = self.rules.keys().copied().collect();
        for id in ids {
            self.reset_rule(id, now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn parses_custom_and_rules_with_exempt_days() {
        let parsed = parse_custom_budget("5h per day, 10h per week, except sunday").unwrap();
        assert_eq!(parsed.caps.len(), 2);
        assert_eq!(
            parsed.caps[0],
            IntervalCap {
                minutes: 300,
                window: CapWindow::Daily
            }
        );
        assert_eq!(
            parsed.caps[1],
            IntervalCap {
                minutes: 600,
                window: CapWindow::Weekly
            }
        );
        assert_eq!(parsed.exempt_weekdays, vec![0]);

        let multi = parse_custom_budget("1.5h/day and 45m per 4h, except sat, sun").unwrap();
        assert_eq!(multi.caps[0].minutes, 90);
        assert_eq!(
            multi.caps[1],
            IntervalCap {
                minutes: 45,
                window: CapWindow::RollingHours { hours: 4 }
            }
        );
        assert_eq!(multi.exempt_weekdays, vec![0, 6]);
    }

    #[test]
    fn waits_for_match_end_and_carries_overtime_debt_to_next_day() {
        let mut ledger = UsageLedger::default();
        let rule_id = Uuid::new_v4();
        let limit = PlaytimeLimitConfig {
            enabled: true,
            budget: PlaytimeBudget::Daily { hours: 1.0 },
            wait_for_match_end: true,
            max_overtime_minutes: 30,
            carry_over_debt: true,
            penalty_strength: OvertimePenaltyStrength::Standard,
        };

        // Monday 18:00 local
        let day1 = Local.with_ymd_and_hms(2026, 11, 23, 18, 0, 0).unwrap();
        // Play 55 min -> still Playing
        assert_eq!(
            ledger.record_tick(rule_id, &limit, 55 * 60, true, true, day1),
            PlaytimeChipState::Playing
        );
        // Play another 10 min while in match -> 5 min overtime, FinishingMatch
        assert_eq!(
            ledger.record_tick(rule_id, &limit, 10 * 60, true, true, day1),
            PlaytimeChipState::FinishingMatch
        );
        // Match ends -> transitions to Overtime (internet cut)
        assert_eq!(
            ledger.record_tick(rule_id, &limit, 2, false, true, day1),
            PlaytimeChipState::Overtime
        );

        // Next day (Tuesday): 5m overtime debt is deducted from 60m budget -> 55m remaining
        let day2 = Local.with_ymd_and_hms(2026, 11, 24, 10, 0, 0).unwrap();
        let (rem, daily, exempt) = ledger.remaining_today(rule_id, &limit, day2);
        assert!(!exempt);
        assert_eq!(daily, 3600);
        assert_eq!(rem, 55 * 60);

        // Day after (Wednesday): Tuesday's budget absorbed the 5m debt -> full 60m restored
        let day3 = Local.with_ymd_and_hms(2026, 11, 25, 10, 0, 0).unwrap();
        let (rem_day3, _, _) = ledger.remaining_today(rule_id, &limit, day3);
        assert_eq!(rem_day3, 3600);

        // Admin reset restores full 60m
        ledger.reset_rule(rule_id, day2);
        let (rem_after, _, _) = ledger.remaining_today(rule_id, &limit, day2);
        assert_eq!(rem_after, 3600);
    }

    #[test]
    fn progressive_overtime_penalty_tiers() {
        // Standard (default): 0-15m 1.0x, 15-30m 1.5x, 30-60m 2.5x, 60-120m 3.5x, 120m+ 4.5x
        assert_eq!(
            overtime_debt_for_secs(15 * 60, OvertimePenaltyStrength::Standard),
            15 * 60
        );
        assert_eq!(
            overtime_debt_for_secs(30 * 60, OvertimePenaltyStrength::Standard),
            37 * 60 + 30
        );
        assert_eq!(
            overtime_debt_for_secs(60 * 60, OvertimePenaltyStrength::Standard),
            112 * 60 + 30
        );
        assert_eq!(
            overtime_debt_for_secs(120 * 60, OvertimePenaltyStrength::Standard),
            322 * 60 + 30
        );

        // Ordering check: Lenient < Standard < Strict for 60m overtime
        let lenient = overtime_debt_for_secs(60 * 60, OvertimePenaltyStrength::Lenient);
        let standard = overtime_debt_for_secs(60 * 60, OvertimePenaltyStrength::Standard);
        let strict = overtime_debt_for_secs(60 * 60, OvertimePenaltyStrength::Strict);
        assert!(lenient < standard);
        assert!(standard < strict);
    }

    #[test]
    fn non_match_aware_extra_time_accrues_multiday_debt_and_pays_down() {
        let mut ledger = UsageLedger::default();
        let rule_id = Uuid::new_v4();
        let limit = PlaytimeLimitConfig {
            enabled: true,
            budget: PlaytimeBudget::Daily { hours: 2.0 },
            wait_for_match_end: true,
            max_overtime_minutes: 30,
            carry_over_debt: true,
            penalty_strength: OvertimePenaltyStrength::Standard,
        };

        // Monday: play full 2h budget + 2h overtime in a non-match-aware game (has_first_class_detector = false)
        let mon = Local.with_ymd_and_hms(2026, 11, 23, 18, 0, 0).unwrap();
        assert_eq!(
            ledger.record_tick(rule_id, &limit, 110 * 60, false, false, mon),
            PlaytimeChipState::Playing
        );
        // Crosses 2h budget -> enters ExtraTime (no hard cut mid-session)
        assert_eq!(
            ledger.record_tick(rule_id, &limit, 20 * 60, false, false, mon),
            PlaytimeChipState::ExtraTime
        );
        // Plays another 110m over (total 120m overtime -> 322m 30s debt)
        assert_eq!(
            ledger.record_tick(rule_id, &limit, 110 * 60, false, false, mon),
            PlaytimeChipState::ExtraTime
        );
        assert_eq!(
            ledger.rules.get(&rule_id).unwrap().total_pending_debt_secs(),
            322 * 60 + 30
        );

        // Exiting the game locks it for the rest of Monday (relaunch blocked)
        ledger.on_game_exit(rule_id);
        assert_eq!(
            ledger.record_tick(rule_id, &limit, 10, false, false, mon),
            PlaytimeChipState::Overtime
        );

        // Tuesday: 322m30s debt vs 120m daily budget -> 0m allowed, launch blocked immediately
        let tue = Local.with_ymd_and_hms(2026, 11, 24, 10, 0, 0).unwrap();
        let (rem_tue, _, _) = ledger.remaining_today(rule_id, &limit, tue);
        assert_eq!(rem_tue, 0);
        assert_eq!(
            ledger.record_tick(rule_id, &limit, 10, false, false, tue),
            PlaytimeChipState::Overtime
        );

        // Wednesday: Tuesday paid down 120m -> 202m30s debt left -> still 0m allowed
        let wed = Local.with_ymd_and_hms(2026, 11, 25, 10, 0, 0).unwrap();
        let (rem_wed, _, _) = ledger.remaining_today(rule_id, &limit, wed);
        assert_eq!(rem_wed, 0);

        // Thursday: Wednesday paid down another 120m -> 82m30s debt left -> 37m30s playable!
        let thu = Local.with_ymd_and_hms(2026, 11, 26, 10, 0, 0).unwrap();
        let (rem_thu, _, _) = ledger.remaining_today(rule_id, &limit, thu);
        assert_eq!(rem_thu, 37 * 60 + 30);

        // Friday: debt fully cleared -> full 2h playable
        let fri = Local.with_ymd_and_hms(2026, 11, 27, 10, 0, 0).unwrap();
        let (rem_fri, _, _) = ledger.remaining_today(rule_id, &limit, fri);
        assert_eq!(rem_fri, 120 * 60);
    }

    #[test]
    fn multiday_debt_pays_down_when_pc_is_off_and_skips_exempt_days() {
        let mut ledger = UsageLedger::default();
        let rule_id = Uuid::new_v4();
        let expr = "2h per day, except sunday".to_string();
        let parsed = parse_custom_budget(&expr).unwrap();
        let limit = PlaytimeLimitConfig {
            enabled: true,
            budget: PlaytimeBudget::Custom {
                expression: expr,
                parsed,
            },
            wait_for_match_end: true,
            max_overtime_minutes: 30,
            carry_over_debt: true,
            penalty_strength: OvertimePenaltyStrength::Standard,
        };

        // Saturday 2026-11-21: 2h budget + 2h overtime -> 322m30s debt
        let sat = Local.with_ymd_and_hms(2026, 11, 21, 18, 0, 0).unwrap();
        assert_eq!(
            ledger.record_tick(rule_id, &limit, 240 * 60, false, false, sat),
            PlaytimeChipState::ExtraTime
        );

        // Jump straight to Wednesday 2026-11-25 (PC was off Sun, Mon, Tue).
        // Sunday is exempt (no paydown), Monday pays 120m, Tuesday pays 120m -> 82m30s debt left on Wed.
        let wed = Local.with_ymd_and_hms(2026, 11, 25, 10, 0, 0).unwrap();
        let (rem_wed, _, exempt) = ledger.remaining_today(rule_id, &limit, wed);
        assert!(!exempt);
        assert_eq!(rem_wed, 37 * 60 + 30);
    }

    #[test]
    fn honors_exempt_weekday_sunday() {
        let mut ledger = UsageLedger::default();
        let rule_id = Uuid::new_v4();
        let expr = "1h per day, except sunday".to_string();
        let parsed = parse_custom_budget(&expr).unwrap();
        let limit = PlaytimeLimitConfig {
            enabled: true,
            budget: PlaytimeBudget::Custom {
                expression: expr,
                parsed,
            },
            wait_for_match_end: true,
            max_overtime_minutes: 30,
            carry_over_debt: true,
            penalty_strength: OvertimePenaltyStrength::Standard,
        };

        // Sunday 2026-11-22
        let sunday = Local.with_ymd_and_hms(2026, 11, 22, 15, 0, 0).unwrap();
        let (_, _, exempt) = ledger.remaining_today(rule_id, &limit, sunday);
        assert!(exempt);
        assert_eq!(
            ledger.record_tick(rule_id, &limit, 7200, false, true, sunday),
            PlaytimeChipState::Playing
        );
    }

    #[test]
    fn awareness_level_defaults_to_process_only_and_roundtrips_serde() {
        assert_eq!(AwarenessLevel::default(), AwarenessLevel::ProcessOnly);
        assert!(!AwarenessLevel::ProcessOnly.is_presence_aware());
        assert!(AwarenessLevel::MatchAware.is_presence_aware());
        assert!(AwarenessLevel::LobbyAware.is_presence_aware());

        for (level, expected_json) in [
            (AwarenessLevel::MatchAware, "\"match_aware\""),
            (AwarenessLevel::LobbyAware, "\"lobby_aware\""),
            (AwarenessLevel::ProcessOnly, "\"process_only\""),
        ] {
            let encoded = serde_json::to_string(&level).unwrap();
            assert_eq!(encoded, expected_json);
            let decoded: AwarenessLevel = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, level);
        }

        // Legacy PlaytimeRuleStatus JSON without `awareness` must default to ProcessOnly.
        let legacy_json = serde_json::json!({
            "rule_id": Uuid::new_v4(),
            "chip_state": "playing",
            "limits_active": true,
            "is_exempt_today": false,
            "daily_budget_secs": 3600,
            "remaining_today_secs": 1800,
            "used_today_secs": 1800,
            "overtime_debt_secs": 0,
            "first_class": false
        });
        let status: PlaytimeRuleStatus = serde_json::from_value(legacy_json).unwrap();
        assert_eq!(status.awareness, AwarenessLevel::ProcessOnly);
    }
}
