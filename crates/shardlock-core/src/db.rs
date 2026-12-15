use std::path::Path;
use std::sync::{Arc, Mutex};

use chrono::Local;
use rusqlite::{params, Connection, OptionalExtension};

use crate::auth::hash_pin;
use crate::error::CoreError;
use crate::models::{
    AppRule, DailyLimitConfig, DomainRule, NewAppRule, NewDomainRule, SeenApp, TimeRequest,
    TimeRequestStatus, UpdateMode,
};
use crate::DEFAULT_PIN;

const KEY_PIN_HASH: &str = "pin_hash";
const KEY_DAILY_LIMIT_MINUTES: &str = "daily_limit_minutes";
const KEY_BEDTIME_START: &str = "bedtime_start";
const KEY_BEDTIME_END: &str = "bedtime_end";
const KEY_IDLE_THRESHOLD_SECS: &str = "idle_threshold_secs";
const KEY_AUDIO_PEAK_THRESHOLD: &str = "audio_peak_threshold";
const KEY_SCHEMA_VERSION: &str = "schema_version";
const KEY_UPDATE_MODE: &str = "update_mode";

#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
}

impl Database {
    pub fn open(path: &Path) -> Result<Self, CoreError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        let db = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        db.init()?;
        Ok(db)
    }

    pub fn open_in_memory() -> Result<Self, CoreError> {
        let conn = Connection::open_in_memory()?;
        let db = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        db.init()?;
        Ok(db)
    }

    fn init(&self) -> Result<(), CoreError> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS daily_usage (
                date_key TEXT PRIMARY KEY,
                used_seconds INTEGER NOT NULL DEFAULT 0,
                bonus_seconds INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS app_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                display_name TEXT NOT NULL,
                executable_path TEXT NOT NULL,
                sha256 TEXT,
                original_filename TEXT,
                product_name TEXT,
                daily_limit_minutes INTEGER,
                used_seconds_today INTEGER NOT NULL DEFAULT 0,
                usage_date_key TEXT NOT NULL DEFAULT '',
                blocked INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS domain_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL UNIQUE,
                daily_limit_minutes INTEGER,
                used_seconds_today INTEGER NOT NULL DEFAULT 0,
                usage_date_key TEXT NOT NULL DEFAULT '',
                blocked INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS time_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                requested_minutes INTEGER NOT NULL,
                reason TEXT NOT NULL,
                target_app TEXT,
                status TEXT NOT NULL DEFAULT 'pending',
                created_at TEXT NOT NULL,
                resolved_at TEXT
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                details TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS seen_apps (
                executable_path TEXT PRIMARY KEY,
                process_name TEXT NOT NULL,
                display_name TEXT NOT NULL,
                sha256 TEXT,
                original_filename TEXT,
                product_name TEXT,
                used_seconds_today INTEGER NOT NULL DEFAULT 0,
                usage_date_key TEXT NOT NULL DEFAULT ''
            );
            ",
        )?;

        drop(conn);
        self.seed_defaults()?;
        Ok(())
    }

    fn seed_defaults(&self) -> Result<(), CoreError> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let existing_pin: Option<String> = conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![KEY_PIN_HASH],
                |row| row.get(0),
            )
            .optional()?;

        if existing_pin.is_none() {
            let default_hash = hash_pin(DEFAULT_PIN)?;
            conn.execute(
                "INSERT INTO settings (key, value) VALUES (?1, ?2)",
                params![KEY_PIN_HASH, default_hash],
            )?;
        }

        let defaults = DailyLimitConfig::default();
        let default_pairs = [
            (
                KEY_DAILY_LIMIT_MINUTES,
                defaults.daily_limit_minutes.to_string(),
            ),
            (
                KEY_BEDTIME_START,
                defaults.bedtime_start.unwrap_or_default(),
            ),
            (KEY_BEDTIME_END, defaults.bedtime_end.unwrap_or_default()),
            (
                KEY_IDLE_THRESHOLD_SECS,
                defaults.idle_threshold_secs.to_string(),
            ),
            (
                KEY_AUDIO_PEAK_THRESHOLD,
                defaults.audio_peak_threshold.to_string(),
            ),
            (KEY_UPDATE_MODE, UpdateMode::Ask.as_str().to_string()),
        ];

        for (key, value) in default_pairs {
            conn.execute(
                "INSERT OR IGNORE INTO settings (key, value) VALUES (?1, ?2)",
                params![key, value],
            )?;
        }

        // Migration v2: clear old seeded default bedtime (21:30-07:00) so new/existing
        // installations do not lock immediately when launched at night before a parent configures bedtime.
        let schema_ver: i64 = conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![KEY_SCHEMA_VERSION],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(1);

        if schema_ver < 2 {
            let cur_start: Option<String> = conn
                .query_row(
                    "SELECT value FROM settings WHERE key = ?1",
                    params![KEY_BEDTIME_START],
                    |row| row.get(0),
                )
                .optional()?;
            let cur_end: Option<String> = conn
                .query_row(
                    "SELECT value FROM settings WHERE key = ?1",
                    params![KEY_BEDTIME_END],
                    |row| row.get(0),
                )
                .optional()?;
            if cur_start.as_deref() == Some("21:30") && cur_end.as_deref() == Some("07:00") {
                conn.execute(
                    "UPDATE settings SET value = '' WHERE key IN (?1, ?2)",
                    params![KEY_BEDTIME_START, KEY_BEDTIME_END],
                )?;
            }
            conn.execute(
                "INSERT INTO settings (key, value) VALUES (?1, '2')
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![KEY_SCHEMA_VERSION],
            )?;
        }

        Ok(())
    }

    pub fn checkpoint(&self) {
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
        }
    }

    pub fn today_key() -> String {
        Local::now().format("%Y-%m-%d").to_string()
    }

    pub fn now_iso() -> String {
        Local::now().to_rfc3339()
    }

    pub fn get_pin_hash(&self) -> Result<String, CoreError> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let hash: String = conn.query_row(
            "SELECT value FROM settings WHERE key = ?1",
            params![KEY_PIN_HASH],
            |row| row.get(0),
        )?;
        Ok(hash)
    }

    pub fn set_pin_hash(&self, new_hash: &str) -> Result<(), CoreError> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![KEY_PIN_HASH, new_hash],
        )?;
        Ok(())
    }

    pub fn get_update_mode(&self) -> Result<UpdateMode, CoreError> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let raw: Option<String> = conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![KEY_UPDATE_MODE],
                |row| row.get(0),
            )
            .optional()?;
        Ok(raw
            .as_deref()
            .map(UpdateMode::from_db)
            .unwrap_or_default())
    }

    pub fn set_update_mode(&self, mode: UpdateMode) -> Result<(), CoreError> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![KEY_UPDATE_MODE, mode.as_str()],
        )?;
        Ok(())
    }

    pub fn get_daily_limit_config(&self) -> Result<DailyLimitConfig, CoreError> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let mut cfg = DailyLimitConfig::default();

        let get_opt = |key: &str| -> Result<Option<String>, CoreError> {
            Ok(conn
                .query_row(
                    "SELECT value FROM settings WHERE key = ?1",
                    params![key],
                    |row| row.get(0),
                )
                .optional()?)
        };

        if let Some(v) = get_opt(KEY_DAILY_LIMIT_MINUTES)? {
            if let Ok(parsed) = v.parse::<u32>() {
                cfg.daily_limit_minutes = parsed;
            }
        }
        if let Some(v) = get_opt(KEY_BEDTIME_START)? {
            cfg.bedtime_start = if v.trim().is_empty() { None } else { Some(v) };
        }
        if let Some(v) = get_opt(KEY_BEDTIME_END)? {
            cfg.bedtime_end = if v.trim().is_empty() { None } else { Some(v) };
        }
        if let Some(v) = get_opt(KEY_IDLE_THRESHOLD_SECS)? {
            if let Ok(parsed) = v.parse::<u32>() {
                cfg.idle_threshold_secs = parsed;
            }
        }
        if let Some(v) = get_opt(KEY_AUDIO_PEAK_THRESHOLD)? {
            if let Ok(parsed) = v.parse::<f32>() {
                cfg.audio_peak_threshold = parsed;
            }
        }

        let today = Self::today_key();
        let bonus_secs: u64 = conn
            .query_row(
                "SELECT bonus_seconds FROM daily_usage WHERE date_key = ?1",
                params![today],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
            .unwrap_or(0)
            .max(0) as u64;
        cfg.bonus_minutes_today = (bonus_secs / 60) as u32;

        Ok(cfg)
    }

    pub fn save_daily_limit_config(&self, cfg: &DailyLimitConfig) -> Result<(), CoreError> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let entries = [
            (KEY_DAILY_LIMIT_MINUTES, cfg.daily_limit_minutes.to_string()),
            (
                KEY_BEDTIME_START,
                cfg.bedtime_start.clone().unwrap_or_default(),
            ),
            (KEY_BEDTIME_END, cfg.bedtime_end.clone().unwrap_or_default()),
            (
                KEY_IDLE_THRESHOLD_SECS,
                cfg.idle_threshold_secs.to_string(),
            ),
            (
                KEY_AUDIO_PEAK_THRESHOLD,
                cfg.audio_peak_threshold.to_string(),
            ),
        ];
        for (key, value) in entries {
            conn.execute(
                "INSERT INTO settings (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )?;
        }
        Ok(())
    }

    /// Returns `(used_seconds, bonus_seconds)` for today.
    pub fn get_today_usage(&self) -> Result<(u64, u64), CoreError> {
        let today = Self::today_key();
        let conn = self.conn.lock().expect("db mutex poisoned");
        let row: Option<(i64, i64)> = conn
            .query_row(
                "SELECT used_seconds, bonus_seconds FROM daily_usage WHERE date_key = ?1",
                params![today],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(row
            .map(|(u, b)| (u.max(0) as u64, b.max(0) as u64))
            .unwrap_or((0, 0)))
    }

    pub fn add_usage_seconds(&self, seconds: u64) -> Result<(u64, u64), CoreError> {
        if seconds == 0 {
            return self.get_today_usage();
        }
        let today = Self::today_key();
        let now = Self::now_iso();
        let conn = self.conn.lock().expect("db mutex poisoned");
        conn.execute(
            "INSERT INTO daily_usage (date_key, used_seconds, bonus_seconds, updated_at)
             VALUES (?1, ?2, 0, ?3)
             ON CONFLICT(date_key) DO UPDATE SET
                used_seconds = daily_usage.used_seconds + excluded.used_seconds,
                updated_at = excluded.updated_at",
            params![today, seconds as i64, now],
        )?;
        let row: (i64, i64) = conn.query_row(
            "SELECT used_seconds, bonus_seconds FROM daily_usage WHERE date_key = ?1",
            params![today],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok((row.0.max(0) as u64, row.1.max(0) as u64))
    }

    pub fn grant_bonus_minutes(&self, minutes: u32) -> Result<(u64, u64), CoreError> {
        let bonus_secs = i64::from(minutes) * 60;
        let today = Self::today_key();
        let now = Self::now_iso();
        let conn = self.conn.lock().expect("db mutex poisoned");
        conn.execute(
            "INSERT INTO daily_usage (date_key, used_seconds, bonus_seconds, updated_at)
             VALUES (?1, 0, ?2, ?3)
             ON CONFLICT(date_key) DO UPDATE SET
                bonus_seconds = daily_usage.bonus_seconds + excluded.bonus_seconds,
                updated_at = excluded.updated_at",
            params![today, bonus_secs, now],
        )?;
        let row: (i64, i64) = conn.query_row(
            "SELECT used_seconds, bonus_seconds FROM daily_usage WHERE date_key = ?1",
            params![today],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok((row.0.max(0) as u64, row.1.max(0) as u64))
    }

    pub fn list_app_rules(&self) -> Result<Vec<AppRule>, CoreError> {
        let today = Self::today_key();
        let conn = self.conn.lock().expect("db mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, display_name, executable_path, sha256, original_filename, product_name,
                    daily_limit_minutes, used_seconds_today, usage_date_key, blocked
             FROM app_rules
             ORDER BY display_name COLLATE NOCASE ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let usage_date: String = row.get(8)?;
            let used_raw: i64 = row.get(7)?;
            let used = if usage_date == today {
                used_raw.max(0) as u64
            } else {
                0
            };
            let blocked_int: i64 = row.get(9)?;
            let limit_opt: Option<i64> = row.get(6)?;
            Ok(AppRule {
                id: row.get(0)?,
                display_name: row.get(1)?,
                executable_path: row.get(2)?,
                sha256: row.get(3)?,
                original_filename: row.get(4)?,
                product_name: row.get(5)?,
                daily_limit_minutes: limit_opt.map(|v| v.max(0) as u32),
                used_seconds_today: used,
                blocked: blocked_int != 0,
            })
        })?;

        let mut list = Vec::new();
        for item in rows {
            list.push(item?);
        }
        Ok(list)
    }

    pub fn upsert_app_rule(&self, rule: &NewAppRule) -> Result<AppRule, CoreError> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let limit_i64 = rule.daily_limit_minutes.map(i64::from);
        let blocked_i64 = if rule.blocked { 1_i64 } else { 0_i64 };

        let id = if let Some(existing_id) = rule.id {
            let changed = conn.execute(
                "UPDATE app_rules
                 SET display_name = ?1, executable_path = ?2, sha256 = ?3,
                     original_filename = ?4, product_name = ?5,
                     daily_limit_minutes = ?6, blocked = ?7
                 WHERE id = ?8",
                params![
                    rule.display_name,
                    rule.executable_path,
                    rule.sha256,
                    rule.original_filename,
                    rule.product_name,
                    limit_i64,
                    blocked_i64,
                    existing_id
                ],
            )?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!("AppRule {existing_id}")));
            }
            existing_id
        } else {
            conn.execute(
                "INSERT INTO app_rules
                 (display_name, executable_path, sha256, original_filename, product_name,
                  daily_limit_minutes, used_seconds_today, usage_date_key, blocked)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, ?8)",
                params![
                    rule.display_name,
                    rule.executable_path,
                    rule.sha256,
                    rule.original_filename,
                    rule.product_name,
                    limit_i64,
                    Self::today_key(),
                    blocked_i64
                ],
            )?;
            conn.last_insert_rowid()
        };

        drop(conn);
        self.list_app_rules()?
            .into_iter()
            .find(|r| r.id == id)
            .ok_or_else(|| CoreError::NotFound(format!("AppRule {id}")))
    }

    pub fn delete_app_rule(&self, id: i64) -> Result<(), CoreError> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let deleted = conn.execute("DELETE FROM app_rules WHERE id = ?1", params![id])?;
        if deleted == 0 {
            return Err(CoreError::NotFound(format!("AppRule {id}")));
        }
        Ok(())
    }

    pub fn increment_app_usage(&self, rule_id: i64, seconds: u64) -> Result<(), CoreError> {
        if seconds == 0 {
            return Ok(());
        }
        let today = Self::today_key();
        let conn = self.conn.lock().expect("db mutex poisoned");
        conn.execute(
            "UPDATE app_rules
             SET used_seconds_today = CASE
                    WHEN usage_date_key = ?1 THEN used_seconds_today + ?2
                    ELSE ?2
                 END,
                 usage_date_key = ?1
             WHERE id = ?3",
            params![today, seconds as i64, rule_id],
        )?;
        Ok(())
    }

    pub fn list_domain_rules(&self) -> Result<Vec<DomainRule>, CoreError> {
        let today = Self::today_key();
        let conn = self.conn.lock().expect("db mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, domain, daily_limit_minutes, used_seconds_today, usage_date_key, blocked
             FROM domain_rules
             ORDER BY domain COLLATE NOCASE ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let usage_date: String = row.get(4)?;
            let used_raw: i64 = row.get(3)?;
            let used = if usage_date == today {
                used_raw.max(0) as u64
            } else {
                0
            };
            let blocked_int: i64 = row.get(5)?;
            let limit_opt: Option<i64> = row.get(2)?;
            Ok(DomainRule {
                id: row.get(0)?,
                domain: row.get(1)?,
                daily_limit_minutes: limit_opt.map(|v| v.max(0) as u32),
                used_seconds_today: used,
                blocked: blocked_int != 0,
            })
        })?;

        let mut list = Vec::new();
        for item in rows {
            list.push(item?);
        }
        Ok(list)
    }

    pub fn upsert_domain_rule(&self, rule: &NewDomainRule) -> Result<DomainRule, CoreError> {
        let normalized_domain = rule.domain.trim().to_ascii_lowercase();
        let conn = self.conn.lock().expect("db mutex poisoned");
        let limit_i64 = rule.daily_limit_minutes.map(i64::from);
        let blocked_i64 = if rule.blocked { 1_i64 } else { 0_i64 };

        let id = if let Some(existing_id) = rule.id {
            let changed = conn.execute(
                "UPDATE domain_rules
                 SET domain = ?1, daily_limit_minutes = ?2, blocked = ?3
                 WHERE id = ?4",
                params![normalized_domain, limit_i64, blocked_i64, existing_id],
            )?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!("DomainRule {existing_id}")));
            }
            existing_id
        } else {
            conn.execute(
                "INSERT INTO domain_rules (domain, daily_limit_minutes, used_seconds_today, usage_date_key, blocked)
                 VALUES (?1, ?2, 0, ?3, ?4)
                 ON CONFLICT(domain) DO UPDATE SET
                    daily_limit_minutes = excluded.daily_limit_minutes,
                    blocked = excluded.blocked",
                params![normalized_domain, limit_i64, Self::today_key(), blocked_i64],
            )?;
            conn.query_row(
                "SELECT id FROM domain_rules WHERE domain = ?1",
                params![normalized_domain],
                |r| r.get(0),
            )?
        };

        drop(conn);
        self.list_domain_rules()?
            .into_iter()
            .find(|r| r.id == id)
            .ok_or_else(|| CoreError::NotFound(format!("DomainRule {id}")))
    }

    pub fn delete_domain_rule(&self, id: i64) -> Result<(), CoreError> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let deleted = conn.execute("DELETE FROM domain_rules WHERE id = ?1", params![id])?;
        if deleted == 0 {
            return Err(CoreError::NotFound(format!("DomainRule {id}")));
        }
        Ok(())
    }

    pub fn list_time_requests(&self) -> Result<Vec<TimeRequest>, CoreError> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, requested_minutes, reason, target_app, status, created_at, resolved_at
             FROM time_requests
             ORDER BY id DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            let status_str: String = row.get(4)?;
            Ok(TimeRequest {
                id: row.get(0)?,
                requested_minutes: row.get::<_, i64>(1)?.max(0) as u32,
                reason: row.get(2)?,
                target_app: row.get(3)?,
                status: TimeRequestStatus::from_db(&status_str),
                created_at: row.get(5)?,
                resolved_at: row.get(6)?,
            })
        })?;
        let mut list = Vec::new();
        for item in rows {
            list.push(item?);
        }
        Ok(list)
    }

    pub fn create_time_request(
        &self,
        requested_minutes: u32,
        reason: &str,
        target_app: Option<&str>,
    ) -> Result<TimeRequest, CoreError> {
        let now = Self::now_iso();
        let conn = self.conn.lock().expect("db mutex poisoned");
        conn.execute(
            "INSERT INTO time_requests (requested_minutes, reason, target_app, status, created_at)
             VALUES (?1, ?2, ?3, 'pending', ?4)",
            params![i64::from(requested_minutes), reason, target_app, now],
        )?;
        let id = conn.last_insert_rowid();
        drop(conn);
        self.list_time_requests()?
            .into_iter()
            .find(|r| r.id == id)
            .ok_or_else(|| CoreError::NotFound(format!("TimeRequest {id}")))
    }

    pub fn resolve_time_request(&self, id: i64, approve: bool) -> Result<TimeRequest, CoreError> {
        let now = Self::now_iso();
        let new_status = if approve {
            TimeRequestStatus::Approved
        } else {
            TimeRequestStatus::Denied
        };

        let requested_minutes: u32 = {
            let conn = self.conn.lock().expect("db mutex poisoned");
            let current: Option<(i64, String)> = conn
                .query_row(
                    "SELECT requested_minutes, status FROM time_requests WHERE id = ?1",
                    params![id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;

            let (mins, status_str) =
                current.ok_or_else(|| CoreError::NotFound(format!("TimeRequest {id}")))?;
            if status_str == "pending" {
                conn.execute(
                    "UPDATE time_requests SET status = ?1, resolved_at = ?2 WHERE id = ?3",
                    params![new_status.as_str(), now, id],
                )?;
                mins.max(0) as u32
            } else {
                0
            }
        };

        if approve && requested_minutes > 0 {
            self.grant_bonus_minutes(requested_minutes)?;
        }

        self.list_time_requests()?
            .into_iter()
            .find(|r| r.id == id)
            .ok_or_else(|| CoreError::NotFound(format!("TimeRequest {id}")))
    }

    pub fn append_audit_log(&self, event_type: &str, details: &str) -> Result<(), CoreError> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        conn.execute(
            "INSERT INTO audit_log (event_type, details, created_at) VALUES (?1, ?2, ?3)",
            params![event_type, details, Self::now_iso()],
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_seen_app_usage(
        &self,
        executable_path: &str,
        process_name: &str,
        display_name: &str,
        sha256: Option<&str>,
        original_filename: Option<&str>,
        product_name: Option<&str>,
        seconds: u64,
    ) -> Result<(), CoreError> {
        if executable_path.trim().is_empty() {
            return Ok(());
        }
        let today = Self::today_key();
        let normalized_path = executable_path.trim().to_string();
        let conn = self.conn.lock().expect("db mutex poisoned");
        conn.execute(
            "INSERT INTO seen_apps (
                executable_path, process_name, display_name, sha256,
                original_filename, product_name, used_seconds_today, usage_date_key
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(executable_path) DO UPDATE SET
                process_name = excluded.process_name,
                display_name = excluded.display_name,
                sha256 = COALESCE(excluded.sha256, seen_apps.sha256),
                original_filename = COALESCE(excluded.original_filename, seen_apps.original_filename),
                product_name = COALESCE(excluded.product_name, seen_apps.product_name),
                used_seconds_today = CASE
                    WHEN seen_apps.usage_date_key = excluded.usage_date_key
                        THEN seen_apps.used_seconds_today + excluded.used_seconds_today
                    ELSE excluded.used_seconds_today
                END,
                usage_date_key = excluded.usage_date_key",
            params![
                normalized_path,
                process_name,
                display_name,
                sha256,
                original_filename,
                product_name,
                seconds as i64,
                today
            ],
        )?;
        Ok(())
    }

    pub fn list_seen_apps(&self) -> Result<Vec<SeenApp>, CoreError> {
        let today = Self::today_key();
        let conn = self.conn.lock().expect("db mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT executable_path, process_name, display_name, sha256,
                    original_filename, product_name, used_seconds_today, usage_date_key
             FROM seen_apps
             ORDER BY CASE WHEN usage_date_key = ?1 THEN used_seconds_today ELSE 0 END DESC,
                      display_name COLLATE NOCASE ASC
             LIMIT 100",
        )?;
        let rows = stmt.query_map(params![today], |row| {
            let usage_date: String = row.get(7)?;
            let used_raw: i64 = row.get(6)?;
            let used = if usage_date == today {
                used_raw.max(0) as u64
            } else {
                0
            };
            Ok(SeenApp {
                executable_path: row.get(0)?,
                process_name: row.get(1)?,
                display_name: row.get(2)?,
                sha256: row.get(3)?,
                original_filename: row.get(4)?,
                product_name: row.get(5)?,
                used_seconds_today: used,
            })
        })?;
        let mut list = Vec::new();
        for item in rows {
            list.push(item?);
        }
        Ok(list)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::verify_pin_hash;
    use crate::DEFAULT_PIN;

    #[test]
    fn seeds_default_pin_and_limits() {
        let db = Database::open_in_memory().expect("open memory db");
        let hash = db.get_pin_hash().expect("get pin hash");
        assert!(verify_pin_hash(DEFAULT_PIN, &hash).expect("verify default pin"));

        let cfg = db.get_daily_limit_config().expect("daily limit cfg");
        assert_eq!(cfg.daily_limit_minutes, 120);
        assert_eq!(cfg.idle_threshold_secs, 60);
    }

    #[test]
    fn tracks_usage_and_bonus_time() {
        let db = Database::open_in_memory().expect("db");
        let (u, b) = db.add_usage_seconds(45).expect("add usage");
        assert_eq!(u, 45);
        assert_eq!(b, 0);

        let (u2, b2) = db.grant_bonus_minutes(15).expect("grant bonus");
        assert_eq!(u2, 45);
        assert_eq!(b2, 900);
    }

    #[test]
    fn app_and_domain_rules_crud() {
        let db = Database::open_in_memory().expect("db");
        let app = db
            .upsert_app_rule(&NewAppRule {
                id: None,
                display_name: "Minecraft".to_string(),
                executable_path: r"C:\Games\Minecraft.exe".to_string(),
                sha256: Some("abc123".to_string()),
                original_filename: Some("Minecraft.exe".to_string()),
                product_name: Some("Minecraft Launcher".to_string()),
                daily_limit_minutes: Some(60),
                blocked: false,
            })
            .expect("insert app");
        db.increment_app_usage(app.id, 30).expect("inc app");
        let apps = db.list_app_rules().expect("list apps");
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].used_seconds_today, 30);

        let dom = db
            .upsert_domain_rule(&NewDomainRule {
                id: None,
                domain: "Example.COM".to_string(),
                daily_limit_minutes: None,
                blocked: true,
            })
            .expect("insert domain");
        assert_eq!(dom.domain, "example.com");
        assert!(dom.blocked);

        db.delete_app_rule(app.id).expect("delete app");
        db.delete_domain_rule(dom.id).expect("delete domain");
        assert!(db.list_app_rules().expect("empty apps").is_empty());
        assert!(db.list_domain_rules().expect("empty domains").is_empty());
    }

    #[test]
    fn approving_time_request_grants_bonus() {
        let db = Database::open_in_memory().expect("db");
        let req = db
            .create_time_request(20, "Finish homework", Some("Code.exe"))
            .expect("create request");
        assert_eq!(req.status, TimeRequestStatus::Pending);

        let resolved = db.resolve_time_request(req.id, true).expect("approve");
        assert_eq!(resolved.status, TimeRequestStatus::Approved);
        let (_, bonus_secs) = db.get_today_usage().expect("usage");
        assert_eq!(bonus_secs, 20 * 60);
    }

    #[test]
    fn tracks_seen_apps_usage() {
        let db = Database::open_in_memory().expect("db");
        db.record_seen_app_usage(
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "chrome.exe",
            "Google Chrome",
            Some("abc"),
            Some("chrome.exe"),
            Some("Google Chrome"),
            15,
        )
        .expect("record 1");
        db.record_seen_app_usage(
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "chrome.exe",
            "Google Chrome",
            None,
            None,
            None,
            10,
        )
        .expect("record 2");

        let seen = db.list_seen_apps().expect("list seen");
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].used_seconds_today, 25);
        assert_eq!(seen[0].display_name, "Google Chrome");
    }

    #[test]
    fn persists_daily_usage_across_reopen() {
        let dir = std::env::temp_dir().join(format!("shardlock_test_{}", std::process::id()));
        let db_path = dir.join("shardlock.db");
        let _ = std::fs::remove_dir_all(&dir);

        {
            let db = Database::open(&db_path).expect("open 1");
            db.add_usage_seconds(95).expect("add usage");
            db.grant_bonus_minutes(10).expect("bonus");
            db.record_seen_app_usage(
                r"C:\Apps\Discord.exe",
                "Discord.exe",
                "Discord",
                None,
                None,
                None,
                95,
            )
            .expect("seen");
            db.checkpoint();
        }

        {
            let db2 = Database::open(&db_path).expect("open 2");
            let cfg = db2.get_daily_limit_config().expect("cfg");
            assert!(cfg.bedtime_start.is_none());
            assert!(cfg.bedtime_end.is_none());

            let (used, bonus) = db2.get_today_usage().expect("usage 2");
            assert_eq!(used, 95);
            assert_eq!(bonus, 600);

            let seen = db2.list_seen_apps().expect("seen 2");
            assert_eq!(seen.len(), 1);
            assert_eq!(seen[0].used_seconds_today, 95);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn update_mode_persists() {
        let db = Database::open_in_memory().expect("db");
        assert_eq!(db.get_update_mode().expect("default"), UpdateMode::Ask);
        db.set_update_mode(UpdateMode::Auto).expect("set auto");
        assert_eq!(db.get_update_mode().expect("read auto"), UpdateMode::Auto);
        db.set_update_mode(UpdateMode::Ask).expect("set ask");
        assert_eq!(db.get_update_mode().expect("read ask"), UpdateMode::Ask);
    }
}
