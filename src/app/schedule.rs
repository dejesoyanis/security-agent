use chrono::{DateTime, Duration, TimeZone, Utc};
use chrono_tz::Europe::Zurich;

use super::config::ScheduleConfig;

pub fn plan_windows(
    cursor_end: Option<DateTime<Utc>>,
    run_start: DateTime<Utc>,
    schedule: &ScheduleConfig,
) -> Vec<(DateTime<Utc>, DateTime<Utc>)> {
    let fixed_end = run_start - Duration::minutes(schedule.end_offset_minutes.max(0));
    let lookback = fixed_end - Duration::days(schedule.lookback_days.max(0));
    let overlap = Duration::hours(schedule.overlap_hours.max(0));
    let max_window = Duration::hours(schedule.max_window_hours.clamp(1, 24));
    let mut start = match cursor_end {
        Some(end) => end - overlap,
        None => lookback,
    };
    if start >= fixed_end {
        return Vec::new();
    }
    let mut windows = Vec::new();
    while start < fixed_end {
        let end = std::cmp::min(start + max_window, fixed_end);
        windows.push((start, end));
        if end >= fixed_end {
            break;
        }
        let next = end - overlap;
        if next <= start {
            break;
        }
        start = next;
    }
    windows
}

pub fn run_due(
    last_started: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    schedule: &ScheduleConfig,
) -> bool {
    let Some(last) = last_started else {
        return true;
    };
    last < latest_slot(now, schedule)
}

pub fn latest_slot(now: DateTime<Utc>, schedule: &ScheduleConfig) -> DateTime<Utc> {
    let local = now.with_timezone(&Zurich);
    let hour = schedule.hour.min(23);
    let minute = schedule.minute.min(59);
    let today = local.date_naive().and_hms_opt(hour, minute, 0).unwrap();
    let today_slot = Zurich
        .from_local_datetime(&today)
        .single()
        .unwrap_or_else(|| Zurich.from_utc_datetime(&today));
    let slot = if local >= today_slot {
        today_slot
    } else {
        today_slot - Duration::days(1)
    };
    slot.with_timezone(&Utc)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schedule() -> ScheduleConfig {
        ScheduleConfig {
            timezone: "Europe/Zurich".into(),
            hour: 18,
            minute: 0,
            lookback_days: 7,
            overlap_hours: 2,
            end_offset_minutes: 10,
            max_window_hours: 24,
        }
    }

    #[test]
    fn first_run_is_seven_days_in_daily_windows() {
        let start = DateTime::parse_from_rfc3339("2026-12-10T20:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let windows = plan_windows(None, start, &schedule());
        assert!(windows.len() >= 7);
        let fixed_end = start - Duration::minutes(10);
        assert_eq!(windows.last().unwrap().1, fixed_end);
        assert!(windows.iter().all(|(a, b)| *b - *a <= Duration::hours(24)));
    }

    #[test]
    fn catch_up_overlaps_two_hours() {
        let start = DateTime::parse_from_rfc3339("2026-12-10T20:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let fixed_end = start - Duration::minutes(10);
        let cursor = fixed_end - Duration::hours(50);
        let windows = plan_windows(Some(cursor), start, &schedule());
        assert_eq!(windows.len(), 3);
        assert_eq!(windows[0].0, cursor - Duration::hours(2));
        assert_eq!(windows[0].1 - windows[0].0, Duration::hours(24));
        assert_eq!(windows[1].0, windows[0].1 - Duration::hours(2));
        assert_eq!(windows.last().unwrap().1, fixed_end);
    }

    #[test]
    fn due_after_the_zurich_slot() {
        let slot = DateTime::parse_from_rfc3339("2026-12-10T17:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let before = slot - Duration::minutes(5);
        let after = slot + Duration::minutes(5);
        let schedule = schedule();
        assert!(!run_due(Some(before), before, &schedule));
        assert!(run_due(Some(before), after, &schedule));
        assert!(!run_due(
            Some(after),
            after + Duration::minutes(30),
            &schedule
        ));
    }
}
