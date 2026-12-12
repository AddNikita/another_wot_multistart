//! Tracking rules for the supported game clients.

use std::ffi::OsStr;
use std::time::Duration;

/// One tracked game client.
pub struct GameConfig {
    pub process_name: &'static str,
    /// Every object name fragment that guards this client's single-instance lock.
    ///
    /// The client uses more than one: the game mutex and a separate "running games" mutex.
    /// All of them are checked in a single handle-table pass, because the snapshot is the
    /// expensive part and matching a second fragment against an already-read name is free.
    pub mutant_patterns: &'static [&'static str],
    pub delay: Duration,
}

/// Game clients the monitor knows about.
pub const GAMES: &[GameConfig] = &[
    GameConfig {
        process_name: "WorldOfTanks.exe",
        mutant_patterns: &["wgc_game_mtx", "wgc_running_games_mtx"],
        delay: Duration::from_millis(1500),
    },
    GameConfig {
        process_name: "Tanki.exe",
        mutant_patterns: &["lgc_game_mtx", "lgc_running_games_mtx"],
        delay: Duration::from_millis(1500),
    },
    // The launcher takes the same `wgc_*` lock as the client it starts, so it is listed with
    // the same fragments. Both processes are tracked independently: whichever one is running
    // gets its own task and its own handle-table pass.
    GameConfig {
        process_name: "engine_launcher.exe",
        mutant_patterns: &["wgc_game_mtx", "wgc_running_games_mtx"],
        delay: Duration::from_millis(1500),
    },
];

/// Poll interval used while at least one target instance is being tracked.
pub const POLL_INTERVAL_ACTIVE: Duration = Duration::from_millis(250);

/// Fallback poll interval used when no target is tracked.
///
/// A full Toolhelp snapshot costs ~0.8 ms under Wine, so the slower idle tick is a courtesy
/// towards the machine rather than a measurement-driven limit.
pub const POLL_INTERVAL_IDLE: Duration = Duration::from_millis(1000);

/// Matches an executable image name against [`GAMES`].
///
/// Only the last path component is compared, and comparison is ASCII case-insensitive:
/// `PROCESSENTRY32W::szExeFile` carries a bare file name, but callers and tests may pass a
/// full path.
pub fn match_game(image: &OsStr) -> Option<&'static GameConfig> {
    let name = last_component(image);
    GAMES
        .iter()
        .find(|game| name.eq_ignore_ascii_case(game.process_name))
}

/// Returns the file-name part of `image`, treating both `\` and `/` as separators.
///
/// Both separators are honoured on every platform: a Windows path can reach code that is
/// compiled and tested on the Linux host, where `Path::file_name` only knows `/`.
fn last_component(image: &OsStr) -> &str {
    let text = image.to_str().unwrap_or_default();
    text.rsplit(['\\', '/'])
        .find(|part| !part.is_empty())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_game_has_positive_delay() {
        for game in GAMES {
            assert!(
                !game.delay.is_zero(),
                "{} has zero delay",
                game.process_name
            );
            assert!(!game.mutant_patterns.is_empty());
            for pattern in game.mutant_patterns {
                assert!(
                    !pattern.is_empty(),
                    "{} has an empty pattern",
                    game.process_name
                );
            }
        }
    }

    #[test]
    fn idle_interval_is_slower_than_active() {
        assert!(POLL_INTERVAL_IDLE > POLL_INTERVAL_ACTIVE);
    }

    #[test]
    fn empty_or_directory_only_name_matches_nothing() {
        assert!(match_game(OsStr::new("")).is_none());
        assert!(match_game(OsStr::new(r"C:\Games\")).is_none());
    }

    #[test]
    fn last_component_keeps_the_file_name() {
        assert_eq!(
            last_component(OsStr::new(r"C:\Games\Tanki.exe")),
            "Tanki.exe"
        );
        assert_eq!(
            last_component(OsStr::new("/opt/games/Tanki.exe")),
            "Tanki.exe"
        );
        assert_eq!(last_component(OsStr::new("Tanki.exe")), "Tanki.exe");
    }
}
