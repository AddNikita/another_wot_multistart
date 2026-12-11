//! Image-name matching rules from `config::match_game`.

use std::ffi::OsStr;

use game_mutex_monitor::config::match_game;

#[test]
fn world_of_tanks_matches_regardless_of_case() {
    let game = match_game(OsStr::new("worldoftanks.EXE")).expect("WorldOfTanks.exe must match");
    assert_eq!(game.process_name, "WorldOfTanks.exe");
    assert_eq!(game.mutant_pattern, "wgc_game_mtx");
}

#[test]
fn tanki_matches_exact_name() {
    let game = match_game(OsStr::new("Tanki.exe")).expect("Tanki.exe must match");
    assert_eq!(game.process_name, "Tanki.exe");
    assert_eq!(game.mutant_pattern, "lgc_game_mtx");
}

#[test]
fn unrelated_process_does_not_match() {
    assert!(match_game(OsStr::new("notepad.exe")).is_none());
    assert!(match_game(OsStr::new("Tanki.exe.bak")).is_none());
    assert!(match_game(OsStr::new("Tanki")).is_none());
}

#[test]
fn full_windows_path_matches_by_file_name() {
    let game =
        match_game(OsStr::new(r"C:\Games\Tanki.exe")).expect("path must be matched by file name");
    assert_eq!(game.process_name, "Tanki.exe");
}

#[test]
fn full_windows_path_with_other_case_matches() {
    let game = match_game(OsStr::new(
        r"C:\Program Files\World of Tanks\WORLDOFTANKS.exe",
    ));
    assert!(game.is_some());
}

#[test]
fn posix_path_matches_by_file_name() {
    let game =
        match_game(OsStr::new("/opt/games/worldoftanks.exe")).expect("posix path must match");
    assert_eq!(game.process_name, "WorldOfTanks.exe");
}

#[test]
fn directory_only_and_empty_names_do_not_panic() {
    assert!(match_game(OsStr::new(r"C:\Games\")).is_none());
    assert!(match_game(OsStr::new("")).is_none());
    assert!(match_game(OsStr::new(r"\")).is_none());
}

#[test]
fn non_utf8_name_does_not_panic() {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;

        let invalid = OsStr::from_bytes(&[0x54, 0x61, 0xFF, 0xFE, 0x2E, 0x65, 0x78, 0x65]);
        assert!(match_game(invalid).is_none());
    }
}

#[test]
fn exactly_two_games_are_configured_with_distinct_patterns() {
    let world_of_tanks = match_game(OsStr::new("WorldOfTanks.exe")).expect("configured");
    let tanki = match_game(OsStr::new("Tanki.exe")).expect("configured");

    assert_ne!(world_of_tanks.mutant_pattern, tanki.mutant_pattern);
    assert_eq!(world_of_tanks.delay, tanki.delay);
    assert!(!world_of_tanks.delay.is_zero());
}
