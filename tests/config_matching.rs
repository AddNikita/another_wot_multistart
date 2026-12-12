//! Image-name matching rules from `config::match_game`.

use std::ffi::OsStr;

use another_wot_multistart::config::match_game;

#[test]
fn world_of_tanks_matches_regardless_of_case() {
    let game = match_game(OsStr::new("worldoftanks.EXE")).expect("WorldOfTanks.exe must match");
    assert_eq!(game.process_name, "WorldOfTanks.exe");
    assert!(game.mutant_patterns.contains(&"wgc_game_mtx"));
}

#[test]
fn tanki_matches_exact_name() {
    let game = match_game(OsStr::new("Tanki.exe")).expect("Tanki.exe must match");
    assert_eq!(game.process_name, "Tanki.exe");
    assert!(game.mutant_patterns.contains(&"lgc_game_mtx"));
}

#[test]
fn each_game_also_tracks_its_running_games_mutex() {
    let world_of_tanks = match_game(OsStr::new("WorldOfTanks.exe")).expect("configured");
    let tanki = match_game(OsStr::new("Tanki.exe")).expect("configured");

    assert!(
        world_of_tanks
            .mutant_patterns
            .contains(&"wgc_running_games_mtx")
    );
    assert!(tanki.mutant_patterns.contains(&"lgc_running_games_mtx"));
}

#[test]
fn engine_launcher_is_not_tracked() {
    // World of Tanks: HEAT is guarded by an anti-cheat that blocks a second instance on its
    // own, so closing its mutex would change nothing. Tracking it would only cost a
    // handle-table snapshot on every retry.
    assert!(match_game(OsStr::new("engine_launcher.exe")).is_none());
    assert!(match_game(OsStr::new(r"C:\Games\HEAT\engine_launcher.exe")).is_none());
    assert!(match_game(OsStr::new("Engine_Launcher.EXE")).is_none());
}

#[test]
fn patterns_do_not_leak_between_clients() {
    // `wgc_*` belongs to World of Tanks, `lgc_*` to Tanki; a mixed list would close the
    // wrong client's lock if both were ever running.
    let world_of_tanks = match_game(OsStr::new("WorldOfTanks.exe")).expect("configured");
    let tanki = match_game(OsStr::new("Tanki.exe")).expect("configured");

    for pattern in world_of_tanks.mutant_patterns {
        assert!(pattern.starts_with("wgc_"), "unexpected pattern {pattern}");
    }
    for pattern in tanki.mutant_patterns {
        assert!(pattern.starts_with("lgc_"), "unexpected pattern {pattern}");
    }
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
fn every_configured_game_has_patterns_and_a_delay() {
    let world_of_tanks = match_game(OsStr::new("WorldOfTanks.exe")).expect("configured");
    let tanki = match_game(OsStr::new("Tanki.exe")).expect("configured");

    assert!(!world_of_tanks.mutant_patterns.is_empty());
    assert!(!tanki.mutant_patterns.is_empty());
    assert!(!world_of_tanks.mutant_patterns.contains(&"lgc_game_mtx"));
    assert_eq!(world_of_tanks.delay, tanki.delay);
    assert!(!world_of_tanks.delay.is_zero());
}
