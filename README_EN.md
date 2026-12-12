# Another WOT Multistart

[Читать этот документ на русском](README.md)

A Windows utility that removes the lock preventing a second game client from
starting, for World of Tanks, World of Tanks: HEAT and Tanki Online (Мир Танков).

## What it does

When a game client starts, it creates a named synchronization object (a mutex)
and treats its mere existence as proof that "the game is already running". While
that object is alive, a second client instance refuses to start.

The utility finds the game process, locates that object inside it and closes it.
The lock is then gone and the second client starts in the usual way.

Supported clients:

`WorldOfTanks.exe`    - World of Tanks
`Tanki.exe`           - Tanki Online (Мир Танков)
`engine_launcher.exe` - World of Tanks: HEAT

While a client is running, the utility keeps re-checking it: the game may create
the object later, or re-create it after it was closed, and the lock would come
back.

The utility does not terminate game processes, does not modify game memory and
does not try to re-create the lock object. The only thing it does inside another
process is close the relevant handle.

With the utility running, you can launch several game copies directly from WGC
and LGC. The program does not affect the integrity of the client and does not
patch it.

## Requirements

- Windows x86_64, version 10 or 11.
- Normal user rights. Administrator rights are not required and UAC is not
  requested.
- A single executable file. No installation, dependencies or additional
  libraries are needed.

## Running

The utility is started without flags and runs in the background: no console
window appears and nothing is printed. This is the normal mode for everyday use.

`another_wot_multistart.exe`           - Background mode: no window, no output
`another_wot_multistart.exe --debug`   - Opens a console and prints what was found and closed
`another_wot_multistart.exe --help`    - Short usage help
`another_wot_multistart.exe --version` - Program version

A background process has no window, so it must be closed through Task Manager or
by ending the session.

The order of startup does not matter: the utility handles a client that is
already running and a client started later in the same way. Keeping it running
permanently is the most convenient option.

Example: run it with output and watch what happens.

```sh
another_wot_multistart.exe --debug
```

If a client is found and the object is closed, the console shows the lines
`mutex found` and `mutex destroyed`. More detail is available like this:

```sh
set RUST_LOG=debug
another_wot_multistart.exe --debug
```

## Autostart

The program is portable: it can be placed in any folder and needs no
installation. To make it start with the system, add a shortcut to the file in
the startup folder:

1. Press `Win+R`, type `shell:startup` and press Enter.
2. Put a shortcut to `another_wot_multistart.exe` into the folder that opens.

The shortcut refers to a specific path. If the file is moved elsewhere, the
shortcut has to be updated.

## Limitations

- Windows x64 only.
- If the game client runs under another user or with elevated rights, access to
  its process may be denied. The utility reports this in `--debug` mode and keeps
  running; it never elevates its own rights.
- Antivirus software may block operations of this kind. Such a block is treated
  as a normal access denial and is not bypassed.
- Closing an object inside the game process interferes with that game. In rare
  cases the client may behave differently. This is exactly what the utility is
  for, so the risk is accepted deliberately.

## Building from source

Rust 1.96 or newer is required.

On Windows:

```sh
cargo build --release
```

Cross-compiling for Windows x64 from Linux:

```sh
cargo build --release --target x86_64-pc-windows-gnu
```

The resulting file is `target/<target>/release/another_wot_multistart.exe`. It is
a self-contained executable: it requires no libraries other than the system ones.

## License

MIT. The text is in the [LICENSE](LICENSE) file.

The software is provided "as is", without warranty of any kind. It closes a
synchronization object inside a game process, which means interfering with
another application; use it at your own risk.
