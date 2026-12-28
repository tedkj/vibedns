# VibeDNS

Ask several DNS servers about a name, side by side with what Windows itself answers.

Type a name, pick a record type and press Query. Every resolver gets a column: Windows first
(through the same DNS client your apps use, so the hosts file, NRPT rules and Windows' own DoH
count), then each network adapter's DNS servers, then Cloudflare, Google and Quad9, and any
servers you add yourself, over UDP, TCP, DNS over TLS or DNS over HTTPS. When the answers differ,
the column says so and, when it can be known, why: a hosts file line, an NRPT rule, a search
suffix. Trace walks the delegation from the root servers down, like `dig +trace`. Think of it as
dig for Windows, with a window.

It is written in Rust with a native Slint interface, no browser engine inside, and needs no admin
rights.

## What it doesn't do

It doesn't change your DNS settings, edit records, run a DNS server or validate DNSSEC itself
(the AD flag is shown as the resolver's own claim). The one thing it changes on the PC is the
Windows DNS cache, and only when you press Flush.

## What it connects to

Only the DNS servers in its columns (yours, and Cloudflare, Google and Quad9 unless you turn them
off), the servers a trace goes through, and getvibeware.com when you press About's "Check this
install". It has no updater and sends nothing else of its own. For DNS over TLS and DNS over
HTTPS, Windows checks the server's certificate, and that check may ask the certificate's issuer
whether it was revoked.

"Check this install" does not ask whether the signing certificate was revoked, since that would
need the network. It compares each file with the signed release list instead. An old copy of that
list can hide that a newer version exists. It cannot make a changed file pass.

## What it keeps

Settings in `%APPDATA%\com.tedkj.vibedns`, and the last 50 lookups in `history.json` in
`%LOCALAPPDATA%\com.tedkj.vibedns`. Run from a USB stick (or with a file named `portable` next to
the exe) it keeps them in `VibeDNS-data` beside the exe instead, and writes nothing to the PC's
profile or registry. A copy on the drive that holds Windows or your AppData folder is never taken
for a stick: only a file named `portable` makes it portable. Windows itself still records that a program ran (Prefetch, recent-programs
lists), and a cache flush you ask for empties Windows' DNS cache as it does installed. On a stick
that can't be written, the saved settings are read and changes last until VibeDNS closes. The same
goes when `VibeDNS-data`, or `config` or `local` in it, is a link: the window still reads the
settings and history saved there but writes nothing through the link, and the command line does not
use that folder at all.

Uninstalling removes the app's files, its Start menu shortcut and its entry in Installed apps. It
leaves both folders, history included, so a reinstall finds them where they were. A `VibeDNS-data`
folder beside the exe stays too, and the uninstaller says where it is. Delete the folders if you
want them gone.

## From a script or an AI agent

`VibeDNS-cli.exe`, installed beside `VibeDNS.exe` (by default in
`%LOCALAPPDATA%\Programs\VibeDNS`), is VibeDNS for scripts and AI agents: a console program that
answers with one JSON document on stdout (exit code 0 done, 1 not done, 2 wrong command line), so
`$x = & VibeDNS-cli.exe query example.com` in PowerShell waits for it and captures the answer.
`VibeDNS-cli.exe help` describes every command, option, field and error code, and names every
host each command contacts, so an agent that has never seen VibeDNS can use it from that alone.
Every answer says whether the command line ran `elevated` (it never elevates itself, and needs no
admin rights for anything). `--out <file.json>` also writes the document to a file, on every
outcome but a wrong command line; it is refused before any work when its name does not end in
`.json`, when its folder does not exist, when it would land in VibeDNS's own data folders (or,
elevated, in Windows, Program Files or a Startup folder), or when a file is already there (unless
`--overwrite`). A refusal carries a word in `error.state`, never advice.

| Command | What it does |
|---|---|
| `help` | Every command, option, default, example and result field |
| `version` | The app, its version, the contract version (2) and `elevated` |
| `query <name> [--type A] [--cd] [--resolver <id>]... [--server <spec>]... [--post] [--family auto\|4\|6] [--flush] [--dig] [--private]` | The window's Query: every resolver side by side with Windows, compared (who agrees with the most common answer, who differs, why Windows differs, port 53 interception); `--flush` flushes Windows' DNS cache first, `--dig` adds dig's text per column |
| `trace <name> [--type A] [--follow]` | Trace from the root, as `dig +trace`, at most 120 s (then `partial` with what it found); `--follow` traces a CNAME's target too |
| `resolvers [--private]` | What the window would ask now and every resolver it could: Windows, the adapters' DNS servers, the 24 presets, your saved servers |
| `resolvers add <spec> [--post]`, `resolvers remove custom/<n>` | The window's Add resolver and its remove button: a server saved in the window's settings (switched on when the 8 columns have room) or taken out; a damaged settings file is never written over |
| `history [--limit 50] [--private]` | The window's last lookups, read only: each name as asked on the wire, never the text that was typed |

Without `--resolver` and `--server`, `query` asks the window's own set. `--resolver` takes the
window's ids (`windows`, `adapters`, `adapter/<address>`, `cloudflare`, `google` or `quad9` with
`/udp`, `/tcp`, `/dot` or `/doh` and `/4` or `/6`, `custom/<n>`); `--server` asks a server for that
one query (`udp://`, `tcp://`, `tls://name@host`, `https://host/path`, `--post` for DoH by POST),
on any port and by address or host name (Windows resolves a name, as for a saved server), never a
multicast or broadcast address: it makes this PC send DNS packets to the server given, as the
window's own servers do. Record data is whatever the zone's owner wrote:
it comes in dig's escaped form (control, bidirectional and invisible characters as `\DDD`), at most
4 096 characters a record and 500 records a list, and `summary` never quotes it. The account part
of a saved server's name, a DoH URL's host too (`abc123.dns.nextdns.io` shows as
`*.dns.nextdns.io`), a saved DoH URL's path and the history's labels are withheld unless you add
`--private`.

A real run, trimmed where it says `...`:

```text
> VibeDNS-cli.exe query example.com
{
  "app": "vibedns",
  "version": "0.8.0",
  "contract": 2,
  "elevated": false,
  "command": "query",
  "ok": true,
  "result": {
    "summary": "example.com A · 7 resolvers · 6 agree · Wi-Fi 192.168.1.1 differs",
    "question": {
      "name": "example.com.",
      "type": "A",
      ...
    },
    "resolvers_from": "default",
    "settings_file": "missing",
    "flushed": null,
    "columns": [
      {
        "id": "windows",
        "kind": "windows",
        "label": "Windows",
        "server": null,
        "status": "answered",
        "error": null,
        "rcode": "NOERROR",
        "flags": null,
        "rtt_ms": 23.33,
        ...
        "records": [
          {
            "name": "example.com.",
            "ttl": 31,
            "type": "A",
            "data": "104.20.23.154",
            "truncated": false,
            "undecoded": false,
            "differs": false
          },
          ...
        ],
        "verdict": "agrees",
        ...
      },
      ...
    ],
    "left_out": 0,
    "majority": "adapter/1.1.1.1",
    "agree": 6,
    "answered": 7,
    "windows_reason": null,
    "withheld": [
      "saved_server_accounts",
      "saved_doh_paths",
      "windows_doh_paths"
    ]
  }
}
```

It never opens a window or a dialog, never asks for administrator rights, never adds its lookups
to the window's history and never checks for updates. It changes the window's settings in one way
only: `resolvers add` and `resolvers remove` save and remove a server, as the window's own buttons
do. Its other changes on the PC are `query --flush`, Windows' DNS cache, as `ipconfig /flushdns`
does, and a file you ask for with `--out`. `VibeDNS.exe` itself is unchanged
(`VibeDNS.exe <name> [type]` included).

## Download

Get the installer from [Releases](https://github.com/tedkj/vibedns/releases) or
[getvibeware.com](https://getvibeware.com). It installs for your user only, without admin rights.
The installer, VibeDNS.exe, VibeDNS-cli.exe and the uninstaller are code signed by "Open Source
Developer Ted Kenneth Johansen" (right-click, Properties, Digital Signatures). You can also compare the installer's
SHA-256 with the one on the release page:

```powershell
Get-FileHash .\VibeDNS_0.8.0_x64-setup.exe
```

Builds are not reproducible yet. The hash and the signature show that your download is the
published file. They do not show that it was built from this source.

There is a portable copy too, `VibeDNS_<version>_x64-portable.zip`, on the same release page: the
same two signed exes with a file named `portable` beside them, and no installer. Unzip it to a folder of your own
and start `VibeDNS.exe`; it keeps what it saves in `VibeDNS-data` next to the exe. Its SHA-256 is in
`SHA256SUMS.txt` as well.

VibeDNS doesn't update itself: get a new version from Releases.

## Building from source

You need Rust 1.99.1 on Windows (the MSVC target). `rust-toolchain.toml` pins that version, so
rustup fetches it for you.

```sh
cargo build --release --locked
```

The app is then at `target\release\vibedns.exe`, its command line at
`target\release\vibedns-cli.exe`. `vendor/` holds no patched crate any more: Slint
1.19.1 has the repaint fix the old copy of `i-slint-core` carried; `vendor/README.md` says more.

The test suites are kept out of this repository. Comments in the code that name a file under
`tests/` refer to them. Mentions of SPEC or DECISIONS in comments
point to the author's own notes, which are not published. The command line's shared plumbing
(`cli_guard` and `cli_core`) is the [`vibeware-cli`](https://github.com/tedkj/vibeware-cli) library, the same for every VibeWare app. Not
every app uses every part of it.
`cargo audit` reports 0 vulnerabilities, and a handful of "unmaintained" notices for crates the
UI toolkit (Slint) pulls in.
One advisory is set aside in `.cargo/audit.toml`: RUSTSEC-2026-0724 in `zbus`, a crate for
Linux desktops that is not part of the Windows app.

### Building the installer

`installer\build.ps1` builds the app and its installer,
`target\release\bundle\VibeDNS_<version>_x64-setup.exe`, and the portable zip beside it. It needs the official NSIS 3.13:
download `nsis-3.13.zip` from SourceForge (SHA-256
`ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8`) and unpack it to
`_tools\nsis-3.13` in the folder that holds this repository (`..\_tools\nsis-3.13`). The script
checks that whole folder against a pinned hash before it runs anything from it.
`installer\notices.ps1` writes `THIRD-PARTY-NOTICES.txt` for each build (every crate the app
links, with its licence text), and the installer puts it and `LICENSE` next to the app.

## License

[AGPL-3.0](LICENSE) (AGPL-3.0-only). Use it, change it, share it. If you hand out a changed
version, or run one as a service for other people, you share your changes under the same license.
Slint is used under its GPLv3 option.

Made in Norway by Ted K. Johansen.
