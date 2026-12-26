# Installing Firebreak

Both platforms need administrator/root: every read in the evidence loop —
the Security log and audit policy on Windows, the firewall's rule files,
packet counters and `/proc/<pid>/exe` on Linux — is privileged. Firebreak
refuses to run unprivileged rather than silently reporting less than the
truth, so the installers set things up to elevate at launch instead of
degrading.

## Linux

```sh
curl -fsSL https://raw.githubusercontent.com/ghostpsalm/Firebreak/main/install/install.sh | sudo sh
```

Installs to `/usr/local/bin/firebreak` and adds a desktop entry, so Firebreak
appears in the application menu and asks for authorisation (pkexec) when
launched. `--prefix DIR`, `--no-desktop` and `--uninstall` are accepted.

The Linux binary is x86_64 and needs **glibc 2.31 or newer**, so it runs on
Ubuntu 20.04+, Debian 11+, RHEL/Rocky 9+ and current Fedora. RHEL 8 (glibc
2.28) and musl distributions such as Alpine are not supported.
`scripts/release-build.sh` enforces that baseline on every release build.

### Packages (.deb, .rpm, Arch)

Each release also carries a package built from the same binary. Download it
from the [Releases](https://github.com/ghostpsalm/Firebreak/releases/latest)
page and install it with the distribution's own tool:

```sh
# Debian/Ubuntu
sudo apt install ./firebreak_<version>_amd64.deb
# Fedora/RHEL
sudo dnf install ./firebreak-<version>-1.x86_64.rpm
# Arch
sudo pacman -U firebreak-<version>-1-x86_64.pkg.tar.zst
```

The package installs `/usr/bin/firebreak` and owns its desktop entry,
launcher, polkit policy and icons, so removing the package removes all of
them; `/var/lib/firebreak` is kept. `pkexec`/`polkit` is recommended — the
desktop entry elevates through it. On Arch, install `polkit` yourself if it
is not already there.

A packaged install does not update itself: apt, dnf or pacman owns the
binary, and replacing it in place would leave the package database wrong.
`--check-update` and the Updates dialog still report a newer release and
print the command to install its package; `--update` refuses. There is no
apt or dnf repository, so a new version is a new download from the Releases
page. A copy installed by `install.sh` updates itself as before.

`install.sh` and a package are alternatives. If `install.sh` was used
before, run `sudo firebreak --uninstall-desktop` (and remove
`/usr/local/bin/firebreak`) first: pacman refuses to install over the files
that left behind. With a package installed, `--install-desktop` and
`--uninstall-desktop` leave the package's files alone.

## Windows

```powershell
irm https://raw.githubusercontent.com/ghostpsalm/Firebreak/main/install/install.ps1 | iex
```

Run it in an **elevated** PowerShell. Installs to
`%ProgramFiles%\Firebreak` and adds a Start Menu shortcut. `-Prefix`,
`-NoShortcut` and `-Uninstall` are accepted.

## What the scripts check

Firebreak's release assets are signed with minisign, and the same public key
is pinned inside the binary for self-update. Both installers verify the
signature **when a verifier is present** (`minisign` or `rsign`), and abort
on a mismatch.

When no verifier is installed they continue — over HTTPS from GitHub — but
say so plainly and print the SHA-256 to compare against the release page.
That is a weaker guarantee than the in-app updater gives, which fails closed
and never installs an unverified binary. Installing `minisign` first closes
the gap:

```sh
# Fedora
sudo dnf install minisign
# Debian/Ubuntu
sudo apt install minisign
```

## winget

`winget/` holds the manifests. They are **not** submitted automatically:
publishing to winget means opening a PR against `microsoft/winget-pkgs`, and
that is an owner's decision. Refresh them for a release first — winget
rejects a manifest whose hash does not match the published asset:

```sh
./install/winget/refresh.sh target/x86_64-pc-windows-gnu/release/firebreak.exe 0.7.79
winget validate --manifest install/winget    # on a Windows box
```
