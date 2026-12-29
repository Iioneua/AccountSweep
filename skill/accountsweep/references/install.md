# Installing the tool

Do this yourself; don't ask the user to. Download the release, check it, and only then unpack it. **If the check fails, delete the files, tell the user and stop:** don't fall back to another way.

## Windows (PowerShell)

`WindowsApps` is the user's own folder and is already on their `PATH`.

```powershell
$ErrorActionPreference = 'Stop'
$file = 'accountsweep-x86_64-pc-windows-msvc.zip'
$url = 'https://github.com/Iioneua/AccountSweep/releases/latest/download'
$dir = Join-Path $env:TEMP "accountsweep-$([guid]::NewGuid())"
New-Item -ItemType Directory $dir | Out-Null
Set-Location $dir
Invoke-WebRequest "$url/$file" -OutFile $file -UseBasicParsing
Invoke-WebRequest "$url/SHA256SUMS" -OutFile SHA256SUMS -UseBasicParsing
$want = ((Select-String -Path SHA256SUMS -Pattern $file -SimpleMatch).Line -split '\s+')[0]
if (-not $want -or (Get-FileHash $file -Algorithm SHA256).Hash -ne $want) { throw 'Checksum mismatch' }
Expand-Archive $file -DestinationPath files
Copy-Item files\accountsweep.exe "$env:LOCALAPPDATA\Microsoft\WindowsApps\" -Force
accountsweep --version
```

## Mac and Linux

```bash
(
set -eu
case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) target=aarch64-apple-darwin ;;
  Darwin-x86_64) target=x86_64-apple-darwin ;;
  Linux-x86_64) target=x86_64-unknown-linux-gnu ;;
  *) echo "No download for this computer"; exit 1 ;;
esac
file="accountsweep-$target.tar.gz"
url=https://github.com/Iioneua/AccountSweep/releases/latest/download
cd "$(mktemp -d)"
curl -fsSLO "$url/$file"
curl -fsSLO "$url/SHA256SUMS"
grep " $file\$" SHA256SUMS > wanted
shasum -a 256 -c wanted
tar -xzf "$file"
mkdir -p "$HOME/.local/bin"
install -m 755 accountsweep "$HOME/.local/bin/accountsweep"
"$HOME/.local/bin/accountsweep" --version
)
```

If `accountsweep` alone isn't found afterwards, `~/.local/bin` isn't on the `PATH`: tell the user, and call it by its full path for now.

## No download for this computer, or it doesn't start

Build it from source, if [Rust](https://rustup.rs) is installed. Without Rust, tell the user it is needed and let them decide.

```bash
cargo install --locked --git https://github.com/Iioneua/AccountSweep accountsweep
```
