# HWID Spoofer

Windows hardware-ID spoofer. Kernel storage filter plus a registry / EDID /
USB rotation pass, wrapped in a custom GDI+ shell. MIT.

## The tradeoff you hit first

The driver is **test-signed**. That is incompatible with Valorant: Vanguard
requires Secure Boot, and `testsigning on` takes the boot out of compliance.
Pick one:

| Path | Secure Boot | Vanguard |
|---|---|---|
| Registry + EDID + USB only | on | works, weak coverage |
| KM driver (test-signed) | off | blocked |
| BYOVD | on | works, needs a vulnerable driver |
| Thin hypervisor | on | works, needs VT-x and no VBS |

## Build

    build.bat
    Driver\build-driver.bat
    bcdedit /set testsigning on     :: reboot once

## Use

    Spoofer.exe            :: GUI
    Spoofer.exe /auto      :: silent panic pass, log to %ProgramData%\appstorflt

Back up before the first pass. The volume-serial write touches the boot
sector of every fixed drive except the system volume.

## Layout

`Driver/` upper storage filter and SMBIOS patch · `*.cpp` UI and subsystems ·
`tester.exe` surface probe

MIT. No warranty. A bugcheck is one bad hook away.
