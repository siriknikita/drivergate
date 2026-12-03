# Real driver test: Microsoft HdAudio.sys

First test on a genuine production driver (2026-12-03). The file is **not** in git
(Microsoft's copyright). It lives in `real-drivers/`, which is gitignored.

## The file

| | |
|---|---|
| Name | `HdAudio.sys` — "High Definition Audio Function Driver", Microsoft's standard sound driver |
| Version | 10.0.26100.9818, shipped in Windows 11 24H2 and 25H2, x64 |
| Size | 544,768 bytes |
| SHA-256 | `c0dfe236ef3ddee3b1f31f7c6824a39eb894cc4781ba4e2e22e972a601655c83` |
| Downloaded from | Microsoft's symbol server: `https://msdl.microsoft.com/download/symbols/hdaudio.sys/1FE5A50085000/hdaudio.sys` (redirects to Microsoft's Azure storage) |
| Lookup key from | Winbindex (third-party index of Windows files), used only to find the build stamp and size; its recorded SHA-256 matched the download exactly |

Signing: like most drivers that ship with Windows, it carries no embedded
signature. It is signed through Windows' catalog files, which DriverGate cannot see.
It was only parsed and decoded. Nothing was run or installed.

## What happened

| | First run | After fixes |
|---|---|---|
| Functions found | 2,315 (1,267 fake) | 853 |
| "Overlapping function" problems | 440 | 0 |
| Code decoded | 98.7% | 98.7% |
| Request table found | create, close, device control, system control, Plug and Play, unload | same |
| Classified as | kernel / WDM / function driver / **audio** | same |
| Imports not in the rulebook | 43 of 86 | 1 of 86 |
| App result | orange "This driver has powerful abilities" | green "No warning signs found", "It's a sound driver…" |

Fixes made:

1. **Split functions.** Microsoft's compiler splits one function into several entries
   in the x64 exception table, linked by chained unwind info. DriverGate now follows
   those links (`pe::resolve_chains`) and treats all pieces as one function, and it never
   creates a new function where a jump lands inside a known one. The self-built mingw
   fixtures never had chained entries, so this was invisible until now.
2. **Wording.** Looking Windows routines up at run time (`MmGetSystemRoutineAddress`) is a
   standard compatibility technique, so it is now a neutral note, not a warning.
   Direct hardware access is only flagged for drivers that are not hardware drivers.
   Results name the kind of driver ("It's a sound driver…").
3. **Rulebook.** Added the audio port-class library (PortCls), diagnostics and logging
   (WMI/WPP/ETW), and several common kernel routines.

## Second real driver: a user-supplied sample (RCFlCtrl.sys)

Supplied by the user from their Downloads folder as `e53dd75097a7afbb9bdf68713d47df01.bin`.
The file name equals its MD5, the naming used by public driver-sample collections such
as LOLDrivers, so it was treated as possibly malicious. It was **never executed,
opened, copied into the project or modified**; DriverGate only read it in place.
Its hash was not looked up online, because that would send it to a third party.

| | |
|---|---|
| SHA-256 | `04bdcd0c70fb07e1c551be3078cf0e82cf53dd4dba3752b74e5db4a715933d16` |
| Type | PE32+ native (kernel driver), x64, 107,160 bytes |
| Self-description | `RCFlCtrl.sys` ("RedCastle" in its build path), devices `\Device\RCFlCtrl` and `\Device\RCFlFilt` |
| Build | 2005-era Microsoft linker (8.0), Windows Server 2003 driver kit; claims 2019-11-28 |
| Signature | embedded signature blob present (16.5 KB), not validated |

Findings: it can terminate and open other processes, reference security tokens,
map memory into user programs, register a process-creation callback, and it contains
raw port I/O instructions. The app shows orange "This driver has powerful abilities".

It exposed a third gap, now fixed: older Microsoft-compiled drivers fill the whole
request table with one `rep stosq` instruction (27 slots, one handler), and the real
DriverEntry sits behind a security-cookie stub. DriverGate now recognises table fills
and follows start-up code up to three calls deep. It now classifies the driver as a
control-device driver, and the template flags six abilities as unexpected for that kind.
Still missing: its request codes are not recovered (hidden behind a lookup table), and
the unload routine is set in code DriverGate cannot connect to start-up.

The app and website now accept a file by its contents (Windows program format), not
only by a `.sys` name, because downloaded samples are often named `.bin` or have no extension.

## What this does and doesn't show

- It shows the parser, decoder and request-table detection work on real
  Microsoft-compiled code, and that two real-world bugs were found and fixed.
- It is **one** driver. The rule changes were made while looking at it, so it is not an
  independent test. Next: several more inbox drivers (for example `usbaudio2.sys`,
  `ndis.sys` clients, a KMDF driver) checked *without* further tuning, plus vendor drivers
  from the Microsoft Update Catalog.
