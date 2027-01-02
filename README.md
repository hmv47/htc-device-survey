# Device Survey (read-only)

A small open-source Android app that describes an HTC phone in one text file:
model and firmware, kernel, flash layout, eMMC, power supplies, and the
versions and checksums of its boot chain. The file is for someone doing
device-compatibility research on phones they do not own. You make the report,
look through it, and send it yourself.

It works best on a phone that is **already rooted**: root lets it read the
boot-chain partitions and the kernel's debug files. Without root it still
writes a report from everything an app may read and marks the rest
`unreadable`.

It has been run against file copies and firmware images of six HTC models
and, as version 2.1, on two phones from adb: a Verizon One M8 on Android 4.4.4
(with and without root) and an EVO 3D on 4.0.3 (without root). What is new in
2.2 was tested without a phone. If a report looks wrong, that is worth telling.

## It only reads

- It **never writes to a block device, a partition or a flag**. The one file
  it writes is the report (`/sdcard/Download/device-survey-<device>-<time>.txt`,
  or the app's own folder when that is not writable).
- It **never loads a kernel module** and **never runs downloaded or generated
  code**. It is plain Java with no native library and no dependency.
- It **does not root the phone** and holds no exploit. It cannot get past any
  protection; what the phone does not let it read stays unread.
- It **uploads nothing**. It has no network permission.

Everything it does to the phone goes through
[`Source.java`](src/org/htcsurvey/Source.java), which has no method that
writes. The complete list of programs it starts:

| As | Command | For |
| --- | --- | --- |
| the app's own user | `getprop` | system properties |
| the app's own user | `ls -l PATH` | mode and owner of a file |
| root, when the phone has `su` | `id` | to see that the shell is root |
| root | `cat PATH` | a file the app may not open |
| root | `ls PATH/`, `ls -l PATH`, `ls -l PATH/` | a directory, a link |
| root | `dd if=PATH bs=N skip=N count=N` | part of a partition; there is no `of=` anywhere |
| root | four fixed lines in `Source.Su.BULK` | process table and regulator users in one go |

Each root command is followed by `2>/dev/null` and two `echo` lines that mark
where its output ends, and the shell gets one `exit` at the end. A path is
sent to the shell only when it is made of letters, digits and `_.:/@+,=-`.

## What the report holds

| Section | Content |
| --- | --- |
| `[summary]` | model, codename, MID, CID, firmware, Android, bootloader, kernel, eMMC, security state |
| `[device]`, `[props]` | build properties (`ro.*`, `init.svc.*`, a few more prefixes), SoC id |
| `[kernel]` | version, command line, a few sysctls, which of about 70 kernel symbols exist and which parameters HTC's TrustZone driver has (names only) |
| `[selinux]` | enforcing or not, policy version |
| `[processes]` | `system_server`, zygote and init with their capabilities and SELinux context; the daemons that run as root |
| `[files]` | mode, owner, size and SHA-256 of about 20 system programs (`app_process`, `run-as`, `dumpstate`, ...) |
| `[modules]` | the stock kernel modules: version string, `module_layout` checksum, size of the module structure |
| `[partitions]` | every partition with its name, start, size and what its first bytes show it to be |
| `[emmc]` | card model, maker, date, firmware revision; the controller and its driver; write-protection, erase and size fields of CSD and EXT_CSD |
| `[regulators]` | every regulator, and which ones supply the eMMC |
| `[images]` | for each boot-chain image (sbl, tz, rpm, hboot/aboot, ...): size, SHA-256, version strings, and which of a list of message strings it contains. For `boot` and `recovery`: header, SHA-256, where HTC's signature sits. For the HTC settings partition: its directory, the S-ON/S-OFF word, the lock word and whether its checksum is right; the same two words from the second copy of that record, where the phone keeps one, and whether the two copies hold the same |
| `[bootlog]` | lines of the previous start's log that mention write protection, the security flag or signature checking |
| `[raw]` | only when asked for: the first 512 bytes of partitions up to 64 MiB that the app did not recognise |

Partitions are recognised by content, not by name, because older HTC phones
give their security partitions no name.

### Privacy

With the default settings the report holds nothing that tells your phone from
another of the same model on the same firmware, apart from its security state
(S-ON or S-OFF, locked or unlocked):

- The serial number is replaced by `<redacted>` wherever it turns up, as is
  the value of any property or boot parameter whose name says serial, IMEI,
  MEID, IMSI, ICCID, MAC, address or barcode. So are runs of 14 to 20 digits
  and MAC addresses in any text.
- The eMMC's own serial number and CID register are not read. The CSD register
  is; it describes the card model and holds no serial number.
- Of the HTC settings partition the report shows the directory and the first
  eight bytes of the `security` item (the rest of that item is read only to
  check its checksum). The SIM-lock items are not opened.
- The same goes for the second copy of that item, `sec_recovery`. The HTC 10
  Lifestyle keeps it encrypted; the app decrypts it in its own memory. Part of
  the key belongs to the single phone. That part is not in the report.
- The partition that holds the IMEI is not interpreted, and is not dumped
  unless you tick the raw option.
- Checksums of boot-chain images are the same on every phone with that
  firmware.

The raw option can carry identifiers the app does not know about, although it
blanks the serial number and long digit runs there too. Leave it off unless
you are asked for it. Whatever the settings, **look through the file before
you send it**.

## Using it

### The app

1. Install the APK from the Releases page.
2. Open **Device Survey**, leave the boxes as they are and tap **Generate
   report**. Allow storage access if asked, and the root prompt if one
   appears (one prompt for the whole survey).
3. The screen shows where the file went. Tap **Share report**, or copy the
   file off the phone.

### From adb

The same survey without the screen, for a phone you would rather not install
anything on, or for a temporary root shell:

```sh
adb push device-survey.apk /data/local/tmp/
adb shell
CLASSPATH=/data/local/tmp/device-survey.apk app_process /system/bin org.htcsurvey.Cli --out /data/local/tmp/survey.txt
```

Run from a shell that is already root, it reads everything directly and
starts no `su`. Options: `--out FILE`, `--raw`, `--no-redact`, `--no-su`,
`--su-cmd PROG` (a program that gives a root shell), `--root DIR` (survey a
copy of a phone's files), `--props FILE`.

On Android 4.4 and older the shell user may not write the system's dex
cache and `app_process` stops with "Dex cache directory isn't writable". Give
it a directory of its own:

```sh
mkdir -p /data/local/tmp/sv/dalvik-cache
ANDROID_DATA=/data/local/tmp/sv CLASSPATH=/data/local/tmp/device-survey.apk app_process /system/bin org.htcsurvey.Cli --out /data/local/tmp/survey.txt
```

Run this way on Android 4.4.4 (a Verizon One M8, with and without its `su`)
and on 4.0.3 (an EVO 3D); nothing older was tried.

## For whoever reads the reports

The report is format 2: `[section]` lines, then `key = value` lines; a key may
repeat; lines that start with `#` are remarks.

```sh
tools/report2json.py report.txt > report.json
```

An image the research has already taken apart is marked `.known`, by its
SHA-256 (the table is in [`Survey.java`](src/org/htcsurvey/Survey.java)). The
hash of a 40-byte-header image covers the header, code, signature and
certificates; of an ELF image, everything up to the end of its last segment;
of a boot image, the signature in front (if any) and the image.

## Building and testing

No Gradle or Android Studio: `aapt2`, `javac`, `d8`, `zipalign`, `apksigner`.
Needs an Android SDK with `platforms;android-23` and `build-tools;34.0.0`, and
JDK 17 (this `d8` fails on classes made by the `javac` of JDK 21).

```sh
SDK=/path/to/android-sdk KS=/path/to/keystore ./build.sh    # build/device-survey.apk
test/run.sh                                                 # needs a JDK and python3, no phone
SDK=/path/to/android-sdk test/apk.sh build/device-survey.apk    # signature and contents of the APK
```

An update installs over an older version only when it is signed with the same
key. Without `KS`, `build.sh` makes a keystore beside itself and keeps it; no
keystore is committed. `KS=none` builds without signing.

`test/run.sh` checks the readers against plain file reads, then makes a
made-up phone as a file tree ([`test/mkroot.py`](test/mkroot.py)), runs the
survey on it four ways and checks every section, including that the made-up
serial number, IMEI and MAC address are nowhere in the report.

`minSdkVersion 9` (Android 2.3), `targetSdkVersion 23`.

Every push to `main` and every pull request is built and tested by
[`test.yml`](.gitea/workflows/test.yml), without the release key.

## Releases

[`release.yml`](.gitea/workflows/release.yml) makes a release from a version
tag. For the next one:

1. In `AndroidManifest.xml` set the new `versionName` and raise `versionCode`.
2. Commit, push, and wait until the `test` workflow is green.
3. Tag it with `v` and the `versionName`. The message becomes the notes (lines
   that start with `#` are dropped):

   ```sh
   git tag -a v2.1 -F notes.txt
   git push origin v2.1
   ```

The job builds and tests the app, signs it, checks it and publishes
`device-survey.apk` with its SHA-256. There is no release when the tag and the
`versionName` differ, when the `versionCode` is not higher than in every older
release, when the certificate is another one, or when the APK holds anything
but this app. A published file is never replaced: a fix gets a new version.

The same release then goes to GitHub, with the same notes and files. This needs
the secret `GH_RELEASE_TOKEN`: a fine-grained GitHub token for this one
repository with the permission Contents, read and write. Without the secret the
step is skipped. When the token has expired the step fails, but the release in the
Gitea is made: put a new token into the secret and run
[`github.yml`](.gitea/workflows/github.yml) with the tag. Its box `test` tries the
token out with a hidden draft and changes nothing.

The release key is in two secrets of this repository, `SIGNING_KEYSTORE_B64`
(the keystore in base64) and `SIGNING_PASSWORD`. Only the signing step for a
tag uses them. Secrets cannot be read back; the original is with the owner.
SHA-256 of the certificate:

```
2484a34d168b6956bd0f2490740df8a47e4df4cb1a3a01756ad067a9e4e62799
```

## License

MIT, see [LICENSE](LICENSE).
