# Device Survey (read-only)

A tiny, open-source Android app that collects a **read-only** snapshot of a
device's model, firmware, flash layout and the contents of its small
security/config partitions into a single plain-text report. The report is meant
to be shared with someone doing device-compatibility research so they can see,
per device, exactly how that model is laid out.

The app is intended for phones that are **already rooted**. It uses root, when
present, only to *read* files that are otherwise unreadable. If root is not
available it still produces a report from everything readable without root and
marks the rest `needs root`.

## It is strictly read-only

This is the whole point of the project, so it is worth being explicit:

- It **never writes to any block device, partition or flag**. The only write it
  performs is saving the one `.txt` report to shared storage
  (`/sdcard/Download/`, or the app's own folder if that is not writable).
- It **never loads a kernel module** and **never executes any downloaded,
  generated or user-supplied code**.
- When root is available it runs only a fixed, auditable set of **read
  commands**: `getprop`, `cat`, `ls -l`, `df`, `mount`, `uname`, `head`, `grep`,
  and `dd if=... count=...` (reading a few KiB from the start of small
  partitions). There is no `dd of=`, and no write command of any kind anywhere
  in the source.
- It contains **no exploit code and no vulnerability material**. It does not
  know, and does not try to change, the meaning of any byte it reads. It only
  records structure and hexdumps for offline analysis.

You can verify all of the above by reading
[`src/org/htcsurvey/SurveyRunner.java`](src/org/htcsurvey/SurveyRunner.java) -
every shell command the app can run is defined there.

## What the report contains

- **Model / firmware**: `android.os.Build` fields, a selected set of `ro.*`
  properties (fingerprint, model/device/name, build version/sdk/security patch,
  bootloader, baseband, CID/MID, platform, hardware, zygote, ...), plus the full
  `getprop` dump.
- **Kernel / hardware**: `/proc/version`, `uname -a`, a `/proc/cpuinfo` summary,
  CPU topology, and the head of `/proc/meminfo`.
- **Flash layout**: the `by-name` directories resolved to `mmcblkXpN` devices
  with sizes, plus `/proc/partitions`, `/proc/mounts` and `df`.
- **Power rails / regulator map**: the regulator inventory from
  `/sys/class/regulator`, the consumer→regulator tree from
  `/sys/kernel/debug/regulator/regulator_summary` (root), the supply links of
  the eMMC/sdhci controllers, and device-tree `regulator-name` / `*-supply`
  entries where exposed. This is generic (Qualcomm/MediaTek/...) and read-only;
  it shows which rail powers each device without reverse-engineering anything.
- **Partition hexdumps**: a hexdump of the first few KiB of the small
  security/config partitions and other partitions under ~1 MiB, produced with
  read-only `dd`. The app attaches no meaning to these bytes.

### Privacy

The report **contains device identifiers** (serial number, CID/MID, bootloader
and baseband versions, build fingerprint, and raw bytes from small partitions
that may include per-device identifiers). The report header says so too. The app
**does not upload anything** - you share the file yourself, with whom you choose,
using the in-app "Share" button or any file manager.

## Using it

1. Install the APK (from the Releases page) on an already-rooted phone.
2. Open **Device Survey** and tap **Generate report**. Grant the storage
   permission if asked. If a root prompt appears, allow it (root lets the report
   include the root-only sections).
3. The output path is shown on screen (normally
   `/sdcard/Download/device-survey-<model>-<timestamp>.txt`).
4. Tap **Share report** to send the file, or copy it off the device yourself.

## Compatibility

Targets old devices: `minSdkVersion 16` (Android 4.1) and `targetSdkVersion 23`,
so writing to `/sdcard` works without scoped-storage friction. Written in plain
Java with no third-party dependencies.

## Building

No Android Studio or Gradle needed - it builds with just the command-line SDK
(aapt2 + javac + d8 + zipalign + apksigner). See
[`build.sh`](build.sh). You need a copy of the Android SDK with:

- `platforms;android-23`
- `build-tools;34.0.0`
- a JDK (17 is fine)

```sh
SDK=/path/to/android-sdk ./build.sh
```

The signed APK is written to `build/device-survey.apk`. The debug keystore is
generated into `build/` and is **not** committed.

## License

MIT - see [LICENSE](LICENSE).
