package org.htcsurvey;

import android.content.Context;
import android.os.Build;
import android.os.Environment;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * SurveyRunner performs a strictly READ-ONLY survey of the device and writes a
 * single plain-text report to shared storage.
 *
 * Design rules enforced by this file (see README.md):
 *   - Every shell command executed is a member of the static, read-only set
 *     documented below. There are NO write commands anywhere. In particular
 *     "dd" is only ever invoked as "dd if=... count=..." (reading); it is never
 *     invoked with "of=" (writing).
 *   - No kernel modules are loaded. No downloaded or user-supplied code is run.
 *   - The only thing written to disk is the text report produced here.
 *   - When "su" is present the same read-only commands are run with root so
 *     that root-only files (e.g. the by-name directory listing and the small
 *     partition images) can be read. When "su" is absent, everything that can
 *     be read without root is still collected and the rest is marked
 *     "needs root".
 *
 * This app deliberately does NOT interpret anything it reads. It does not know
 * or encode which bytes mean what on any device; it only records structure and
 * hexdumps for offline analysis.
 */
public class SurveyRunner {

    /** Simple progress/log callback into the UI. */
    public interface Logger {
        void log(String line);
    }

    /* ------------------------------------------------------------------ *
     *  Static, auditable read-only command building blocks.              *
     *  Nothing here writes to a block device, a flag, or a partition.    *
     * ------------------------------------------------------------------ */

    // getprop keys we always try to record explicitly (in addition to the full
    // "getprop" dump). Purely descriptive model / firmware / build fields.
    private static final String[] PROP_KEYS = {
            "ro.build.fingerprint", "ro.build.description", "ro.build.display.id",
            "ro.build.version.release", "ro.build.version.sdk",
            "ro.build.version.security_patch", "ro.build.date", "ro.build.tags",
            "ro.build.type", "ro.build.sense.version",
            "ro.product.model", "ro.product.device", "ro.product.name",
            "ro.product.brand", "ro.product.manufacturer", "ro.product.board",
            "ro.product.cpu.abi", "ro.product.cpu.abilist",
            "ro.board.platform", "ro.hardware", "ro.chipname",
            "ro.bootloader", "ro.boot.bootloader", "ro.revision", "ro.boot.hardware",
            "ro.baseband", "ro.boot.baseband", "gsm.version.baseband",
            "ro.aa.romver", "ro.aa.project", "ro.aa.maincid", "ro.aa.modelid",
            "ro.aa.taskid", "ro.aa.cidnum", "ro.aa.btl",
            "ro.mid", "ro.cid", "ro.boot.cid", "ro.boot.mid",
            "ro.lb", "ro.sf", "ro.boot.bl_state", "ro.boot.secure_boot",
            "ro.boot.unlock", "ro.boot.verifiedbootstate", "ro.boot.veritymode",
            "ro.boot.selinux", "ro.boot.flash.locked",
            "ro.zygote", "ro.secure", "ro.debuggable", "ro.adb.secure",
            "ro.crypto.state", "ro.crypto.type", "ro.boot.emmc", "ro.boot.mode",
            "ro.bootmode", "ro.serialno", "ro.boot.serialno"
    };

    // Partition-name substrings that select the small security/config
    // partitions worth hexdumping. These are generic structure globs only; the
    // app attaches no meaning to any of them.
    private static final String[] SECURITY_NAME_GLOBS = {
            "pg", "board", "mfg", "sec", "cid", "misc", "frp", "devinfo", "config"
    };

    // Candidate "by-name" directories that map partition names to block devices.
    private static final String[] BY_NAME_DIRS = {
            "/dev/block/bootdevice/by-name",
            "/dev/block/by-name",
            "/dev/block/platform/*/by-name"
    };

    // Dump caps (kept modest so the whole report stays shareable).
    private static final int MATCH_DUMP_KIB = 64;   // security-named partitions
    private static final int OTHER_DUMP_KIB = 4;    // header only, to identify
    private static final int MAX_PART_SIZE_KIB_FOR_OTHER = 1024; // <= 1 MiB
    private static final long TOTAL_DUMP_CAP_BYTES = 3L * 1024 * 1024; // safety cap

    private final Context ctx;
    private final Logger log;
    private boolean root;
    private long totalDumped = 0;

    public SurveyRunner(Context ctx, Logger log) {
        this.ctx = ctx;
        this.log = log;
    }

    private void out(String s) {
        if (log != null) log.log(s);
    }

    /**
     * Runs the survey and writes the report. Returns the File that was written,
     * or throws on a fatal I/O error.
     */
    public File run() throws Exception {
        StringBuilder r = new StringBuilder();

        root = detectRoot();
        out(root ? "Root (su) available - full survey." : "No su - collecting everything readable without root.");

        header(r);
        section(r, "DEVICE / BUILD (android.os.Build)");
        buildInfo(r);

        section(r, "PROPERTIES (selected ro.* keys)");
        for (String k : PROP_KEYS) {
            r.append(k).append('=').append(getprop(k)).append('\n');
        }

        section(r, "PROPERTIES (full getprop)");
        r.append(cmd("getprop")).append('\n');

        section(r, "KERNEL / HARDWARE");
        r.append("# /proc/version\n").append(cmd("cat /proc/version")).append('\n');
        r.append("# uname -a\n").append(cmd("uname -a")).append('\n');
        r.append("# /proc/cpuinfo (summary)\n")
         .append(cmd("grep -E 'Hardware|Revision|Serial|CPU part|model name|Processor' /proc/cpuinfo"))
         .append('\n');
        r.append("# cpu topology\n")
         .append(cmd("cat /sys/devices/system/cpu/present /sys/devices/system/cpu/online /sys/devices/system/cpu/possible"))
         .append('\n');
        r.append("# /proc/meminfo (head)\n").append(cmd("head -n 4 /proc/meminfo")).append('\n');

        section(r, "SELINUX");
        r.append("# getenforce\n").append(cmd("getenforce")).append('\n');

        section(r, "FLASH LAYOUT");
        Map<String, String> byName = flashLayout(r); // name -> device basename

        section(r, "MOUNTS / FILESYSTEMS");
        r.append("# /proc/mounts\n").append(cmd("cat /proc/mounts")).append('\n');
        r.append("# df\n").append(cmd("df")).append('\n');

        section(r, "POWER RAILS / REGULATOR MAP");
        powerRails(r);

        section(r, "PARTITION HEXDUMPS (read-only, security/config + small partitions)");
        r.append("# Only partitions read with 'dd if=... count=...' (never written).\n");
        r.append("# security-named partitions: first " + MATCH_DUMP_KIB + " KiB; "
                + "other partitions <= " + MAX_PART_SIZE_KIB_FOR_OTHER + " KiB: first "
                + OTHER_DUMP_KIB + " KiB header.\n\n");
        hexdumpPartitions(r, byName);

        section(r, "END OF REPORT");
        r.append("Generated by Device Survey (read-only). Total bytes hexdumped: ")
         .append(totalDumped).append('\n');

        File outFile = writeReport(r.toString());
        out("Report written: " + outFile.getAbsolutePath());
        out("Report size: " + outFile.length() + " bytes");
        return outFile;
    }

    /* ----------------------------- sections --------------------------- */

    private void header(StringBuilder r) {
        String ts = new SimpleDateFormat("yyyy-MM-dd HH:mm:ssZ", Locale.US).format(new Date());
        r.append("================================================================\n");
        r.append("  DEVICE SURVEY REPORT (read-only)\n");
        r.append("================================================================\n");
        r.append("Generated : ").append(ts).append('\n');
        r.append("Root used : ").append(root ? "yes (su)" : "no").append('\n');
        r.append("App       : org.htcsurvey (open source, read-only device survey)\n");
        r.append('\n');
        r.append("WHAT THIS FILE IS\n");
        r.append("  A plain-text snapshot of this device's model, firmware, flash\n");
        r.append("  layout and hexdumps of small security/config partitions. It is\n");
        r.append("  produced purely by reading the device; nothing was modified.\n");
        r.append('\n');
        r.append("PRIVACY NOTICE - PLEASE READ BEFORE SHARING\n");
        r.append("  This report CONTAINS DEVICE IDENTIFIERS and potentially sensitive\n");
        r.append("  values, including: serial number, CID/MID, bootloader/baseband\n");
        r.append("  versions, build fingerprint, and raw bytes from small partitions\n");
        r.append("  that may include per-device identifiers. Review the file and only\n");
        r.append("  share it with someone you trust. This app does NOT upload anything\n");
        r.append("  anywhere - you share the file yourself.\n");
        r.append("================================================================\n\n");
    }

    private void section(StringBuilder r, String title) {
        r.append("\n######## ").append(title).append(" ########\n\n");
        out("- " + title);
    }

    private void buildInfo(StringBuilder r) {
        r.append("BRAND         = ").append(Build.BRAND).append('\n');
        r.append("MANUFACTURER  = ").append(Build.MANUFACTURER).append('\n');
        r.append("MODEL         = ").append(Build.MODEL).append('\n');
        r.append("DEVICE        = ").append(Build.DEVICE).append('\n');
        r.append("PRODUCT       = ").append(Build.PRODUCT).append('\n');
        r.append("BOARD         = ").append(Build.BOARD).append('\n');
        r.append("HARDWARE      = ").append(Build.HARDWARE).append('\n');
        r.append("BOOTLOADER    = ").append(Build.BOOTLOADER).append('\n');
        r.append("ID            = ").append(Build.ID).append('\n');
        r.append("DISPLAY       = ").append(Build.DISPLAY).append('\n');
        r.append("FINGERPRINT   = ").append(Build.FINGERPRINT).append('\n');
        r.append("TAGS          = ").append(Build.TAGS).append('\n');
        r.append("TYPE          = ").append(Build.TYPE).append('\n');
        r.append("SDK_INT       = ").append(Build.VERSION.SDK_INT).append('\n');
        r.append("RELEASE       = ").append(Build.VERSION.RELEASE).append('\n');
        r.append("INCREMENTAL   = ").append(Build.VERSION.INCREMENTAL).append('\n');
        try {
            // SUPPORTED_ABIS exists from API 21; guard for older devices.
            if (Build.VERSION.SDK_INT >= 21) {
                r.append("ABIS          = ");
                String[] abis = Build.SUPPORTED_ABIS;
                for (int i = 0; abis != null && i < abis.length; i++) {
                    if (i > 0) r.append(',');
                    r.append(abis[i]);
                }
                r.append('\n');
            } else {
                r.append("CPU_ABI       = ").append(Build.CPU_ABI).append('\n');
            }
        } catch (Throwable t) { /* best effort */ }
    }

    /**
     * Reads the by-name directories, resolving each partition name to its
     * mmcblkXpN device and size. Writes a table into the report and returns a
     * map name -> device basename for use by the hexdump stage.
     */
    private Map<String, String> flashLayout(StringBuilder r) {
        Map<String, Integer> sizes = parsePartitionSizes();

        r.append("# /proc/partitions\n").append(cmd("cat /proc/partitions")).append('\n');

        Map<String, String> byName = new LinkedHashMap<String, String>();
        for (String dir : BY_NAME_DIRS) {
            String listing = cmd("ls -l " + dir + " 2>/dev/null");
            if (listing == null || listing.trim().length() == 0) continue;
            r.append("# ls -l ").append(dir).append('\n').append(listing).append('\n');
            parseByName(listing, byName);
        }

        if (byName.isEmpty()) {
            r.append("# No by-name mapping readable");
            r.append(root ? ".\n" : " (needs root).\n");
            return byName;
        }

        r.append("# NAME -> DEVICE -> SIZE (resolved)\n");
        for (Map.Entry<String, String> e : byName.entrySet()) {
            String dev = e.getValue();
            Integer kib = sizes.get(dev);
            r.append(String.format(Locale.US, "  %-20s %-14s %s\n",
                    e.getKey(), dev, kib == null ? "?" : (kib + " KiB")));
        }
        return byName;
    }

    private void hexdumpPartitions(StringBuilder r, Map<String, String> byName) {
        if (byName.isEmpty()) {
            r.append("# No partitions available to dump");
            r.append(root ? ".\n" : " (by-name mapping needs root).\n");
            return;
        }
        Map<String, Integer> sizes = parsePartitionSizes();

        for (Map.Entry<String, String> e : byName.entrySet()) {
            String name = e.getKey();
            String dev = e.getValue();
            Integer sizeKib = sizes.get(dev);

            boolean match = matchesSecurityGlob(name);
            int dumpKib;
            if (match) {
                dumpKib = (sizeKib != null && sizeKib < MATCH_DUMP_KIB) ? sizeKib : MATCH_DUMP_KIB;
            } else if (sizeKib != null && sizeKib <= MAX_PART_SIZE_KIB_FOR_OTHER) {
                dumpKib = (sizeKib < OTHER_DUMP_KIB) ? sizeKib : OTHER_DUMP_KIB;
            } else {
                continue; // too big and not security-named: skip
            }
            if (dumpKib <= 0) continue;

            if (totalDumped >= TOTAL_DUMP_CAP_BYTES) {
                r.append("# [total dump cap reached - remaining partitions omitted]\n");
                break;
            }

            String devPath = "/dev/block/" + dev;
            if (!isSafeDevicePath(devPath)) continue;

            out("  dumping " + name + " (" + dumpKib + " KiB)");
            r.append("---- ").append(name).append("  (").append(devPath).append(", size=")
             .append(sizeKib == null ? "?" : sizeKib + " KiB")
             .append(match ? ", security/config" : "")
             .append(") ----\n");

            if (!root) {
                r.append("  [needs root to read this block device]\n\n");
                continue;
            }

            // READ-ONLY: dd if=<device> ... count=<n>. Never 'of='.
            String ddCmd = "dd if=" + devPath + " bs=1024 count=" + dumpKib + " 2>/dev/null";
            byte[] data = execBinary(ddCmd, true, dumpKib * 1024);
            if (data.length == 0) {
                r.append("  [no data read]\n\n");
                continue;
            }
            totalDumped += data.length;
            r.append(hexdump(data, data.length, 0)).append('\n');
        }
    }

    /**
     * Records which power regulator / rail supplies each device, with emphasis on
     * the eMMC / sdhci controller. All read-only. Generic across SoCs (Qualcomm,
     * MediaTek, ...) - it reads only sysfs/debugfs/device-tree, interprets
     * nothing, and encodes nothing device-specific. Root-only parts are marked
     * "needs root" when su is absent.
     */
    private void powerRails(StringBuilder r) {
        r.append("# Maps which regulator/rail supplies each device (esp. the eMMC/sdhci\n");
        r.append("# controller). Read-only: reads sysfs, debugfs and device-tree only.\n\n");

        // 1) Regulator inventory - world readable, no root required.
        r.append("## 1) Regulator inventory (/sys/class/regulator)\n");
        String inv = cmd("for d in /sys/class/regulator/*; do "
                + "if [ -e \"$d/name\" ]; then echo \"-- $d\"; "
                + "for f in name state type num_users microvolts min_microvolts max_microvolts requested_microamps; do "
                + "if [ -e \"$d/$f\" ]; then echo \"  $f=$(cat \"$d/$f\" 2>/dev/null)\"; fi; done; fi; done");
        r.append(trimCap(inv, 60000)).append('\n');

        // 2) Consumer -> regulator tree from debugfs (root only; best single artifact).
        r.append("## 2) Consumer -> regulator map (debugfs regulator_summary) [root]\n");
        if (root) {
            String sum = cmd("cat /sys/kernel/debug/regulator/regulator_summary 2>/dev/null");
            if (sum == null || sum.trim().length() == 0) {
                r.append("  [regulator_summary not present on this kernel]\n");
                String ls = cmd("ls /sys/kernel/debug/regulator 2>/dev/null");
                if (ls != null && ls.trim().length() > 0) {
                    r.append("  debugfs regulator entries:\n").append(trimCap(ls, 20000)).append('\n');
                }
            } else {
                r.append(trimCap(sum, 120000)).append('\n');
            }
        } else {
            r.append("  [needs root]\n");
        }
        r.append('\n');

        // 3) eMMC / sdhci controller supply links.
        r.append("## 3) eMMC / sdhci controller supply links\n");
        String mmc = cmd("for h in /sys/class/mmc_host/mmc*; do "
                + "if [ -e \"$h\" ]; then dev=$(readlink -f \"$h/device\" 2>/dev/null); "
                + "echo \"-- $h -> $dev\"; "
                + "if [ -n \"$dev\" ]; then "
                + "cat \"$dev/uevent\" 2>/dev/null | grep -iE \"OF_|DRIVER|MODALIAS\"; "
                + "if [ -e \"$dev/of_node/name\" ]; then echo \"  of_node.name=$(cat \"$dev/of_node/name\" 2>/dev/null | tr -d '\\000')\"; fi; "
                + "ls -l \"$dev\" 2>/dev/null | grep -iE \"regulator|supplier|consumer|supply\"; "
                + "fi; fi; done");
        r.append(trimCap(mmc, 40000));
        String sdhci = cmd("for d in $(ls -d /sys/devices/platform/*/*.sdhci /sys/devices/platform/*.sdhci /sys/devices/soc/*.sdhci /sys/devices/soc.0/*.sdhci 2>/dev/null); do "
                + "echo \"-- $d\"; "
                + "if [ -e \"$d/of_node/name\" ]; then echo \"  of_node.name=$(cat \"$d/of_node/name\" 2>/dev/null | tr -d '\\000')\"; fi; "
                + "ls -l \"$d\" 2>/dev/null | grep -iE \"regulator|supplier|consumer|supply\"; done");
        if (sdhci != null && sdhci.trim().length() > 0) r.append(trimCap(sdhci, 40000));
        r.append('\n');

        // 4) Device-tree supplies (best effort, read-only).
        r.append("## 4) Device-tree supplies (best-effort)\n");
        String chk = cmd("if [ -d /sys/firmware/devicetree/base ]; then echo A; "
                + "elif [ -d /proc/device-tree ]; then echo B; else echo N; fi").trim();
        String dt = null;
        if (chk.endsWith("A")) dt = "/sys/firmware/devicetree/base";
        else if (chk.endsWith("B")) dt = "/proc/device-tree";
        if (dt == null) {
            r.append("  [device-tree not exposed]\n");
        } else {
            r.append("  base=").append(dt).append('\n');
            String rn = cmd("find " + dt + " -name regulator-name 2>/dev/null | head -n 250 | "
                    + "while read f; do echo \"$f = $(cat \"$f\" 2>/dev/null | tr -d '\\000')\"; done");
            r.append("  regulator-name nodes:\n").append(trimCap(rn, 40000)).append('\n');
            String sup = cmd("for n in $(find " + dt + " -type d \\( -name '*sdhc*' -o -name '*mmc*' \\) 2>/dev/null | head -n 20); do "
                    + "echo \"-- $n\"; ls \"$n\" 2>/dev/null | grep -- '-supply'; done");
            r.append("  sdhci/mmc node supply properties:\n").append(trimCap(sup, 20000)).append('\n');
        }
    }

    /** Cap a captured string so the report stays reasonable. */
    private String trimCap(String s, int max) {
        if (s == null) return "";
        if (s.length() <= max) return s;
        return s.substring(0, max) + "\n  [...truncated " + (s.length() - max) + " chars...]\n";
    }

    /* --------------------------- helpers ------------------------------ */

    private boolean matchesSecurityGlob(String name) {
        String n = name.toLowerCase(Locale.US);
        for (String g : SECURITY_NAME_GLOBS) {
            if (n.contains(g)) return true;
        }
        return false;
    }

    /** Only allow plain block-device paths to be passed to dd. */
    private boolean isSafeDevicePath(String p) {
        return p != null && p.startsWith("/dev/block/")
                && p.matches("[A-Za-z0-9_./-]+");
    }

    private Map<String, Integer> parsePartitionSizes() {
        Map<String, Integer> m = new LinkedHashMap<String, Integer>();
        String parts = cmd("cat /proc/partitions");
        if (parts == null) return m;
        // columns: major minor #blocks name
        Pattern p = Pattern.compile("^\\s*\\d+\\s+\\d+\\s+(\\d+)\\s+(\\S+)\\s*$");
        for (String line : parts.split("\n")) {
            Matcher mm = p.matcher(line);
            if (mm.matches()) {
                try {
                    m.put(mm.group(2), Integer.parseInt(mm.group(1)));
                } catch (NumberFormatException ignore) { }
            }
        }
        return m;
    }

    /** Parse "ls -l" output, picking symlink lines "name -> /dev/block/mmcblkXpN". */
    private void parseByName(String listing, Map<String, String> out) {
        Pattern p = Pattern.compile("(\\S+)\\s+->\\s+(\\S+)\\s*$");
        for (String line : listing.split("\n")) {
            Matcher m = p.matcher(line.trim());
            if (m.find()) {
                String name = m.group(1);
                String target = m.group(2);
                int slash = target.lastIndexOf('/');
                String base = slash >= 0 ? target.substring(slash + 1) : target;
                if (base.length() > 0 && !out.containsKey(name)) {
                    out.put(name, base);
                }
            }
        }
    }

    private boolean detectRoot() {
        // A read-only probe: ask su to print id. No state is changed.
        String res = execText("id", true);
        return res != null && res.contains("uid=0");
    }

    private String getprop(String key) {
        String v = cmd("getprop " + key);
        return v == null ? "" : v.trim();
    }

    /** Run a read-only command, with root if available, else plain shell. */
    private String cmd(String command) {
        return execText(command, root).trim();
    }

    /* --------------------- process execution -------------------------- */

    private String execText(String command, boolean useRoot) {
        try {
            ProcessBuilder pb = useRoot
                    ? new ProcessBuilder("su")
                    : new ProcessBuilder("sh", "-c", command);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            if (useRoot) {
                OutputStream os = p.getOutputStream();
                os.write((command + "\nexit\n").getBytes("UTF-8"));
                os.flush();
                os.close();
            }
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            InputStream is = p.getInputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = is.read(buf)) > 0) bos.write(buf, 0, n);
            p.waitFor();
            return new String(bos.toByteArray(), "UTF-8");
        } catch (Exception e) {
            return "ERROR: " + e;
        }
    }

    private byte[] execBinary(String command, boolean useRoot, int maxBytes) {
        try {
            ProcessBuilder pb = useRoot
                    ? new ProcessBuilder("su")
                    : new ProcessBuilder("sh", "-c", command);
            final Process p = pb.start();
            // Drain stderr so it cannot block the pipe.
            final InputStream err = p.getErrorStream();
            Thread t = new Thread(new Runnable() {
                public void run() {
                    try {
                        byte[] b = new byte[4096];
                        while (err.read(b) > 0) { /* discard */ }
                    } catch (Exception ignore) { }
                }
            });
            t.setDaemon(true);
            t.start();

            if (useRoot) {
                OutputStream os = p.getOutputStream();
                os.write((command + "\nexit\n").getBytes("UTF-8"));
                os.flush();
                os.close();
            }
            InputStream is = p.getInputStream();
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while (bos.size() < maxBytes && (n = is.read(buf)) > 0) {
                int take = Math.min(n, maxBytes - bos.size());
                bos.write(buf, 0, take);
            }
            // drain any remainder
            while (is.read(buf) > 0) { /* discard */ }
            p.waitFor();
            return bos.toByteArray();
        } catch (Exception e) {
            return new byte[0];
        }
    }

    /* ----------------------------- hexdump ---------------------------- */

    static String hexdump(byte[] data, int len, long base) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < len; i += 16) {
            sb.append(String.format(Locale.US, "%08x  ", base + i));
            StringBuilder ascii = new StringBuilder();
            for (int j = 0; j < 16; j++) {
                if (i + j < len) {
                    int b = data[i + j] & 0xff;
                    sb.append(String.format(Locale.US, "%02x ", b));
                    ascii.append(b >= 32 && b < 127 ? (char) b : '.');
                } else {
                    sb.append("   ");
                }
                if (j == 7) sb.append(' ');
            }
            sb.append(" |").append(ascii).append("|\n");
        }
        return sb.toString();
    }

    /* --------------------------- write report ------------------------- */

    private File writeReport(String content) throws Exception {
        String fn = "device-survey-"
                + safe(Build.MODEL) + "-"
                + new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(new Date())
                + ".txt";

        // Preferred location: /sdcard/Download (easy for volunteers to find).
        File downloads = new File(Environment.getExternalStorageDirectory(), "Download");
        File target = new File(downloads, fn);
        try {
            if (!downloads.exists()) downloads.mkdirs();
            writeFile(target, content);
            return target;
        } catch (Exception e) {
            out("Could not write to " + target.getAbsolutePath() + " (" + e + "), using app storage.");
        }

        // Fallback: app-specific external dir, which needs no permission.
        File appDir = ctx.getExternalFilesDir(null);
        if (appDir == null) appDir = ctx.getFilesDir();
        File fb = new File(appDir, fn);
        writeFile(fb, content);
        return fb;
    }

    private void writeFile(File f, String content) throws Exception {
        FileOutputStream fos = new FileOutputStream(f);
        try {
            fos.write(content.getBytes("UTF-8"));
            fos.flush();
        } finally {
            fos.close();
        }
    }

    private String safe(String s) {
        if (s == null) return "unknown";
        return s.replaceAll("[^A-Za-z0-9._-]", "_");
    }
}
