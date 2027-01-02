package org.htcsurvey;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The survey itself: reads through a Source, writes text. No Android classes,
 * so the same code runs in the app, from adb and in the host test.
 *
 * Report format 2: "[section]" lines, then "key = value" lines. A key may
 * repeat. Lines starting with "#" are remarks.
 */
final class Survey {
    interface Log { void log(String line); }

    static final class Options {
        boolean raw;
        boolean redact = true;
        String mode = "app";
        String root = "none";
    }

    static final String VERSION = "2.2";

    static final class Part {
        String dev, name, nameFrom;
        long start = -1, sectors = -1;
        boolean skip;
        Formats.Image image = new Formats.Image();
    }

    static final class Proc {
        int pid, ppid, uid = -1;
        String name, capEff, context, exe;
    }

    /** Images already read by the research this app serves, by sha256 of the image. */
    static final String[][] KNOWN = {
        { "1febad7184c0e9d97ea805642828a25620cd553a90afabe2bd487e5a4700e4f7", "tz of One M7 7.19.401.51" },
        { "bb592feb6beaec4b19234cbec0f9b8947fb67262a40d1cfdeb4e68f0e3b1f701", "tz of One M7 4.19.401.9" },
        { "a31747d84de9bd21b0f427d115f6c3dde219ed562c0feeb1527d73348562b4d0", "tz of One M7 1.20.401.1" },
        { "545e49aaea1619628d23cf2125fa8e3d050d014e68c9a4f51f832cffd4ed2f22", "tz of One M8 3.28.401.9" },
        { "335504a021db91945c88977df1fa25f5ef3516133285026048a61a4b4bf568a0", "tz of One M8 4.16.401.13" },
        { "a2d05366357f8ac4093d2a75b8139e8701548696325c63812b0f6b580b01c6b5", "tz of Desire 610 1.31.401.4" },
        { "bb6b3b90ab844048c7e096f32efe634be38dee4c380e19b7988d1a49b63c7e00", "tz of EVO 3D GSM 3.28.707.1" },
        { "70f28d18869c3bb71bc3377140ad7c053345999a7dc5c008065051968f5ae6b8", "tz of One M9 4.28.401.3" },
        { "c17a4257f33e589fee2a77732b77379cfc8207616ac106d6b3cc7943f9893704", "tz of HTC 10 Lifestyle 2.22.401.13" },
        { "a4ba86f74b3b021e25a0bda48dbcf9a0ea5a08da8711e71d88cfaf6d6bd614ee", "tz of One M8 Verizon 2.21.605.2" },
        { "4e9c903f106af2c9b3f8e83afdce8c9f3c0413367dc710fb614185e15d0c062f", "tz of One M8 Verizon 6.21.605.3" },
    };

    private static final String[] PROP_PREFIXES = {
        "ro.", "init.svc.", "gsm.version.", "sys.boot", "sys.usb.", "persist.sys.usb.", "selinux.",
        "service.adb.", "dalvik.vm.", "persist.sys.dalvik.",
    };

    private static final String[][] DEVICE = {
        { "manufacturer", "ro.product.manufacturer" }, { "brand", "ro.product.brand" },
        { "model", "ro.product.model" }, { "device", "ro.product.device" }, { "product", "ro.product.name" },
        { "board", "ro.product.board" }, { "hardware", "ro.hardware", "ro.boot.hardware" },
        { "platform", "ro.board.platform" }, { "abi", "ro.product.cpu.abilist", "ro.product.cpu.abi" },
        { "android", "ro.build.version.release" }, { "sdk", "ro.build.version.sdk" },
        { "security_patch", "ro.build.version.security_patch" }, { "sense", "ro.build.sense.version" },
        { "fingerprint", "ro.build.fingerprint" }, { "description", "ro.build.description" },
        { "build_type", "ro.build.type" }, { "build_tags", "ro.build.tags" },
        { "firmware", "ro.aa.romver" }, { "project", "ro.aa.project" },
        { "mid", "ro.aa.modelid", "ro.mid", "ro.boot.mid" }, { "cid", "ro.cid", "ro.boot.cid", "ro.aa.maincid" },
        { "bootloader", "ro.bootloader", "ro.boot.bootloader" },
        { "baseband", "gsm.version.baseband", "ro.baseband", "ro.boot.baseband" },
        { "bootmode", "ro.bootmode", "ro.boot.mode" }, { "secure", "ro.secure" },
        { "debuggable", "ro.debuggable" }, { "adb_secure", "ro.adb.secure" }, { "zygote", "ro.zygote" },
        { "lock_state", "ro.lb", "ro.boot.lb", "ro.boot.lockstate", "ro.boot.bl_state", "ro.boot.unlock", "ro.boot.flash.locked" },
        { "secure_flag", "ro.sf", "ro.boot.secure_boot" },
        { "verified_boot", "ro.boot.verifiedbootstate" }, { "selinux", "ro.boot.selinux", "ro.build.selinux" },
        { "crypto", "ro.crypto.state" },
    };

    /** Lines of the last start's log worth having; the rest of that log names the unit. */
    private static final String[] BOOTLOG_KEEP = {
        "wp_magic", "WP_MAGIC", "write protect", "write_protect", "emmc_protect", "secure_flag", "security_level",
        "signature checking", "sec_recovery", "partition_verify", "TZ_HTC_SVC", "tamper", "S-ON", "S-OFF",
        "Security Level", "SECLEVEL_", "One Time Root", "unprotect emmc", "PS_HOLD", "Restarting by watchdog",
    };
    private static final String[] BOOTLOG_DROP = {
        "simlock", "imei", "meid", "password", "serial", "barcode", "addr", "key", "token", "cid", "sn",
    };

    /** Holds "key" and names no unit. */
    private static final String KEYCARD = "keycard exist";

    private static final String[] VERSION_KEYS = {
        "hTCVer", "QC_IMAGE_VERSION_STRING=", "IMAGE_VARIANT_STRING=", "OEM_IMAGE_VERSION_STRING=",
        "TZ.BF.", "BOOT.BF.", "RPM.BF.", "HBOOT-",
    };

    /** Messages of the code paths the research follows; only whether each is present. */
    static final String[] FEATURES = {
        "EMMC_WP_MAGIC", "emmc_wp_magic", "simlock_magic", "sec_recovery", "partition_verify_sec_backup",
        "One Time Root", "tz_wp_magic", "security_wp_magic", "keycard exist", "smart card",
        "Boot/Recovery signature checking", "msm_mpu_emmc_protect", "write protect", "writesecureflag",
        "tzbsp_oem_", "access_item", "TZ_HTC_SVC", "ro.secure", "td.sf", "ftm", "FTM",
        "HTC-BOARD-INFO", "PGFS", "htc_pg_", "secure_flag", "unlock_token", "S-ON", "S-OFF",
        "ro.di=", "ro.op=", "SECLEVEL_", "Security Level is open", "SEC_BACKUP", "pgfs_sec_recovery_aes",
        "sec_ex_util", "emmc_write_wp_magic", "unprotect emmc", "PS_HOLD", "MLSI", "ISLM", "LMLM",
    };

    /** What the research's kernel modules look up by name, and the functions its root routes go through. */
    static final String[] SYMBOLS = {
        "kallsyms_lookup_name", "selinux_enforcing", "sel_read_enforce", "printk", "__kmalloc", "kfree",
        "msleep", "probe_kernel_read", "sprint_symbol", "memblock_is_memory", "bus_find_device_by_name",
        "dev_get_drvdata", "put_device", "regulator_get", "regulator_put", "rpm_vreg_enable",
        "rpm_vreg_disable", "msm_ssbi_read", "msm_ssbi_write", "__mmc_claim_host", "mmc_claim_host",
        "mmc_release_host", "mmc_send_status", "mmc_send_ext_csd", "mmc_switch", "mmc_flush_cache",
        "mmc_reinit_card", "mmc_poweroff_notify", "mmc_power_save_host", "mmc_power_restore_host",
        "mmc_card_sleepawake", "mmc_stop_bkops", "mmc_host_clk_hold", "mmc_host_clk_release",
        "mmc_rpm_hold", "mmc_rpm_release", "mmc_detect_change", "mmc_cmdq_halt", "cmdq_enable",
        "cmdq_disable", "sdhci_msm_probe", "msmsdcc_probe", "ufshcd_probe_hba",
        "scm_call", "scm_call2", "scm_flush_range", "scm_inv_range", "secure_access_item",
        "secure_get_security_level", "secure_read_simlock", "secure_simlock_unlock",
        "init_module", "sys_init_module", "sys_finit_module", "load_module", "mem_write",
        "binder_poll", "binder_thread_release", "follow_page_mask", "faultin_page",
        "mmc_cmdq_halt_on_empty_queue", "call_usermodehelper_setup", "call_usermodehelper_exec",
        "kernel_restart_prepare", "pm8xxx_reset_pwr_off", "set_restart_action", "msm_restart", "__arm_ioremap",
    };

    private static final String[] FILES = {
        "/system/bin/app_process", "/system/bin/app_process32", "/system/bin/app_process64",
        "/system/lib/libandroid_servers.so", "/system/lib64/libandroid_servers.so",
        "/system/lib/libsigchain.so", "/system/lib/liblog.so", "/system/bin/run-as",
        "/system/bin/dumpstate", "/system/bin/debuggerd", "/system/bin/mpdecision",
        "/system/bin/dmagent", "/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su",
        "/system/bin/sh", "/system/bin/toolbox", "/system/bin/toybox", "/system/xbin/busybox",
    };

    private final Source src;
    private final Map<String, String> props;
    private final Options opt;
    private final Log log;
    private final Redactor red;
    private final StringBuilder r = new StringBuilder();
    private final Map<String, String> summary = new LinkedHashMap<String, String>();
    private final List<Part> parts = new ArrayList<Part>();
    private final List<Proc> procs = new ArrayList<Proc>();
    private long bytesRead;
    private String emmcHostDev;
    /** The security record and its second copy, in plain; null when not there or not read. */
    private byte[] record, copy;

    Survey(Source src, Map<String, String> props, Options opt, Log log) {
        this.src = src;
        this.props = props;
        this.opt = opt;
        this.log = log;
        this.red = new Redactor(opt.redact);
    }

    String run() {
        long t0 = System.currentTimeMillis();
        for (Map.Entry<String, String> e : props.entrySet())
            if (red.sensitive(e.getKey())) red.learn(e.getValue());

        step("device", new Runnable() { public void run() { device(); } });
        step("props", new Runnable() { public void run() { props(); } });
        step("kernel", new Runnable() { public void run() { kernel(); } });
        step("selinux", new Runnable() { public void run() { selinux(); } });
        step("processes", new Runnable() { public void run() { processes(); } });
        step("files", new Runnable() { public void run() { files(); } });
        step("modules", new Runnable() { public void run() { modules(); } });
        step("partitions", new Runnable() { public void run() { partitions(); } });
        step("emmc", new Runnable() { public void run() { emmc(); } });
        step("regulators", new Runnable() { public void run() { regulators(); } });
        step("images", new Runnable() { public void run() { images(); } });
        step("bootlog", new Runnable() { public void run() { bootlog(); } });
        if (opt.raw) step("raw", new Runnable() { public void run() { raw(); } });

        src.close();
        sec("end");
        kv("bytes_read", Long.toString(bytesRead));
        kv("seconds", Long.toString((System.currentTimeMillis() - t0) / 1000));
        if (src instanceof Source.Layered) {
            Source.Layered l = (Source.Layered) src;
            kv("root_fallbacks", Integer.toString(l.fallbacks));
            if (l.second instanceof Source.Su) kv("root_commands", Integer.toString(((Source.Su) l.second).commands));
        }

        StringBuilder head = new StringBuilder();
        head.append("# htc-device-survey report, format 2. Made by reading only; nothing on the phone was changed.\n");
        head.append(opt.redact
                ? "# Serial numbers, IMEI-like numbers and MAC addresses are replaced by " + Redactor.MARK + ".\n"
                : "# NOT REDACTED: this file holds the serial number and may hold other identifiers.\n");
        head.append("# Look through it before you send it to anyone.\n\n");
        head.append("[survey]\n");
        head.append("format = 2\n");
        head.append("app_version = ").append(VERSION).append('\n');
        head.append("mode = ").append(opt.mode).append('\n');
        head.append("root = ").append(opt.root).append('\n');
        head.append("redacted = ").append(opt.redact ? "yes" : "no").append('\n');
        head.append("raw = ").append(opt.raw ? "yes" : "no").append('\n');
        head.append("\n[summary]\n");
        for (Map.Entry<String, String> e : summary.entrySet())
            head.append(e.getKey()).append(" = ").append(e.getValue()).append('\n');
        return red.known(head.toString() + r.toString());
    }

    private void step(String name, Runnable body) {
        if (log != null) log.log(name);
        sec(name);
        try {
            body.run();
        } catch (Throwable e) {
            // one odd phone, or one image too big for an old heap, must not cost the rest
            kv("error", e.toString());
        }
    }

    /* ------------------------------------------------------- output */

    private void sec(String name) {
        r.append("\n[").append(name).append("]\n");
    }

    private void kv(String k, String v) {
        r.append(k).append(" = ").append(v == null ? "" : v.replace('\n', ' ').replace('\r', ' ')).append('\n');
    }

    private void note(String s) {
        r.append("# ").append(s).append('\n');
    }

    private String prop(String k) {
        String v = props.get(k);
        return v == null ? "" : v;
    }

    private static String dash(String s) {
        return s == null ? "-" : s;
    }

    private static String nz(String s) {
        return s == null ? "unreadable" : s;
    }

    /* ------------------------------------------------------ sections */

    private void device() {
        for (String[] d : DEVICE) {
            String v = "";
            for (int i = 1; i < d.length && v.length() == 0; i++) v = prop(d[i]);
            if (v.length() > 0) kv(d[0], red.value(d[0], v));
        }
        for (String f : new String[] { "soc_id", "revision", "machine", "family", "hw_platform", "platform_subtype",
                "platform_version", "build_id", "image_version", "raw_id", "raw_version" }) {
            // serial_number sits beside these and is not read
            String v = src.line("/sys/devices/soc0/" + f);
            if (v == null) v = src.line("/sys/devices/system/soc/soc0/" + f);
            if (v != null) kv("soc." + f, v);
        }
        for (String f : new String[] { "model", "compatible" }) {
            String v = src.text("/proc/device-tree/" + f);
            if (v != null) kv("device-tree." + f, v.replace('\0', ' ').trim());
        }
        summary.put("model", prop("ro.product.model") + " (" + prop("ro.product.device") + ")");
        summary.put("manufacturer", prop("ro.product.manufacturer"));
        summary.put("codename", codename(prop("ro.product.manufacturer"), prop("ro.product.device")));
        summary.put("mid", first(prop("ro.aa.modelid"), prop("ro.mid"), prop("ro.boot.mid")));
        summary.put("cid", first(prop("ro.cid"), prop("ro.boot.cid"), prop("ro.aa.maincid")));
        summary.put("firmware", first(prop("ro.aa.romver"), prop("ro.build.description")));
        summary.put("android", prop("ro.build.version.release") + " (sdk " + prop("ro.build.version.sdk") + ")"
                + (prop("ro.build.version.security_patch").length() > 0 ? ", patch " + prop("ro.build.version.security_patch") : ""));
        summary.put("bootloader", first(prop("ro.bootloader"), prop("ro.boot.bootloader")));
        summary.put("platform", prop("ro.board.platform") + " / " + prop("ro.hardware"));
    }

    /** The name the research's tables go by: lower case, and on an HTC phone without "htc_" in front. */
    static String codename(String manufacturer, String device) {
        String d = device.toLowerCase(Locale.US);
        return manufacturer.toLowerCase(Locale.US).contains("htc") && d.startsWith("htc_") ? d.substring(4) : d;
    }

    private static String first(String... v) {
        for (String s : v) if (s != null && s.length() > 0) return s;
        return "";
    }

    private void props() {
        note("properties under: ro. init.svc. gsm.version. sys.boot sys.usb. selinux. service.adb. dalvik.vm.");
        for (Map.Entry<String, String> e : new TreeMap<String, String>(props).entrySet()) {
            boolean keep = false;
            for (String p : PROP_PREFIXES) if (e.getKey().startsWith(p)) keep = true;
            if (keep) kv(e.getKey(), red.value(e.getKey(), e.getValue()));
        }
    }

    private void kernel() {
        String version = src.line("/proc/version");
        kv("version", nz(version));
        summary.put("kernel", version == null ? "" : version.replaceAll("^Linux version (\\S+).*?(#.*)$", "$1 $2"));
        String cmdline = src.line("/proc/cmdline");
        if (cmdline != null) for (String w : cmdline.split("\\s+")) {
            int eq = w.indexOf('=');
            if (eq > 0 && red.sensitive(w.substring(0, eq))) red.learn(w.substring(eq + 1));
        }
        kv("cmdline", cmdline == null ? "unreadable" : red.cmdline(cmdline));
        for (String f : new String[] { "/proc/sys/kernel/modules_disabled", "/proc/sys/kernel/kptr_restrict",
                "/proc/sys/kernel/dmesg_restrict", "/proc/sys/kernel/randomize_va_space",
                "/proc/sys/kernel/perf_event_paranoid", "/proc/sys/vm/mmap_min_addr",
                "/sys/devices/system/cpu/present", "/sys/devices/system/cpu/online" })
            kv(f, nz(src.line(f)));
        kv("/proc/config.gz", src.read("/proc/config.gz", 0, 2) == null ? "absent or unreadable" : "present");
        // names only: these parameters reach into TrustZone
        String[] scm = src.list("/sys/module/scm_htc/parameters");
        StringBuilder names = new StringBuilder();
        if (scm != null) for (String n : scm) names.append(n).append(' ');
        kv("scm_htc.parameters", scm == null ? "absent or unreadable" : names.toString().trim());
        String cpu = src.text("/proc/cpuinfo");
        if (cpu != null) {
            List<String> seen = new ArrayList<String>();
            for (String l : cpu.split("\n")) {
                String k = l.split(":")[0].trim();
                if (k.matches("Hardware|Revision|Processor|model name|CPU architecture|CPU part|CPU implementer|Features")
                        && !seen.contains(l)) {
                    seen.add(l);
                    kv("cpuinfo", l.replaceAll("\\s*:\\s*", ": ").trim());
                }
            }
        }
        String mem = src.text("/proc/meminfo");
        if (mem != null) kv("meminfo", mem.split("\n")[0].replaceAll("\\s+", " "));
        kallsyms();
    }

    private void kallsyms() {
        final Map<String, Boolean> have = new LinkedHashMap<String, Boolean>();
        for (String s : SYMBOLS) have.put(s, Boolean.FALSE);
        final long[] count = { 0, 0 };
        final StringBuilder line = new StringBuilder();
        long n = src.stream("/proc/kallsyms", 0, 64L << 20, new Source.Sink() {
            public void put(byte[] b, int len) {
                for (int i = 0; i < len; i++) {
                    if (b[i] != '\n') { line.append((char) (b[i] & 0xff)); continue; }
                    String[] w = line.toString().split("\\s+");
                    line.setLength(0);
                    if (w.length < 3) continue;
                    count[0]++;
                    if (!w[0].matches("0+")) count[1]++;
                    if (have.containsKey(w[2])) have.put(w[2], Boolean.TRUE);
                }
            }
        });
        if (n < 0) { kv("kallsyms", "unreadable"); return; }
        bytesRead += n;
        kv("kallsyms.symbols", Long.toString(count[0]));
        kv("kallsyms.addresses", count[1] > 0 ? "shown" : "hidden");
        StringBuilder yes = new StringBuilder(), no = new StringBuilder();
        for (Map.Entry<String, Boolean> e : have.entrySet())
            (e.getValue() ? yes : no).append(e.getKey()).append(' ');
        kv("kallsyms.present", yes.toString().trim());
        kv("kallsyms.absent", no.toString().trim());
    }

    private void selinux() {
        kv("/sys/fs/selinux/enforce", nz(src.line("/sys/fs/selinux/enforce")));
        kv("/sys/fs/selinux/policyvers", nz(src.line("/sys/fs/selinux/policyvers")));
        kv("/selinux/enforce", nz(src.line("/selinux/enforce")));
        kv("own_context", nz(src.line("/proc/self/attr/current")));
        String self = src.text("/proc/self/status");
        if (self != null) for (String l : self.split("\n")) if (l.startsWith("Uid:")) kv("own_uid", l.substring(4).trim().split("\\s+")[0]);
    }

    private void processes() {
        Map<Integer, Proc> byPid = new TreeMap<Integer, Proc>();
        // an app cannot follow another user's exe link, and newer Android hides the processes too
        String all = src.bulk(Source.Su.PROC_STATUS);
        if (all != null) {
            for (String block : all.split("(?m)^(?=Name:)")) {
                Proc p = status(block);
                if (p != null) byPid.put(p.pid, p);
            }
            String exe = src.bulk(Source.Su.PROC_EXE);
            if (exe != null) {
                Matcher m = Pattern.compile("(?m)^/proc/([0-9]+) .* -> (\\S+)").matcher(exe);
                while (m.find()) { Proc p = byPid.get(Integer.parseInt(m.group(1))); if (p != null) p.exe = m.group(2); }
            }
            String ctx = src.bulk(Source.Su.PROC_CONTEXT);
            if (ctx != null) {
                Matcher m = Pattern.compile("(?m)^/proc/([0-9]+) (\\S+)").matcher(ctx);
                while (m.find()) { Proc p = byPid.get(Integer.parseInt(m.group(1))); if (p != null) p.context = m.group(2).replace("\0", ""); }
            }
        } else {
            String[] l = src.list("/proc");
            if (l != null) for (String n : l) {
                if (!n.matches("[0-9]+")) continue;
                Proc p = status(src.text("/proc/" + n + "/status"));
                if (p == null) continue;
                p.context = src.line("/proc/" + n + "/attr/current");
                p.exe = src.readlink("/proc/" + n + "/exe");
                byPid.put(p.pid, p);
            }
        }
        procs.addAll(byPid.values());
        kv("visible", Integer.toString(procs.size()));
        Proc ss = null;
        for (Proc p : procs) if ("system_server".equals(p.name)) ss = p;
        if (ss != null) {
            kv("system_server", describe(ss) + " sys_module " + (cap(ss.capEff, 16) ? "yes" : "no"));
            Proc z = byPid.get(ss.ppid);
            if (z != null) kv("zygote", describe(z));
        } else {
            kv("system_server", "not visible");
        }
        Proc init = byPid.get(1);
        if (init != null) kv("init", describe(init));
        int n = 0;
        for (Proc p : procs) {
            // kernel threads hang under pid 2 and have no executable
            if (p.uid != 0 || p.pid <= 2 || p.ppid == 2 || p.ppid == 0) continue;
            if (n++ < 120) kv("root_process", describe(p));
        }
    }

    private static Proc status(String s) {
        if (s == null) return null;
        Proc p = new Proc();
        for (String line : s.split("\n")) {
            String[] w = line.split("\\s+");
            if (w.length < 2) continue;
            try {
                if (w[0].equals("Name:")) p.name = line.substring(5).trim();
                else if (w[0].equals("Pid:")) p.pid = Integer.parseInt(w[1]);
                else if (w[0].equals("PPid:")) p.ppid = Integer.parseInt(w[1]);
                else if (w[0].equals("Uid:")) p.uid = Integer.parseInt(w[1]);
                else if (w[0].equals("CapEff:")) p.capEff = w[1];
            } catch (NumberFormatException e) {
                return null;
            }
        }
        return p.pid > 0 && p.name != null ? p : null;
    }

    private static boolean cap(String hex, int bit) {
        try {
            return hex != null && (Long.parseLong(hex, 16) >> bit & 1) != 0;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    private static String describe(Proc p) {
        return "name " + p.name + " pid " + p.pid + " ppid " + p.ppid + " uid " + p.uid + " CapEff " + p.capEff
                + " context " + (p.context == null ? "?" : p.context.replace("\0", "")) + " exe " + (p.exe == null ? "?" : p.exe);
    }

    private void files() {
        List<String> paths = new ArrayList<String>();
        for (String f : FILES) paths.add(f);
        for (Proc p : procs)
            if (p.uid == 0 && p.exe != null && p.exe.matches("/(system|vendor|sbin)/[A-Za-z0-9_./-]+") && !paths.contains(p.exe))
                paths.add(p.exe);
        note("path = ls -l line without the name; size and sha256 of the content when readable");
        for (String path : paths) {
            String meta = src.meta(path);
            if (meta == null) { if (indexOf(FILES, path) >= 0) kv(path, "absent"); continue; }
            String base = path.substring(path.lastIndexOf('/') + 1);
            // old toolbox prints the bare name, newer ls the path it was given
            String m = meta.replaceAll("\\s+\\S*" + Pattern.quote(base) + "( -> .*)?$", "").replaceAll("\\s+", " ");
            int arrow = meta.indexOf(" -> ");
            if (meta.startsWith("l")) { kv(path, m + " ; link to " + (arrow < 0 ? "?" : meta.substring(arrow + 4).trim())); continue; }
            byte[] b = src.read(path, 0, 8 << 20);
            if (b == null) { kv(path, m + " ; not read"); continue; }
            bytesRead += b.length;
            String extra = "";
            if (path.contains("app_process")) {
                StringBuilder imp = new StringBuilder();
                for (String s : new String[] { "sigaction", "signal", "sigprocmask", "bsd_signal" })
                    if (Formats.has(b, "\0" + s + "\0")) imp.append(' ').append(s);
                extra = " ; names" + (imp.length() == 0 ? " none" : imp.toString());
            }
            kv(path, m + " ; bytes " + b.length + " sha256 " + Formats.sha256(b, 0, b.length) + extra);
        }
    }

    private static int indexOf(String[] a, String s) {
        for (int i = 0; i < a.length; i++) if (a[i].equals(s)) return i;
        return -1;
    }

    private void modules() {
        String loaded = src.text("/proc/modules");
        if (loaded == null) kv("/proc/modules", "unreadable");
        else for (String l : loaded.split("\n")) if (l.trim().length() > 0) kv("loaded", l.split("\\s+")[0]);
        int n = 0;
        for (String dir : new String[] { "/system/lib/modules", "/vendor/lib/modules", "/system/vendor/lib/modules", "/lib/modules" }) {
            String[] l = src.list(dir);
            if (l == null) { kv(dir, "absent or unreadable"); continue; }
            kv(dir, l.length + " entries");
            for (String name : l) {
                if (!name.endsWith(".ko") || n++ >= 80) continue;
                byte[] b = src.read(dir + "/" + name, 0, 8 << 20);
                if (b == null) { kv("module", dir + "/" + name + " ; not read"); continue; }
                bytesRead += b.length;
                Formats.Module m = Formats.module(b);
                kv("module", dir + "/" + name + " ; bytes " + b.length + " sha256 " + Formats.sha256(b, 0, b.length)
                        + " ; vermagic \"" + m.vermagic + "\" module_layout " + m.layoutCrc + " this_module " + m.thisModule);
            }
        }
    }

    /* ---------------------------------------------------- partitions */

    private void partitions() {
        Map<String, Part> byDev = new LinkedHashMap<String, Part>();
        String pp = src.text("/proc/partitions");
        if (pp != null) {
            Matcher m = Pattern.compile("(?m)^\\s*\\d+\\s+\\d+\\s+(\\d+)\\s+((?:mmcblk\\d+p|sd[a-z]+)\\d+)\\s*$").matcher(pp);
            while (m.find()) {
                Part p = new Part();
                p.dev = m.group(2);
                p.sectors = Long.parseLong(m.group(1)) * 2;
                byDev.put(p.dev, p);
            }
        } else {
            kv("/proc/partitions", "unreadable");
        }

        List<String> dirs = new ArrayList<String>();
        dirs.add("/dev/block/bootdevice/by-name");
        dirs.add("/dev/block/by-name");
        String[] plat = src.list("/dev/block/platform");
        if (plat != null) for (String x : plat) {
            dirs.add("/dev/block/platform/" + x + "/by-name");
            String[] sub = src.list("/dev/block/platform/" + x);
            if (sub != null) for (String y : sub)
                if (!y.startsWith("by-") && !y.startsWith("mmcblk") && !y.startsWith("sd"))
                    dirs.add("/dev/block/platform/" + x + "/" + y + "/by-name");
        }
        String used = null;
        for (String d : dirs) {
            Map<String, String> links = src.links(d);
            if (links == null || links.isEmpty()) continue;
            if (used == null) used = d;
            for (Map.Entry<String, String> e : links.entrySet()) {
                String dev = e.getValue().substring(e.getValue().lastIndexOf('/') + 1);
                Part p = byDev.get(dev);
                if (p == null) { p = new Part(); p.dev = dev; byDev.put(dev, p); }
                if (p.name == null) { p.name = e.getKey(); p.nameFrom = "by-name"; }
            }
        }
        kv("by-name", used == null ? "none found" : used);

        String emmc = src.text("/proc/emmc");
        if (emmc != null) {
            Matcher m = Pattern.compile("(?m)^(\\S+):\\s+\\S+\\s+\\S+\\s+\"([^\"]*)\"").matcher(emmc);
            while (m.find()) {
                Part p = byDev.get(m.group(1));
                if (p != null && p.name == null) { p.name = m.group(2); p.nameFrom = "proc-emmc"; }
            }
            kv("/proc/emmc", "present");
        }
        String mtd = src.text("/proc/mtd");
        if (mtd != null) for (String l : mtd.split("\n")) kv("/proc/mtd", l.trim());

        for (Part p : byDev.values()) {
            String s = src.line("/sys/class/block/" + p.dev + "/start");
            String z = src.line("/sys/class/block/" + p.dev + "/size");
            try {
                if (s != null) p.start = Long.parseLong(s);
                if (z != null) p.sectors = Long.parseLong(z);
            } catch (NumberFormatException ignore) { }
            parts.add(p);
        }

        int n = 0;
        for (Part p : parts) {
            if (p.dev.startsWith("mmcblk")) {
                String type = src.line("/sys/block/" + p.dev.replaceAll("p\\d+$", "") + "/device/type");
                if (type != null && !type.equals("MMC")) { p.image.detail = "removable card, not read"; p.skip = true; continue; }
            }
            // the first sectors say what a partition is where no name does
            if (p.sectors > 0 && p.sectors <= (1L << 20) && n++ < 120) {
                byte[] h = src.read("/dev/block/" + p.dev, 0, 4096);
                if (h != null) { bytesRead += h.length; p.image = Formats.classify(h); }
                else p.image.detail = "not read";
            }
        }
        note("device = name (where the name is from) ; start sector ; sectors ; what its first bytes are");
        for (Part p : parts)
            kv(p.dev, (p.name == null ? "-" : p.name + " (" + p.nameFrom + ")") + " ; " + p.start + " ; " + p.sectors
                    + " ; " + (p.skip ? "removable card, not read" : p.image.kind == null ? "-" : p.image.kind));
        String mounts = src.text("/proc/mounts");
        if (mounts != null) {
            int k = 0;
            for (String l : mounts.split("\n")) if (l.startsWith("/dev/block/") && k++ < 40) kv("mount", l);
        }
    }

    /* ---------------------------------------------------------- eMMC */

    private void emmc() {
        String[] blocks = src.list("/sys/block");
        if (blocks != null) {
            StringBuilder sb = new StringBuilder();
            for (String b : blocks) if (!b.startsWith("loop") && !b.startsWith("ram") && !b.startsWith("zram") && !b.startsWith("dm-")) sb.append(b).append(' ');
            kv("block_devices", sb.toString().trim());
        }
        String disk = null;
        if (blocks != null) for (String b : blocks) {
            if (b.matches("sd[a-z]")) {
                String d = "/sys/block/" + b + "/device/";
                kv(b, "vendor " + dash(src.line(d + "vendor")) + " model " + dash(src.line(d + "model")) + " rev "
                        + dash(src.line(d + "rev")) + " sectors " + dash(src.line("/sys/block/" + b + "/size")));
            }
            // an SD card can be mmcblk0 where the built-in storage is UFS
            if (disk == null && b.matches("mmcblk\\d+") && "MMC".equals(src.line("/sys/block/" + b + "/device/type"))) disk = b;
        }
        if (disk == null) { kv("emmc", "none found"); return; }
        kv("disk", disk);
        String base = "/sys/block/" + disk + "/device/";
        // "cid" and "serial" identify the one card and are left alone
        for (String a : new String[] { "name", "manfid", "oemid", "date", "fwrev", "hwrev", "prv", "rev", "type",
                "erase_size", "preferred_erase_size", "enhanced_area_size", "raw_rpmb_size_mult" }) {
            String v = src.line(base + a);
            if (v != null) kv(a, v);
        }
        kv("sectors", nz(src.line("/sys/block/" + disk + "/size")));
        summary.put("emmc", dash(src.line(base + "name")) + " manfid " + dash(src.line(base + "manfid")));
        String csd = src.line(base + "csd");
        if (csd != null && csd.matches("[0-9a-fA-F]{32}")) {
            kv("csd", csd);
            kv("csd.erase_group_bytes", Long.toString(Formats.csdEraseGroup(csd)));
            kv("csd.wp_group_bytes", Long.toString(Formats.csdEraseGroup(csd) * (Formats.csdBits(csd, 32, 5) + 1)));
            kv("csd.wp_grp_enable", Integer.toString(Formats.csdBits(csd, 31, 1)));
            kv("csd.perm_write_protect", Integer.toString(Formats.csdBits(csd, 13, 1)));
            kv("csd.tmp_write_protect", Integer.toString(Formats.csdBits(csd, 12, 1)));
        }

        String link = src.readlink("/sys/block/" + disk + "/device");
        String card = link == null ? null : link.substring(link.lastIndexOf('/') + 1);
        if (card == null || !card.matches("mmc\\d+:[0-9a-fA-F]+")) { kv("card", "not resolved"); return; }
        String host = card.substring(0, card.indexOf(':'));
        kv("card", card);
        String hostDev = "/sys/class/mmc_host/" + host + "/device";
        String hl = src.readlink(hostDev);
        emmcHostDev = hl == null ? null : hl.substring(hl.lastIndexOf('/') + 1);
        kv("host", host + " -> " + emmcHostDev);
        String drv = src.readlink(hostDev + "/driver");
        kv("host.driver", drv == null ? "not resolved" : drv.substring(drv.lastIndexOf('/') + 1));
        String ue = src.text(hostDev + "/uevent");
        if (ue != null) for (String l : ue.split("\n")) if (l.trim().length() > 0) kv("host.uevent", l.trim());

        String dbg = "/sys/kernel/debug/" + host;
        String ios = src.text(dbg + "/ios");
        if (ios != null) for (String l : ios.split("\n")) if (l.trim().length() > 0) kv("ios", l.trim().replaceAll("\\s+", " "));
        String hex = src.text(dbg + "/" + card + "/ext_csd");
        byte[] e = Formats.extCsd(hex);
        if (e == null) { kv("ext_csd", "unreadable (needs root and debugfs)"); return; }
        kv("ext_csd.printed", Formats.extCsdOrder(hex, e));
        kv("ext_csd.rev", Integer.toString(e[192] & 0xff));
        String wps = Formats.userWp(e[171] & 0xff);
        kv("ext_csd.user_wp", wps);
        summary.put("emmc_user_wp", wps);
        kv("ext_csd.class_6_ctrl", Integer.toString(e[59] & 0xff));
        kv("ext_csd.boot_wp", Formats.bootWp(e[173] & 0xff));
        kv("ext_csd.boot_wp_status", String.format(Locale.US, "0x%02x", e[174] & 0xff));
        kv("ext_csd.rst_n_function", Integer.toString(e[162] & 0xff));
        kv("ext_csd.erase_group_def", Integer.toString(e[175] & 0xff));
        kv("ext_csd.partition_config", String.format(Locale.US, "0x%02x", e[179] & 0xff));
        kv("ext_csd.partitioning_support", String.format(Locale.US, "0x%02x", e[160] & 0xff));
        kv("ext_csd.partitions_attribute", String.format(Locale.US, "0x%02x", e[156] & 0xff));
        kv("ext_csd.partition_setting_completed", Integer.toString(e[155] & 0xff));
        note("erase_group_def 1: the two group sizes here count; 0: those of csd");
        kv("ext_csd.hc_erase_grp_size", Integer.toString(e[224] & 0xff));
        kv("ext_csd.hc_wp_grp_size", Integer.toString(e[221] & 0xff));
        kv("ext_csd.erase_group_bytes", Long.toString(524288L * (e[224] & 0xff)));
        kv("ext_csd.wp_group_bytes", Long.toString(524288L * (e[224] & 0xff) * (e[221] & 0xff)));
        kv("ext_csd.erase_timeout_mult", Integer.toString(e[223] & 0xff));
        kv("ext_csd.erased_mem_cont", Integer.toString(e[181] & 0xff));
        kv("ext_csd.firmware_version", Formats.hex(e, 254, 8));
        kv("ext_csd.sec_count", Long.toString(Formats.u32(e, 212)));
        kv("ext_csd.cache_ctrl", Integer.toString(e[33] & 0xff));
        kv("ext_csd.power_off_notification", Integer.toString(e[34] & 0xff));
        kv("ext_csd.bkops_en", Integer.toString(e[163] & 0xff));
        kv("ext_csd.cmdq_support", Integer.toString(e[308] & 0xff));
        kv("ext_csd.cmdq_mode_en", Integer.toString(e[15] & 0xff));
    }

    private void regulators() {
        String[] l = src.list("/sys/class/regulator");
        if (l == null) { kv("/sys/class/regulator", "unreadable"); return; }
        List<String> eMmc = new ArrayList<String>();
        for (String n : l) {
            String d = "/sys/class/regulator/" + n + "/";
            String name = src.line(d + "name");
            if (name == null) continue;
            StringBuilder c = new StringBuilder();
            String[] entries = src.list("/sys/class/regulator/" + n);
            if (entries != null) for (String x : entries) {
                // a consumer shows as a link named <device>-<supply>
                if (x.indexOf('-') < 0 || x.equals("power")) continue;
                c.append(' ').append(x);
                if (emmcHostDev != null && x.startsWith(emmcHostDev + "-") && !eMmc.contains(name)) eMmc.add(name + " (" + x + ")");
            }
            kv(n, "name " + name + " state " + dash(src.line(d + "state")) + " type " + dash(src.line(d + "type")) + " users "
                    + dash(src.line(d + "num_users")) + " microvolts " + dash(src.line(d + "microvolts")) + " consumers" + (c.length() == 0 ? " -" : c));
        }
        for (String s : eMmc) kv("emmc_supply", s);
        if (!eMmc.isEmpty()) summary.put("emmc_supply", eMmc.toString());

        String key = emmcHostDev == null ? "\0" : emmcHostDev;
        String sum = src.text("/sys/kernel/debug/regulator/regulator_summary");
        if (sum != null) for (String s : sum.split("\n")) if (interesting(s, key)) kv("regulator_summary", s.trim().replaceAll("\\s+", " "));
        String[] dbg = src.list("/sys/kernel/debug/regulator");
        String bulk = src.bulk(Source.Su.REGULATOR_CONSUMERS);
        if (bulk != null) {
            for (String block : bulk.split("(?m)^== ")) {
                String[] lines = block.split("\n");
                for (int i = 1; i < lines.length; i++)
                    if (interesting(lines[i], key)) kv("debugfs_consumer", lines[0].substring(lines[0].lastIndexOf('/') + 1) + " : " + lines[i].trim().replaceAll("\\s+", " "));
            }
        } else if (dbg != null) {
            for (String n : dbg) {
                String c = src.text("/sys/kernel/debug/regulator/" + n + "/consumers");
                if (c != null) for (String s : c.split("\n")) if (interesting(s, key)) kv("debugfs_consumer", n + " : " + s.trim().replaceAll("\\s+", " "));
            }
        } else {
            kv("debugfs", "unreadable (needs root)");
        }
    }

    private static boolean interesting(String line, String hostDev) {
        String s = line.toLowerCase(Locale.US);
        return s.contains(hostDev.toLowerCase(Locale.US)) || s.contains("sdc") || s.contains("mmc") || s.contains("sdhc") || s.contains("ufs");
    }

    /* -------------------------------------------------------- images */

    private void images() {
        for (Part p : parts) {
            String k = p.image.kind;
            if (k == null) continue;
            String id = p.dev + (p.name == null ? "" : "/" + p.name);
            if (log != null) log.log("  " + id + " (" + k + ")");
            try {
                if (k.equals("pgfs")) pgfs(p, id);
                else if (k.equals("board_info")) boardInfo(p, id);
                else if (k.equals("android")) android(p, id);
                else bootStage(p, id);
            } catch (Throwable e) {
                kv(id + ".error", e.toString());
            }
        }
        compareCopies();
    }

    private void boardInfo(Part p, String id) {
        byte[] b = src.read("/dev/block/" + p.dev, 0, 512);
        if (b == null || b.length < 0x1c) return;
        String cid = Formats.cstr(b, 0x14, 8);
        kv(id + ".cid", cid.matches("[A-Za-z0-9_]{8}") ? cid : "not text");
    }

    private void bootlog() {
        note("lines of the last start's log that name write protection, the security flag or a boot stage");
        boolean any = false;
        for (String f : new String[] { "/proc/last_kmsg", "/sys/fs/pstore/console-ramoops", "/sys/fs/pstore/console-ramoops-0" }) {
            byte[] b = src.read(f, 0, 4 << 20);
            if (b == null) continue;
            any = true;
            bytesRead += b.length;
            kv(f, b.length + " bytes");
            List<String> out = new ArrayList<String>();
            for (String line : Formats.latin1(b, 0, b.length).split("\n")) {
                String low = line.toLowerCase(Locale.US).replace(KEYCARD, "");
                boolean keep = false;
                for (String k : BOOTLOG_KEEP) if (line.contains(k)) keep = true;
                for (String k : BOOTLOG_DROP) if (low.contains(k)) keep = false;
                String t = line.replaceAll("[^\\x20-\\x7e]", " ").trim();
                if (keep && t.length() < 240 && !out.contains(t) && out.size() < 150) out.add(t);
            }
            for (String t : out) kv("line", red.text(t));
        }
        if (!any) kv("log", "none readable");
    }

    private void pgfs(Part p, String id) {
        String dev = "/dev/block/" + p.dev;
        byte[] h = src.read(dev, 0, 512);
        long slots = Formats.u32(h, 8), count = Formats.u32(h, 16), grp = Formats.u32(h, 20), blk = Formats.u32(h, 24);
        kv(id + ".pgfs", "slots " + slots + " items " + count + " group " + grp + " block " + blk);
        if (slots == 0 || slots > 255 || count > slots) return;
        long base = (slots + 1) * 0x400;
        byte[] dir = src.read(dev, 0, (int) base);
        if (dir == null || dir.length < base) { kv(id + ".pgfs.directory", "short read"); return; }
        bytesRead += dir.length;
        for (int i = 0; i < count; i++) {
            int e = 0x400 + i * 0x400;
            String name = Formats.cstr(dir, e, 0x20);
            long size = Formats.u32(dir, e + 0x20), stored = Formats.u32(dir, e + 0x24), flags = Formats.u32(dir, e + 0x28);
            int n = (int) Formats.u32(dir, e + 0x2c);
            long off;
            int hl;
            String ext = "inline";
            if ((flags & 1) == 0) {
                off = e + 0x30;
                hl = 0x30;
            } else {
                if (n < 1 || n > 0x1e0) { kv(id + ".item." + i, name + " ; odd extent count " + n); continue; }
                ext = Formats.hex(dir, e + 0x30, 2 * n);
                int x0 = dir[e + 0x30] & 0xff, x1 = dir[e + 0x31] & 0xff;
                if (x1 == 0x80 && n >= 2) off = base + (dir[e + 0x32] & 0xff) * grp + (dir[e + 0x33] & 0xff) * blk;
                else if (x1 == 0xff) off = base + x0 * grp;
                else off = base + x0 * grp + x1 * blk;
                hl = (n + 24) * 2;
            }
            kv(id + ".item." + i, name + " ; size " + size + " flags 0x" + Long.toHexString(flags) + " extents " + ext
                    + " offset 0x" + Long.toHexString(off));
            // only these two items are opened: the others hold SIM-lock data
            if (name.equals("sec_recovery")) { securityCopy(p, off, size); continue; }
            if (!name.equals("security") || size < 8 || size > 65536) continue;
            byte[] data = src.read(dev, off, (int) size);
            if (data == null || data.length < size) { kv("security", "item not read"); continue; }
            bytesRead += data.length;
            long level = Formats.u32(data, 0), lock = Formats.u32(data, 4);
            String ls = Formats.level(level), ks = Formats.lock(lock);
            kv("security.partition", p.dev + " offset 0x" + Long.toHexString(off) + " size " + size);
            kv("security.secure_flag", level + " (" + ls + ")");
            kv("security.bl_magic", Formats.hex32(lock) + " (" + ks + ")");
            byte[] entry = new byte[hl];
            System.arraycopy(dir, e, entry, 0, hl);
            entry[0x24] = entry[0x25] = entry[0x26] = entry[0x27] = 0;
            int c = Formats.crcRaw(entry, 0, hl, Formats.crcRaw(data, 0, (int) size, 0));
            kv("security.checksum", "stored " + Formats.hex32(stored) + " computed " + Formats.hex32(c)
                    + ((stored & 0xffffffffL) == (c & 0xffffffffL) ? " true" : " differs (or this build keeps none)"));
            if (size >= Formats.RECORD) {
                record = data;
                kv("security.record_crc", Formats.recordCrc(data) ? "true" : "differs (or this build keeps none)");
            }
            summary.put("security", ls + ", " + ks);
        }
    }

    /** The second copy of the security record, which some bootloaders keep encrypted in another partition. */
    private void securityCopy(Part p, long off, long size) {
        kv("security_copy.partition", p.dev + " offset 0x" + Long.toHexString(off) + " size " + size);
        byte[] b = size < Formats.RECORD ? null : src.read("/dev/block/" + p.dev, off, Formats.RECORD);
        if (b == null || b.length < Formats.RECORD) { kv("security_copy.content", "not read"); return; }
        bytesRead += b.length;
        boolean blank = true;
        for (byte x : b) if (x != b[0] || x != 0 && x != (byte) 0xff) blank = false;
        if (blank) { kv("security_copy.content", "blank"); summary.put("security_copy", "blank"); return; }
        if (log != null) log.log("  opening the second copy of the security record");
        String how = "plain, record_crc true";
        if (!Formats.recordCrc(b)) {
            how = "encrypted, record_crc true";
            try {
                b = Formats.openCopy(b);
            } catch (GeneralSecurityException e) {
                kv("security_copy.error", e.toString());
                b = null;
            }
        }
        if (b == null) {
            kv("security_copy.content", "data that does not open with the key this app has");
            summary.put("security_copy", "not readable");
            return;
        }
        copy = b;
        long level = Formats.u32(b, 0), lock = Formats.u32(b, 4);
        kv("security_copy.content", how);
        kv("security_copy.secure_flag", level + " (" + Formats.level(level) + ")");
        kv("security_copy.bl_magic", Formats.hex32(lock) + " (" + Formats.lock(lock) + ")");
        summary.put("security_copy", Formats.level(level) + ", " + Formats.lock(lock));
    }

    /** Whether the two copies hold the same, and if not, where they differ; no other byte of them is shown. */
    private void compareCopies() {
        if (record == null || copy == null) return;
        StringBuilder d = new StringBuilder();
        boolean rest = false;
        if (Formats.u32(record, 0) != Formats.u32(copy, 0)) d.append(" secure_flag");
        if (Formats.u32(record, 4) != Formats.u32(copy, 4)) d.append(" bl_magic");
        for (int i = 8; i < Formats.RECORD; i++) if (record[i] != copy[i]) rest = true;
        if (rest) d.append(" other_bytes");
        String s = d.length() == 0 ? "same" : "differ in" + d;
        kv("security_copy.compared", s);
        summary.put("security_copy", summary.get("security_copy") + " ; the two copies " + (d.length() == 0 ? "are the same" : s));
    }

    private void bootStage(Part p, String id) {
        String dev = "/dev/block/" + p.dev;
        long len = p.image.length;
        if (p.image.kind.startsWith("elf")) {
            byte[] h = src.read(dev, 0, 65536);
            len = h == null ? -1 : Formats.elfEnd(h);
        }
        long cap = Math.min(p.sectors * 512, 16L << 20);
        if (len <= 0 || len > cap) { kv(id, p.image.kind + " ; " + p.image.detail + " ; length " + len + " not usable"); return; }
        byte[] b = src.read(dev, 0, (int) len);
        if (b == null || b.length < len) { kv(id, p.image.kind + " ; short read"); return; }
        bytesRead += b.length;
        String sha = Formats.sha256(b, 0, b.length);
        kv(id, p.image.kind + " ; " + p.image.detail + " ; bytes " + len + " sha256 " + sha);
        for (String[] k : KNOWN) if (k[0].equals(sha)) {
            kv(id + ".known", k[1]);
            if (k[1].startsWith("tz")) summary.put("tz", k[1] + " (already analysed)");
        }
        for (String s : Formats.strings(b, VERSION_KEYS, 10)) kv(id + ".version", s);
        StringBuilder f = new StringBuilder();
        for (String s : FEATURES) if (Formats.has(b, s)) f.append(f.length() == 0 ? "" : ", ").append(s);
        kv(id + ".mentions", f.length() == 0 ? "-" : f.toString());
        // HTC puts a version tag behind some images; the root shell reads whole sectors
        long from = len - len % 512;
        byte[] tail = src.read(dev, from, 1024);
        if (tail != null && tail.length > len - from) {
            int at = (int) (len - from);
            String tag = Formats.run(tail, at, 64);
            if (tag.length() >= 4) kv(id + ".tag", tag);
            boolean blank = true;
            for (int i = at + (tag.length() >= 4 ? tag.length() : 0); i < tail.length; i++)
                if (tail[i] != 0 && tail[i] != (byte) 0xff) blank = false;
            kv(id + ".after", blank ? "blank" : "data");
        }
    }

    private void android(Part p, String id) {
        String dev = "/dev/block/" + p.dev;
        long len = p.image.sigPrefix + p.image.length;
        if (len + 256 > p.sectors * 512 || len > (256L << 20)) { kv(id, "android ; " + p.image.detail + " ; length " + len + " not usable"); return; }
        final MessageDigest whole = Formats.sha256(), plus = Formats.sha256();
        final long[] left = { len };
        long n = src.stream(dev, 0, (len + 256 + 4095) / 4096 * 4096, new Source.Sink() {
            long seen;
            public void put(byte[] b, int c) {
                int a = (int) Math.max(0, Math.min(c, left[0] - seen));
                int e = (int) Math.max(0, Math.min(c, left[0] + 256 - seen));
                whole.update(b, 0, a);
                plus.update(b, 0, e);
                seen += c;
            }
        });
        if (n < len + 256) { kv(id, "android ; " + p.image.detail + " ; short read"); return; }
        bytesRead += n;
        byte[] w = whole.digest(), q = plus.digest();
        // HTC's signature is 256 bytes in front of the image on some phones and behind it on others
        kv(id, "android ; signature in front " + (p.image.sigPrefix > 0 ? "yes" : "no") + " ; " + red.cmdline(p.image.detail)
                + " ; bytes " + len + " sha256 " + Formats.hex(w, 0, 32)
                + (p.image.sigPrefix > 0 ? "" : " ; with the 256 bytes after it sha256 " + Formats.hex(q, 0, 32)));
    }

    /* ----------------------------------------------------------- raw */

    private void raw() {
        note("first 512 bytes of each partition up to 64 MiB that was not recognised; xx = redacted");
        for (Part p : parts) {
            if (p.skip || p.image.kind != null || p.sectors <= 0 || p.sectors > 131072) continue;
            byte[] b = src.read("/dev/block/" + p.dev, 0, 512);
            if (b == null) continue;
            boolean blank = true;
            for (byte x : b) if (x != 0 && x != (byte) 0xff) blank = false;
            if (blank) { kv(p.dev, "blank"); continue; }
            boolean[] m = red.mask(b);
            for (int i = 0; i < b.length; i += 32) {
                StringBuilder hex = new StringBuilder(), asc = new StringBuilder();
                for (int j = i; j < i + 32 && j < b.length; j++) {
                    int c = b[j] & 0xff;
                    hex.append(m[j] ? "xx" : String.format(Locale.US, "%02x", c));
                    asc.append(m[j] ? 'x' : c >= 0x20 && c < 0x7f ? (char) c : '.');
                }
                kv(p.dev + String.format(Locale.US, ".%03x", i), hex + " |" + asc + "|");
            }
        }
    }
}
