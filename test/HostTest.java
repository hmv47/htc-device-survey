package org.htcsurvey;

import java.io.File;
import java.io.FileOutputStream;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Map;
import java.util.Random;
import java.util.zip.CRC32;

/** The root-shell reader against plain file reads, on the machine the test runs on. */
public final class HostTest {
    private static int failed;

    private static void ok(boolean c, String what) {
        System.out.println((c ? "ok   " : "FAIL ") + what);
        if (!c) failed++;
    }

    public static void main(String[] a) throws Exception {
        File dir = new File(a[0]);
        byte[] data = new byte[3 << 20];
        new Random(1).nextBytes(data);
        File f = new File(dir, "blob.bin");
        FileOutputStream os = new FileOutputStream(f);
        os.write(data);
        os.close();
        String path = f.getPath();

        Source d = new Source.Direct("");
        // "sh" stands in for su: the commands are the same, only the user differs
        Source.Su s = new Source.Su(new String[] { "sh" });
        long[][] cuts = { { 0, 100 }, { 0, 70000 }, { 512, 700 }, { 4096, 10000 }, { 1 << 20, 1 << 20 }, { (3 << 20) - 512, 512 } };
        for (long[] c : cuts) {
            byte[] x = d.read(path, c[0], (int) c[1]), y = s.read(path, c[0], (int) c[1]);
            ok(x != null && Arrays.equals(x, y) && x.length == c[1], "read " + c[0] + "+" + c[1]);
        }
        ok(s.read(path, 100, 10) == null, "unaligned root read refused");
        ok(s.read(path + ";id", 0, 10) == null && s.read("relative", 0, 10) == null, "unsafe path refused");
        ok(s.read(path + ".none", 0, 10) == null && d.read(path + ".none", 0, 10) == null, "missing file");
        final long[] n = { 0, 0 };
        long g = s.stream(path, 4096, 2 << 20, new Source.Sink() { public void put(byte[] b, int c) { n[0] += c; } });
        long h = d.stream(path, 4096, 2 << 20, new Source.Sink() { public void put(byte[] b, int c) { n[1] += c; } });
        ok(g == (2 << 20) && h == g && n[0] == g && n[1] == g, "stream " + g);

        new File(dir, "sub").mkdir();
        java.nio.file.Files.createSymbolicLink(new File(dir, "sub/l1").toPath(), new File("../blob.bin").toPath());
        java.nio.file.Files.createSymbolicLink(new File(dir, "sub/l2").toPath(), new File("/proc/version").toPath());
        String sub = dir.getPath() + "/sub";
        ok(Arrays.equals(d.list(sub), s.list(sub)) && d.list(sub).length == 2, "list");
        Map<String, String> ld = d.links(sub), ls = s.links(sub);
        ok(ld.keySet().equals(ls.keySet()) && ls.get("l1").equals("../blob.bin") && ld.get("l1").endsWith("/blob.bin"), "links");
        ok("/proc/version".equals(s.readlink(sub + "/l2")) && "/proc/version".equals(d.readlink(sub + "/l2")), "readlink");
        ok(d.readlink(path) == null && s.readlink(path) == null, "readlink of a plain file");
        ok(s.meta(path).startsWith("-") && d.meta(path).equals(s.meta(path)), "meta");
        ok(d.meta(path + ".none") == null && s.meta(path + ".none") == null, "meta of a missing file");
        String st = s.bulk(Source.Su.PROC_STATUS);
        ok(st != null && st.contains("Name:") && st.contains("CapEff:"), "bulk status");
        String ex = s.bulk(Source.Su.PROC_EXE);
        ok(ex != null && java.util.regex.Pattern.compile("(?m)^/proc/[0-9]+ .* -> /\\S+").matcher(ex).find(), "bulk exe");

        Source.Layered l = new Source.Layered(d, s);
        ok(l.read(path + ".none", 0, 10) == null && l.fallbacks == 0, "no root shell for a file that is not there");
        ok(Arrays.equals(l.read(path, 0, 100), d.read(path, 0, 100)) && l.fallbacks == 0, "layered read stays direct");
        Source.Layered none = new Source.Layered(d, null);
        ok(none.read(path + ".none", 0, 10) == null && none.bulk(0) == null, "layered without root");

        CRC32 c = new CRC32();
        c.update(data, 0, 4096);
        ok((Formats.crcRaw(data, 0, 4096, 0xffffffff) ^ 0xffffffff) == (int) c.getValue(), "crc");
        ok(Formats.classify(new byte[4096]).kind == null && Formats.classify(null).kind == null, "classify blank");

        // what the HTC 10 Lifestyle's card reads, and the bit that switches power-on protection off
        ok(Formats.userWp(0x10).equals("0x10 US_PERM_WP_DIS") && Formats.userWp(0x09).equals("0x09 US_PWR_WP_EN US_PWR_WP_DIS")
                && Formats.userWp(0).equals("0x00") && Formats.bootWp(0x41).equals("0x41 B_PWR_WP_EN B_PWR_WP_DIS"), "write-protection bits");
        ok(Survey.codename("HTC", "htc_himauhl").equals("himauhl") && Survey.codename("htc", "HTC_M8WHL").equals("m8whl")
                && Survey.codename("HTC", "shooteru").equals("shooteru") && Survey.codename("HTC", "htc_m8qlul").equals("m8qlul")
                && Survey.codename("samsung", "a3ulte").equals("a3ulte") && Survey.codename("", "").equals(""), "codename");
        HashSet<String> seen = new HashSet<String>();
        boolean form = true;
        for (String[] k : Survey.KNOWN) form &= k.length == 2 && k[0].matches("[0-9a-f]{64}") && k[1].startsWith("tz of ") && seen.add(k[0]) && seen.add(k[1]);
        for (String k : Survey.SYMBOLS) form &= k.matches("\\w+") && seen.add(k);
        for (String k : Survey.FEATURES) form &= seen.add(k);
        ok(form, "lists: well formed, nothing twice");

        Redactor r = new Redactor(true);
        r.learn("ABC123SERIAL");
        ok(r.text("x ABC123SERIAL y 356938035643809 z 00:11:22:aa:bb:cc").equals("x <redacted> y <redacted> z <redacted>"), "redact text");
        String hash = "1febad7184c0e9d97ea805642828a25620cd553a90afabe2bd487e5a4700e4f7 12345678901234567890";
        ok(r.known(hash).equals(hash), "hashes kept");
        ok(r.value("ro.serialno", "zzz").equals(Redactor.MARK) && r.value("ro.product.model", "HTC One").equals("HTC One"), "redact keys");
        ok(new Redactor(false).text("356938035643809").equals("356938035643809"), "redaction off");

        System.out.println(failed == 0 ? "host: all ok" : "host: " + failed + " failed");
        System.exit(failed == 0 ? 0 : 1);
    }
}
