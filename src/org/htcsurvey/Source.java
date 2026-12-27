package org.htcsurvey;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Read-only access to files, directories and symbolic links. Every way this
 * app touches the device goes through one of the two implementations below,
 * and neither has a method that writes.
 */
abstract class Source {
    interface Sink { void put(byte[] b, int n); }

    /** Up to len bytes from offset off; null when the file cannot be read. */
    abstract byte[] read(String path, long off, int len);

    /** Feeds len bytes from offset off to the sink; bytes delivered, -1 on failure. */
    abstract long stream(String path, long off, long len, Sink sink);

    /** Names in a directory, sorted; null when it cannot be listed. */
    abstract String[] list(String dir);

    /** Symbolic links in a directory, name to target; null when it cannot be listed. */
    abstract Map<String, String> links(String dir);

    /** Target of one symbolic link; null when it is none or cannot be read. */
    abstract String readlink(String path);

    /** The "ls -l" line of one file (type, mode, owner, size); null when it cannot be had. */
    abstract String meta(String path);

    /** One of the fixed many-file reads of Su.BULK; null where files are read one by one. */
    String bulk(int which) { return null; }

    void close() { }

    static final int TEXT_MAX = 8 << 20;

    String text(String path) {
        byte[] b = read(path, 0, TEXT_MAX);
        return b == null ? null : Formats.latin1(b, 0, b.length);
    }

    /** First line, trimmed; null when unreadable. */
    String line(String path) {
        String t = text(path);
        if (t == null) return null;
        int nl = t.indexOf('\n');
        return (nl < 0 ? t : t.substring(0, nl)).replace('\0', ' ').trim();
    }

    /** Paths handed to a shell hold nothing a shell could act on. */
    static boolean safe(String path) {
        return path != null && path.startsWith("/") && path.matches("[A-Za-z0-9_.:/@+,=-]+");
    }

    /* ---------------------------------------------------------------- */

    /** java.io on the files themselves; prefix moves the root for host tests. */
    static final class Direct extends Source {
        private final String prefix;

        Direct(String prefix) { this.prefix = prefix == null ? "" : prefix; }

        @Override byte[] read(String path, long off, int len) {
            final ByteArrayOutputStream bos = new ByteArrayOutputStream();
            long n = stream(path, off, len, new Sink() {
                public void put(byte[] b, int c) { bos.write(b, 0, c); }
            });
            return n < 0 ? null : bos.toByteArray();
        }

        @Override long stream(String path, long off, long len, Sink sink) {
            RandomAccessFile f = null;
            try {
                f = new RandomAccessFile(prefix + path, "r");
                if (off > 0) f.seek(off);
                byte[] buf = new byte[65536];
                long done = 0;
                while (done < len) {
                    int n = f.read(buf, 0, (int) Math.min(buf.length, len - done));
                    if (n <= 0) break;
                    sink.put(buf, n);
                    done += n;
                }
                return done;
            } catch (Exception e) {
                return -1;
            } finally {
                try { if (f != null) f.close(); } catch (Exception ignore) { }
            }
        }

        @Override String[] list(String dir) {
            String[] l = new File(prefix + dir).list();
            if (l != null) Arrays.sort(l);
            return l;
        }

        @Override Map<String, String> links(String dir) {
            String[] l = list(dir);
            if (l == null) return null;
            Map<String, String> m = new LinkedHashMap<String, String>();
            for (String n : l) {
                String t = readlink(dir + "/" + n);
                if (t != null) m.put(n, t);
            }
            return m;
        }

        @Override String meta(String path) {
            // old toolbox ls answers a missing file with a message and status 0
            if (!safe(path) || !new File(prefix + path).exists()) return null;
            try {
                Process p = new ProcessBuilder("ls", "-l", prefix + path).redirectErrorStream(true).start();
                p.getOutputStream().close();
                ByteArrayOutputStream bos = new ByteArrayOutputStream();
                InputStream is = p.getInputStream();
                byte[] buf = new byte[4096];
                int n;
                while ((n = is.read(buf)) > 0) bos.write(buf, 0, n);
                if (p.waitFor() != 0) return null;
                String s = bos.toString("UTF-8").trim();
                return s.length() == 0 || s.indexOf('\n') >= 0 ? null : s;
            } catch (Exception e) {
                return null;
            }
        }

        @Override String readlink(String path) {
            String raw = Links.read(prefix + path);
            if (raw != null) return raw;
            try {
                File f = new File(prefix + path);
                // resolve the directory first so that only the last component decides
                File parent = f.getParentFile();
                String abs = (parent == null ? "" : parent.getCanonicalPath()) + "/" + f.getName();
                String canon = f.getCanonicalPath();
                if (canon.equals(abs)) return null;
                String p = new File(prefix.length() == 0 ? "/" : prefix).getCanonicalPath();
                if (prefix.length() > 0 && canon.startsWith(p)) canon = canon.substring(p.length());
                return canon;
            } catch (Exception e) {
                return null;
            }
        }
    }

    /**
     * readlink(2) by whichever class this runtime has: java.nio.file from
     * Android 8, android.system.Os from 5, libcore's Os before that.
     */
    static final class Links {
        private static java.lang.reflect.Method nio, toPath, os;
        private static Object osObject;

        static {
            try {
                Class<?> path = Class.forName("java.nio.file.Path");
                toPath = File.class.getMethod("toPath");
                nio = Class.forName("java.nio.file.Files").getMethod("readSymbolicLink", path);
            } catch (Throwable t) {
                nio = null;
            }
            if (nio == null) {
                try {
                    os = Class.forName("android.system.Os").getMethod("readlink", String.class);
                } catch (Throwable t) {
                    try {
                        osObject = Class.forName("libcore.io.Libcore").getField("os").get(null);
                        os = Class.forName("libcore.io.Os").getMethod("readlink", String.class);
                    } catch (Throwable u) {
                        os = null;
                    }
                }
            }
        }

        static String read(String path) {
            try {
                if (nio != null) return String.valueOf(nio.invoke(null, toPath.invoke(new File(path))));
                if (os != null) return (String) os.invoke(osObject, path);
            } catch (Throwable t) {
                // not a link, or not ours to read
            }
            return null;
        }
    }

    /* ---------------------------------------------------------------- */

    /**
     * The same reads through a root shell, for files the app's own user may
     * not open. The complete set of commands it can send:
     *
     *   id
     *   cat PATH
     *   ls PATH/
     *   ls -l PATH
     *   ls -l PATH/
     *   dd if=PATH bs=N skip=N count=N
     *   and the four lines of BULK, as they stand
     *
     * each followed by "2>/dev/null", "echo" and "echo MARK" to find where its
     * output ends, and one "exit" when the survey is over. PATH passes safe()
     * first. Nothing else is ever written to the shell.
     */
    static final class Su extends Source {
        static final int PROC_STATUS = 0, PROC_EXE = 1, PROC_CONTEXT = 2, REGULATOR_CONSUMERS = 3;

        /** One shell instead of one per process or regulator. */
        static final String[] BULK = {
            "cat /proc/[0-9]*/status",
            // old toolbox ls prints the bare name "exe", so the process goes in front
            "for p in /proc/[0-9]*; do echo \"$p $(ls -l $p/exe)\"; done",
            "for p in /proc/[0-9]*; do echo \"$p $(cat $p/attr/current)\"; done",
            "for d in /sys/kernel/debug/regulator/*; do echo \"== $d\"; cat $d/consumers; done",
        };

        private final String[] argv;
        private final String mark = "--end-" + Long.toHexString(new java.util.Random().nextLong()) + Long.toHexString(System.nanoTime()) + "--";
        private Process proc;
        int commands;

        @Override String bulk(int which) {
            byte[] r = exec(BULK[which], 4 << 20, 60);
            return r == null || r.length == 0 ? null : Formats.latin1(r, 0, r.length);
        }

        @Override String meta(String path) {
            if (!safe(path)) return null;
            byte[] r = exec("ls -l " + path, 4096, 30);
            if (r == null || r.length == 0) return null;
            String s = Formats.latin1(r, 0, r.length).trim();
            return s.indexOf('\n') >= 0 ? null : s;
        }

        Su(String[] argv) { this.argv = argv; }

        /** A shell that answers "id" with uid 0, or null. */
        static Su find() {
            String[][] tries = { { "su" }, { "/system/xbin/su" }, { "/system/bin/su" },
                    { "/sbin/su" }, { "/su/bin/su" } };
            for (String[] t : tries) {
                Su s = of(t);
                if (s != null) return s;
            }
            return null;
        }

        /** The shell that program gives, when it answers "id" with uid 0. */
        static Su of(String[] argv) {
            Su s = new Su(argv);
            byte[] r = s.exec("id", 4096, 40);
            if (r != null && Formats.latin1(r, 0, r.length).contains("uid=0")) return s;
            s.close();
            return null;
        }

        byte[] exec(String command, final long max, int seconds) {
            return exec(command, max, seconds, null);
        }

        private boolean start() {
            close();
            try {
                proc = new ProcessBuilder(argv).start();
                drain(proc.getErrorStream());
                return true;
            } catch (Exception e) {
                proc = null;
                return false;
            }
        }

        @Override void close() {
            if (proc == null) return;
            try {
                proc.getOutputStream().write("exit\n".getBytes("UTF-8"));
                proc.getOutputStream().close();
            } catch (Exception ignore) { }
            proc.destroy();
            proc = null;
        }

        /**
         * One command in the one shell this object keeps (a single root prompt
         * for a whole survey). Its output ends where the mark line begins.
         */
        synchronized byte[] exec(String command, final long max, int seconds, final Sink sink) {
            commands++;
            if (proc == null && !start()) return null;
            final Process p = proc;
            final boolean[] done = { false };
            Thread dog = watchdog(p, done, seconds);
            try {
                OutputStream os = p.getOutputStream();
                os.write((command + " 2>/dev/null\necho\necho " + mark + "\n").getBytes("UTF-8"));
                os.flush();
                byte[] end = Formats.ascii("\n" + mark + "\n");
                InputStream is = p.getInputStream();
                ByteArrayOutputStream bos = sink == null ? new ByteArrayOutputStream() : null;
                byte[] buf = new byte[65536 + end.length];
                int held = 0;
                long got = 0;
                for (;;) {
                    int n = is.read(buf, held, buf.length - held);
                    if (n <= 0) { close(); return null; }
                    int len = held + n;
                    int at = Formats.find(buf, 0, len, end);
                    // without the mark, the last bytes may be its beginning
                    int out = at >= 0 ? at : Math.max(0, len - end.length + 1);
                    int take = (int) Math.min(out, max - got);
                    if (take > 0) {
                        if (sink != null) sink.put(buf, take); else bos.write(buf, 0, take);
                        got += take;
                    }
                    if (at >= 0) break;
                    held = len - out;
                    System.arraycopy(buf, out, buf, 0, held);
                }
                if (sink != null) return new byte[] { (byte) (got > 0 ? 1 : 0) };
                return bos.toByteArray();
            } catch (Exception e) {
                close();
                return null;
            } finally {
                synchronized (done) { done[0] = true; }
                dog.interrupt();
            }
        }

        private static Thread watchdog(final Process p, final boolean[] done, final int seconds) {
            Thread t = new Thread(new Runnable() {
                public void run() {
                    try { Thread.sleep(seconds * 1000L); } catch (InterruptedException e) { return; }
                    synchronized (done) { if (!done[0]) p.destroy(); }
                }
            });
            t.setDaemon(true);
            t.start();
            return t;
        }

        private static void drain(final InputStream err) {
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
        }

        private static String dd(String path, long off, long len) {
            if (off % 512 != 0) return null;
            int bs = off % 4096 == 0 ? 4096 : 512;
            return "dd if=" + path + " bs=" + bs + " skip=" + (off / bs) + " count=" + ((len + bs - 1) / bs);
        }

        @Override byte[] read(String path, long off, int len) {
            if (!safe(path)) return null;
            String c = off == 0 && !path.startsWith("/dev/") ? "cat " + path : dd(path, off, len);
            if (c == null) return null;
            byte[] r = exec(c, len, 60);
            // an unreadable file and an empty one look the same here
            return r == null || r.length == 0 ? null : r;
        }

        @Override long stream(String path, long off, long len, final Sink sink) {
            if (!safe(path)) return -1;
            String c = dd(path, off, len);
            if (c == null) return -1;
            final long[] got = { 0 };
            byte[] r = exec(c, len, 300, new Sink() {
                public void put(byte[] b, int n) { got[0] += n; sink.put(b, n); }
            });
            return r == null || got[0] == 0 ? -1 : got[0];
        }

        @Override String[] list(String dir) {
            if (!safe(dir)) return null;
            byte[] r = exec("ls " + dir + "/", 1 << 20, 30);
            if (r == null || r.length == 0) return null;
            String[] l = Formats.latin1(r, 0, r.length).trim().split("\\s*\n\\s*");
            Arrays.sort(l);
            return l;
        }

        private Map<String, String> arrows(String arg) {
            byte[] r = exec("ls -l " + arg, 1 << 20, 30);
            if (r == null || r.length == 0) return null;
            Map<String, String> m = new LinkedHashMap<String, String>();
            for (String line : Formats.latin1(r, 0, r.length).split("\n")) {
                int a = line.indexOf(" -> ");
                if (a < 0) continue;
                String left = line.substring(0, a).trim();
                String name = left.substring(left.lastIndexOf(' ') + 1);
                m.put(name.substring(name.lastIndexOf('/') + 1), line.substring(a + 4).trim());
            }
            return m;
        }

        @Override Map<String, String> links(String dir) {
            return safe(dir) ? arrows(dir + "/") : null;
        }

        @Override String readlink(String path) {
            if (!safe(path)) return null;
            Map<String, String> m = arrows(path);
            return m == null || m.isEmpty() ? null : m.values().iterator().next();
        }
    }

    /* ---------------------------------------------------------------- */

    /** The app's own access first, the root shell for what that cannot open. */
    static final class Layered extends Source {
        final Source first;
        final Source second;
        int fallbacks;

        private final Map<String, String[]> listed = new HashMap<String, String[]>();

        Layered(Source first, Source second) { this.first = first; this.second = second; }

        /**
         * False when the first source can list the directory and the name is
         * not in it: a file that is not there costs no root shell.
         */
        private boolean mayExist(String path) {
            int cut = path.lastIndexOf('/');
            if (second == null) return false;
            if (cut <= 0) return true;
            String dir = path.substring(0, cut);
            if (!listed.containsKey(dir)) listed.put(dir, first.list(dir));
            String[] l = listed.get(dir);
            return l == null || Arrays.binarySearch(l, path.substring(cut + 1)) >= 0;
        }

        @Override byte[] read(String path, long off, int len) {
            byte[] r = first.read(path, off, len);
            if (r == null && mayExist(path)) { fallbacks++; r = second.read(path, off, len); }
            return r;
        }

        @Override long stream(String path, long off, long len, Sink sink) {
            // one probe byte, so that a failed first try has fed the sink nothing
            if (first.read(path, off, 1) != null) return first.stream(path, off, len, sink);
            if (!mayExist(path)) return -1;
            fallbacks++;
            return second.stream(path, off, len, sink);
        }

        @Override String[] list(String dir) {
            String[] r = first.list(dir);
            if (r == null && mayExist(dir)) { fallbacks++; r = second.list(dir); }
            return r;
        }

        @Override Map<String, String> links(String dir) {
            Map<String, String> r = first.links(dir);
            // listed but not one link resolved: the names are behind the links
            if ((r == null || r.isEmpty()) && mayExist(dir)) {
                fallbacks++;
                Map<String, String> s = second.links(dir);
                if (s != null) r = s;
            }
            return r;
        }

        @Override String readlink(String path) {
            String r = first.readlink(path);
            if (r == null && mayExist(path)) { fallbacks++; r = second.readlink(path); }
            return r;
        }

        @Override String meta(String path) {
            String r = first.meta(path);
            if (r == null && mayExist(path)) { fallbacks++; r = second.meta(path); }
            return r;
        }

        @Override String bulk(int which) {
            return second == null ? null : second.bulk(which);
        }

        @Override void close() {
            if (second != null) second.close();
        }
    }
}
