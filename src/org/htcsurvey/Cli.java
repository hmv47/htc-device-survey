package org.htcsurvey;

import java.io.FileOutputStream;
import java.io.OutputStream;
import java.util.Map;

/**
 * The survey without the app's screen, for adb:
 *
 *   CLASSPATH=/path/to/device-survey.apk app_process /system/bin org.htcsurvey.Cli [options]
 *
 * Run from a root shell it reads everything directly and starts no "su".
 */
public final class Cli {
    private Cli() { }

    private static final String USAGE =
            "options:\n"
            + "  --out FILE     write the report to FILE (default: standard output)\n"
            + "  --raw          add the first 512 bytes of partitions that were not recognised\n"
            + "  --no-redact    leave serial numbers and addresses in the report\n"
            + "  --no-su        never start a root shell\n"
            + "  --su-cmd PROG  program that gives a root shell reading commands on its input\n"
            + "  --root DIR     survey a copy of a phone's files under DIR\n"
            + "  --props FILE   use the getprop output in FILE\n";

    public static void main(String[] args) throws Exception {
        final Survey.Options opt = new Survey.Options();
        opt.mode = "cli";
        String out = null, root = "", propsFile = null, suCmd = null;
        boolean noSu = false;
        for (int i = 0; i < args.length; i++) {
            String a = args[i];
            if (a.equals("--raw")) opt.raw = true;
            else if (a.equals("--no-redact")) opt.redact = false;
            else if (a.equals("--no-su")) noSu = true;
            else if (a.equals("--out") && i + 1 < args.length) out = args[++i];
            else if (a.equals("--su-cmd") && i + 1 < args.length) suCmd = args[++i];
            else if (a.equals("--root") && i + 1 < args.length) root = args[++i];
            else if (a.equals("--props") && i + 1 < args.length) propsFile = args[++i];
            else { System.err.print(USAGE); System.exit(2); }
        }

        Source direct = new Source.Direct(root);
        String uid = "?";
        String status = new Source.Direct("").text("/proc/self/status");
        if (status != null) for (String l : status.split("\n")) if (l.startsWith("Uid:")) uid = l.substring(4).trim().split("\\s+")[0];

        Source.Su su = null;
        if (root.length() == 0 && !uid.equals("0") && !noSu) {
            su = suCmd == null ? Source.Su.find() : Source.Su.of(new String[] { suCmd });
        }
        opt.root = root.length() > 0 ? "file copy" : uid.equals("0") ? "own uid 0" : su != null ? "su" : "none";
        System.err.println("survey " + Survey.VERSION + ": uid " + uid + ", root " + opt.root);

        Map<String, String> props;
        if (propsFile != null) props = Props.parse(new Source.Direct("").text(propsFile));
        else if (root.length() > 0) props = Props.files(direct);
        else props = Props.getprop();

        String report = new Survey(new Source.Layered(direct, su), props, opt, new Survey.Log() {
            public void log(String line) { System.err.println(line); }
        }).run();

        OutputStream os = out == null ? System.out : new FileOutputStream(out);
        os.write(report.getBytes("UTF-8"));
        os.flush();
        if (out != null) { os.close(); System.err.println("report: " + out); }
        // threads of a root shell that timed out must not hold the exit
        System.exit(0);
    }
}
