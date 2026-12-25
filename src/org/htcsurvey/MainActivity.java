package org.htcsurvey;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;

/**
 * Minimal single-screen UI for the read-only Device Survey.
 *
 * Buttons:
 *   - "Generate report": runs the read-only survey on a background thread and
 *     streams a log to the screen.
 *   - "Share report": opens the standard Android share sheet (ACTION_SEND) so
 *     the user can send the generated .txt themselves. The app never uploads.
 */
public class MainActivity extends Activity {

    private static final int REQ_WRITE = 101;

    private TextView pathView;
    private TextView logView;
    private ScrollView scroller;
    private Button genBtn;
    private Button shareBtn;

    private volatile File reportFile;
    private volatile boolean running;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(14);
        root.setPadding(pad, pad, pad, pad);

        TextView title = new TextView(this);
        title.setText("Device Survey (read-only)");
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 20);
        title.setTypeface(title.getTypeface(), android.graphics.Typeface.BOLD);
        root.addView(title);

        TextView blurb = new TextView(this);
        blurb.setText("Collects model, firmware, flash layout and hexdumps of small "
                + "security/config partitions into one text report. Read-only: it never "
                + "changes the device. The report contains device identifiers - review it "
                + "before sharing.");
        blurb.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        blurb.setPadding(0, dp(6), 0, dp(10));
        root.addView(blurb);

        genBtn = new Button(this);
        genBtn.setText("Generate report");
        genBtn.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { onGenerate(); }
        });
        root.addView(genBtn);

        shareBtn = new Button(this);
        shareBtn.setText("Share report");
        shareBtn.setEnabled(false);
        shareBtn.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { onShare(); }
        });
        root.addView(shareBtn);

        pathView = new TextView(this);
        pathView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        pathView.setPadding(0, dp(8), 0, dp(8));
        root.addView(pathView);

        logView = new TextView(this);
        logView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        logView.setTypeface(android.graphics.Typeface.MONOSPACE);
        logView.setTextColor(Color.DKGRAY);

        scroller = new ScrollView(this);
        scroller.addView(logView);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f);
        root.addView(scroller, lp);

        setContentView(root);
    }

    private int dp(int v) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v,
                getResources().getDisplayMetrics());
    }

    private void onGenerate() {
        if (running) return;
        // On API 23+ request the storage permission so we can write to
        // /sdcard/Download. If denied we still run and fall back to the app's
        // own external directory (which needs no permission).
        if (Build.VERSION.SDK_INT >= 23) {
            if (checkSelfPermission(android.Manifest.permission.WRITE_EXTERNAL_STORAGE)
                    != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(
                        new String[]{android.Manifest.permission.WRITE_EXTERNAL_STORAGE},
                        REQ_WRITE);
                return;
            }
        }
        startSurvey();
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions,
                                           int[] grantResults) {
        if (requestCode == REQ_WRITE) {
            // Proceed either way; a denied permission just changes the output path.
            startSurvey();
        }
    }

    private void startSurvey() {
        running = true;
        genBtn.setEnabled(false);
        shareBtn.setEnabled(false);
        reportFile = null;
        logView.setText("");
        appendLog("Starting survey...");

        new Thread(new Runnable() {
            public void run() {
                File result = null;
                String error = null;
                try {
                    SurveyRunner runner = new SurveyRunner(
                            getApplicationContext(),
                            new SurveyRunner.Logger() {
                                public void log(String line) { appendLog(line); }
                            });
                    result = runner.run();
                } catch (Throwable t) {
                    error = String.valueOf(t);
                }
                final File fResult = result;
                final String fError = error;
                runOnUiThread(new Runnable() {
                    public void run() {
                        running = false;
                        genBtn.setEnabled(true);
                        if (fResult != null) {
                            reportFile = fResult;
                            shareBtn.setEnabled(true);
                            pathView.setText("Saved to:\n" + fResult.getAbsolutePath());
                            appendLog("DONE.");
                        } else {
                            pathView.setText("Failed: " + fError);
                            appendLog("FAILED: " + fError);
                        }
                    }
                });
            }
        }).start();
    }

    private void appendLog(final String line) {
        runOnUiThread(new Runnable() {
            public void run() {
                logView.append(line + "\n");
                scroller.post(new Runnable() {
                    public void run() { scroller.fullScroll(View.FOCUS_DOWN); }
                });
            }
        });
    }

    private void onShare() {
        if (reportFile == null || !reportFile.exists()) {
            Toast.makeText(this, "No report to share yet.", Toast.LENGTH_SHORT).show();
            return;
        }
        // targetSdk is 23, so a file:// Uri is acceptable here (no FileProvider
        // needed). The user picks the destination app themselves.
        Intent intent = new Intent(Intent.ACTION_SEND);
        intent.setType("text/plain");
        intent.putExtra(Intent.EXTRA_SUBJECT, "Device survey: " + Build.MODEL);
        intent.putExtra(Intent.EXTRA_STREAM, Uri.fromFile(reportFile));
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        startActivity(Intent.createChooser(intent, "Share report via"));
    }
}
