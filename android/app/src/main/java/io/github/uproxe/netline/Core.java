package io.github.uproxe.netline;

import android.content.Context;
import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Одно ядро VPN: основное («core», sing-box), вспомогательное («helper», Xray) или ядро WARP («warp», usque).
 * Это обычные программы, они лежат в приложении как lib*.so (так Android разрешает их запускать).
 * Настройки sing-box и Xray передаются через stdin — ключи серверов не попадают на диск; ядро WARP читает
 * файл в личной папке приложения, он удаляется сразу после запуска. Последние строки вывода хранятся
 * для журнала и сообщений об ошибках.
 */
final class Core {
  interface ExitListener {
    void onExit(Core core);
  }

  /** "core", "helper" или "warp" */
  final String name;
  private final Context context;
  private Process process;
  private final ArrayDeque<String> tail = new ArrayDeque<>();
  private volatile boolean stopping;
  ExitListener onExit;

  Core(Context context, String name) {
    this.context = context.getApplicationContext();
    this.name = name;
  }

  private File binary() {
    final String dir = context.getApplicationInfo().nativeLibraryDir;
    return new File(dir, "core".equals(name) ? "libnlcore.so" : "warp".equals(name) ? "libnlwarp.so" : "libnlhelper.so");
  }

  /** sing-box или Xray: настройки — через stdin */
  synchronized void start(String config, File workDir) throws Exception {
    final File exe = binary();
    final List<String> cmd =
        "core".equals(name)
            ? Arrays.asList(exe.getAbsolutePath(), "run", "-c", "stdin", "-D", workDir.getAbsolutePath())
            : Arrays.asList(exe.getAbsolutePath(), "run", "-config", "stdin:");
    launch(cmd, workDir, config);
  }

  /** Ядро WARP: локальный SOCKS5 с паролем на 127.0.0.1:port */
  void startWarp(String config, File workDir, int port, String user, String pass, boolean http2) throws Exception {
    workDir.mkdirs();
    final File cfg = new File(workDir, "warp.json");
    try (java.io.FileOutputStream out = new java.io.FileOutputStream(cfg)) {
      out.write(config.getBytes(StandardCharsets.UTF_8));
    }
    final List<String> cmd = new ArrayList<>(Arrays.asList(binary().getAbsolutePath(), "-c", cfg.getAbsolutePath(), "socks",
        "-b", "127.0.0.1", "-p", String.valueOf(port), "-u", user, "-w", pass));
    if (http2) cmd.add("--http2");
    try {
      launch(cmd, workDir, null);
      waitPort(port, 8000);
    } finally {
      // ядро прочитало настройки при запуске
      cfg.delete();
    }
  }

  private synchronized void launch(List<String> cmd, File workDir, String stdin) throws Exception {
    stop();
    stopping = false;
    final File exe = binary();
    if (!exe.exists()) throw new Exception("В этой сборке нет файла " + exe.getName());
    workDir.mkdirs();
    final ProcessBuilder pb = new ProcessBuilder(cmd);
    pb.directory(workDir);
    pb.redirectErrorStream(true);
    pb.environment().put("XRAY_LOCATION_ASSET", workDir.getAbsolutePath());
    final Process p = pb.start();
    process = p;
    synchronized (tail) {
      tail.clear();
    }
    try (OutputStream in = p.getOutputStream()) {
      if (stdin != null) in.write(stdin.getBytes(StandardCharsets.UTF_8));
    }
    final Thread reader =
        new Thread(
            () -> {
              try (BufferedReader r =
                  new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = r.readLine()) != null) {
                  synchronized (tail) {
                    tail.add(line);
                    while (tail.size() > 60) tail.poll();
                  }
                }
              } catch (Exception ignored) {
                // поток закрылся вместе с ядром
              }
              try {
                p.waitFor();
              } catch (InterruptedException ignored) {
                // выходим
              }
              final boolean current;
              synchronized (Core.this) {
                current = process == p;
                if (current) process = null;
              }
              if (current && !stopping && onExit != null) onExit.onExit(Core.this);
            },
            "netline-" + name);
    reader.setDaemon(true);
    reader.start();
  }

  boolean alive() {
    final Process p = process;
    if (p == null) return false;
    try {
      p.exitValue();
      return false;
    } catch (IllegalThreadStateException e) {
      return true;
    }
  }

  /** Ждать, пока ядро начнёт принимать подключения на порту */
  void waitPort(int port, long timeoutMs) throws Exception {
    final long deadline = System.currentTimeMillis() + timeoutMs;
    while (System.currentTimeMillis() < deadline) {
      if (!alive()) throw new Exception(Core.explain(name, log()));
      if (tcpPing("127.0.0.1", port, 300) >= 0) return;
      Thread.sleep(100);
    }
    throw new Exception(title(name) + " не ответило вовремя");
  }

  synchronized void stop() {
    stopping = true;
    final Process p = process;
    process = null;
    if (p != null) {
      p.destroy();
      try {
        // мягкая остановка, затем принудительная
        if (android.os.Build.VERSION.SDK_INT >= 26 && !p.waitFor(3, java.util.concurrent.TimeUnit.SECONDS)) {
          p.destroyForcibly();
        }
      } catch (InterruptedException ignored) {
        p.destroyForcibly();
      }
    }
  }

  String log() {
    synchronized (tail) {
      return String.join("\n", tail);
    }
  }

  static String title(String name) {
    return "core".equals(name) ? "Ядро VPN" : "warp".equals(name) ? "Ядро WARP" : "Вспомогательное ядро VPN";
  }

  /** Понятная причина ошибки по выводу ядра */
  static String explain(String name, String log) {
    final String low = log.toLowerCase();
    if (low.contains("address already in use")) return "Порт занят: возможно, запущен другой VPN-клиент";
    if (low.contains("config not loaded") || low.contains("failed to parse private key")) {
      return "Ядро WARP не приняло настройки регистрации. Откройте «Серверы» → Cloudflare WARP → «Новая регистрация»";
    }
    String last = "";
    for (String l : log.split("\n")) {
      final String x = l.toLowerCase();
      if (x.contains("fatal") || x.contains("error") || x.contains("failed")) last = l.trim();
    }
    if (last.isEmpty()) {
      final String[] lines = log.trim().split("\n");
      last = lines.length > 0 ? lines[lines.length - 1].trim() : "";
    }
    if (last.isEmpty()) return title(name) + " неожиданно завершилось";
    final int i = last.indexOf("] ");
    if (i >= 0 && i < 60) last = last.substring(i + 2);
    if (last.length() > 300) last = last.substring(0, 300);
    return "Ошибка ядра VPN: " + last;
  }

  static int freePort() throws Exception {
    try (ServerSocket s = new ServerSocket(0)) {
      s.setReuseAddress(true);
      return s.getLocalPort();
    }
  }

  /** Время установки TCP-соединения в миллисекундах или -1 */
  static int tcpPing(String host, int port, int timeoutMs) {
    final long t = System.nanoTime();
    try (Socket s = new Socket()) {
      s.connect(new InetSocketAddress(host, port), timeoutMs);
      return (int) ((System.nanoTime() - t) / 1_000_000);
    } catch (Exception e) {
      return -1;
    }
  }
}
