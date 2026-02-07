import java.io.*;
import java.net.*;

/**
 * Simple TCP listener (netcat replacement) for receiving reverse shells.
 * Usage: java ShellListener [port]
 */
public class ShellListener {
    public static void main(String[] args) throws Exception {
        int port = args.length > 0 ? Integer.parseInt(args[0]) : 9999;

        try (ServerSocket ss = new ServerSocket(port)) {
            System.out.println("[*] Listening on 0.0.0.0:" + port + "...");
            System.out.println("[*] Waiting for reverse shell connection...");
            System.out.println();

            try (Socket s = ss.accept()) {
                System.out.println("[+] Connection from " + s.getRemoteSocketAddress());
                System.out.println("[+] Reverse shell obtained!");
                System.out.println("----------------------------------------------");

                // Socket -> stdout (background)
                Thread reader = new Thread(() -> {
                    try {
                        byte[] buf = new byte[4096];
                        int len;
                        while ((len = s.getInputStream().read(buf)) != -1) {
                            System.out.write(buf, 0, len);
                            System.out.flush();
                        }
                    } catch (IOException e) {
                        // connection closed
                    }
                    System.out.println();
                    System.out.println("[!] Remote connection closed");
                    System.exit(0);
                });
                reader.setDaemon(true);
                reader.start();

                // stdin -> socket
                byte[] buf = new byte[4096];
                int len;
                while ((len = System.in.read(buf)) != -1) {
                    s.getOutputStream().write(buf, 0, len);
                    s.getOutputStream().flush();
                }
            }
        }
    }
}
