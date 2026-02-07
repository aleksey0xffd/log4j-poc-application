package com.demo.vuln;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpExchange;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import java.io.*;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

public class VulnerableApp {

    private static final Logger logger = LogManager.getLogger(VulnerableApp.class);

    private static final String LOGIN_PAGE =
        "<!DOCTYPE html>\n" +
        "<html lang='en'>\n" +
        "<head>\n" +
        "  <meta charset='UTF-8'>\n" +
        "  <meta name='viewport' content='width=device-width, initial-scale=1.0'>\n" +
        "  <title>SecureApp - Login</title>\n" +
        "  <style>\n" +
        "    * { margin: 0; padding: 0; box-sizing: border-box; }\n" +
        "    body {\n" +
        "      font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;\n" +
        "      background: linear-gradient(135deg, #0f0c29, #302b63, #24243e);\n" +
        "      display: flex; justify-content: center; align-items: center;\n" +
        "      min-height: 100vh;\n" +
        "    }\n" +
        "    .login-box {\n" +
        "      background: rgba(255,255,255,0.05);\n" +
        "      backdrop-filter: blur(10px);\n" +
        "      border: 1px solid rgba(255,255,255,0.1);\n" +
        "      padding: 40px; border-radius: 16px;\n" +
        "      width: 420px; box-shadow: 0 25px 50px rgba(0,0,0,0.4);\n" +
        "    }\n" +
        "    .logo { text-align: center; margin-bottom: 30px; }\n" +
        "    .logo h1 { color: #00d4ff; font-size: 32px; letter-spacing: 2px; }\n" +
        "    .logo p { color: #7f8c8d; font-size: 13px; margin-top: 5px; }\n" +
        "    .form-group { margin-bottom: 22px; }\n" +
        "    label { display: block; color: #bdc3c7; margin-bottom: 8px; font-size: 14px; }\n" +
        "    input[type='text'], input[type='password'] {\n" +
        "      width: 100%; padding: 14px 16px;\n" +
        "      background: rgba(255,255,255,0.07);\n" +
        "      border: 1px solid rgba(255,255,255,0.15);\n" +
        "      border-radius: 8px; color: #ecf0f1;\n" +
        "      font-size: 15px; outline: none;\n" +
        "      transition: border-color 0.3s, box-shadow 0.3s;\n" +
        "    }\n" +
        "    input:focus {\n" +
        "      border-color: #00d4ff;\n" +
        "      box-shadow: 0 0 0 3px rgba(0,212,255,0.15);\n" +
        "    }\n" +
        "    button {\n" +
        "      width: 100%; padding: 14px;\n" +
        "      background: linear-gradient(135deg, #00d4ff, #0090ff);\n" +
        "      color: white; border: none; border-radius: 8px;\n" +
        "      font-size: 16px; font-weight: 600; cursor: pointer;\n" +
        "      transition: transform 0.2s, box-shadow 0.2s;\n" +
        "    }\n" +
        "    button:hover {\n" +
        "      transform: translateY(-2px);\n" +
        "      box-shadow: 0 8px 25px rgba(0,212,255,0.3);\n" +
        "    }\n" +
        "    .footer {\n" +
        "      text-align: center; margin-top: 25px;\n" +
        "      color: rgba(255,255,255,0.2); font-size: 12px;\n" +
        "    }\n" +
        "  </style>\n" +
        "</head>\n" +
        "<body>\n" +
        "  <div class='login-box'>\n" +
        "    <div class='logo'>\n" +
        "      <h1>SecureApp</h1>\n" +
        "      <p>Enterprise Authentication Portal</p>\n" +
        "    </div>\n" +
        "    <form action='/login' method='POST'>\n" +
        "      <div class='form-group'>\n" +
        "        <label for='username'>Username</label>\n" +
        "        <input type='text' id='username' name='username' " +
        "               placeholder='Enter your username' required autofocus>\n" +
        "      </div>\n" +
        "      <div class='form-group'>\n" +
        "        <label for='password'>Password</label>\n" +
        "        <input type='password' id='password' name='password' " +
        "               placeholder='Enter your password' required>\n" +
        "      </div>\n" +
        "      <button type='submit'>Sign In</button>\n" +
        "    </form>\n" +
        "    <div class='footer'>SecureApp v2.1.0 &middot; Powered by Log4j</div>\n" +
        "  </div>\n" +
        "</body>\n" +
        "</html>";

    public static void main(String[] args) throws Exception {
        int port = 8080;
        HttpServer server = HttpServer.create(new InetSocketAddress(port), 0);
        server.createContext("/", new LoginPageHandler());
        server.createContext("/login", new LoginHandler());
        server.setExecutor(null);
        server.start();
        logger.info("=== SecureApp started on port {} ===", port);
    }

    static class LoginPageHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            if ("/favicon.ico".equals(exchange.getRequestURI().getPath())) {
                exchange.sendResponseHeaders(404, -1);
                return;
            }
            byte[] response = LOGIN_PAGE.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "text/html; charset=UTF-8");
            exchange.sendResponseHeaders(200, response.length);
            OutputStream os = exchange.getResponseBody();
            os.write(response);
            os.close();
        }
    }

    static class LoginHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                exchange.sendResponseHeaders(405, -1);
                return;
            }

            InputStreamReader isr = new InputStreamReader(
                exchange.getRequestBody(), StandardCharsets.UTF_8);
            BufferedReader br = new BufferedReader(isr);
            StringBuilder body = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) {
                body.append(line);
            }

            Map<String, String> params = parseForm(body.toString());
            String username = params.getOrDefault("username", "");
            String password = params.getOrDefault("password", "");

            // *** VULNERABLE LINE: Log4j evaluates JNDI lookups in the message ***
            logger.info("Login attempt - username: {}", username);
            logger.info("Login attempt - password length: {}", password.length());
            logger.info("Client IP: {}", exchange.getRemoteAddress());
            logger.info("User-Agent: {}",
                exchange.getRequestHeaders().getFirst("User-Agent"));

            String html =
                "<!DOCTYPE html><html><head><title>Login Failed</title>" +
                "<style>" +
                "body{font-family:'Segoe UI',sans-serif;background:linear-gradient(135deg,#0f0c29,#302b63,#24243e);" +
                "display:flex;justify-content:center;align-items:center;min-height:100vh;}" +
                ".box{background:rgba(255,255,255,0.05);backdrop-filter:blur(10px);" +
                "border:1px solid rgba(255,255,255,0.1);padding:40px;border-radius:16px;" +
                "text-align:center;max-width:420px;}" +
                "h2{color:#e74c3c;margin-bottom:15px;}" +
                "p{color:#bdc3c7;margin-bottom:20px;}" +
                "a{color:#00d4ff;text-decoration:none;}" +
                "a:hover{text-decoration:underline;}" +
                "</style></head><body>" +
                "<div class='box'>" +
                "<h2>Authentication Failed</h2>" +
                "<p>Invalid credentials for user: <strong>" +
                escapeHtml(username) + "</strong></p>" +
                "<a href='/'>Back to Login</a>" +
                "</div></body></html>";

            byte[] response = html.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "text/html; charset=UTF-8");
            exchange.sendResponseHeaders(200, response.length);
            OutputStream os = exchange.getResponseBody();
            os.write(response);
            os.close();
        }

        private Map<String, String> parseForm(String formData) {
            Map<String, String> params = new HashMap<>();
            if (formData == null || formData.isEmpty()) return params;
            for (String pair : formData.split("&")) {
                String[] kv = pair.split("=", 2);
                try {
                    String key = URLDecoder.decode(kv[0], "UTF-8");
                    String val = kv.length > 1
                        ? URLDecoder.decode(kv[1], "UTF-8") : "";
                    params.put(key, val);
                } catch (UnsupportedEncodingException e) {
                    // skip
                }
            }
            return params;
        }

        private String escapeHtml(String s) {
            return s.replace("&", "&amp;")
                    .replace("<", "&lt;")
                    .replace(">", "&gt;")
                    .replace("\"", "&quot;")
                    .replace("'", "&#39;");
        }
    }
}
