import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.io.ByteArrayOutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.security.spec.KeySpec;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

public class OnlineQuizSystem {
    private static final String DB_URL = System.getenv().getOrDefault(
        "QUIZ_DB_URL", "jdbc:mysql://localhost:3306/online_quiz");
    private static final String DB_USER = System.getenv().getOrDefault("QUIZ_DB_USER", "quizuser");
    private static final String DB_PASSWORD = System.getenv().getOrDefault("QUIZ_DB_PASSWORD", "Sara@1509");
    private static final SecureRandom RANDOM = new SecureRandom();

    public static void main(String[] args) {
        try {
            HttpServer server = HttpServer.create(new InetSocketAddress(8080), 0);
            server.createContext("/api/register", OnlineQuizSystem::register);
            server.createContext("/api/login", OnlineQuizSystem::login);
            server.createContext("/api/results", OnlineQuizSystem::saveResult);
            server.start();
            System.out.println("Online Quiz API listening on http://localhost:8080");
            try {
                initializeDatabase();
                System.out.println("Database schema is ready.");
            } catch (SQLException exception) {
                System.err.println("Database initialization failed; API is running but requests may fail: "
                    + exception.getMessage());
            }
        } catch (Exception exception) {
            System.err.println("Could not start Online Quiz API: " + exception.getMessage());
            exception.printStackTrace();
        }
    }

    private static Connection connect() throws SQLException {
        return DriverManager.getConnection(DB_URL, DB_USER, DB_PASSWORD);
    }

    private static void initializeDatabase() throws SQLException {
        try (Connection connection = connect();
               java.sql.Statement statement = connection.createStatement()) {
            statement.executeUpdate("CREATE TABLE IF NOT EXISTS quiz_students ("
                + "id BIGINT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(120) NOT NULL, "
                + "email VARCHAR(255) NOT NULL UNIQUE, password_salt VARCHAR(64) NOT NULL, "
                + "password_hash VARCHAR(128) NOT NULL)");
            statement.executeUpdate("CREATE TABLE IF NOT EXISTS quiz_results ("
                + "id BIGINT AUTO_INCREMENT PRIMARY KEY, email VARCHAR(255) NOT NULL, "
                + "total_questions INT NOT NULL, score INT NOT NULL, percentage DOUBLE NOT NULL, "
                + "created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)");
        }
    }

    private static void register(HttpExchange exchange) throws java.io.IOException {
        if (!prepareRequest(exchange)) return;
        if (!"POST".equals(exchange.getRequestMethod())) {
            respond(exchange, 405, "{\"message\":\"POST required\"}");
            return;
        }

        Map<String, String> values = readForm(exchange);
        String name = values.getOrDefault("name", "").trim();
        String email = values.getOrDefault("email", "").trim().toLowerCase();
        String password = values.getOrDefault("password", "");
        if (name.isEmpty() || email.isEmpty() || password.length() < 6) {
            respond(exchange, 400, "{\"message\":\"Name, email, and a password of at least 6 characters are required.\"}");
            return;
        }

        try (Connection connection = connect();
             PreparedStatement statement = connection.prepareStatement(
                 "INSERT INTO quiz_students (name, email, password_salt, password_hash) VALUES (?, ?, ?, ?)")) {
            String salt = createSalt();
            statement.setString(1, name);
            statement.setString(2, email);
            statement.setString(3, salt);
            statement.setString(4, hashPassword(password, salt));
            statement.executeUpdate();
            respond(exchange, 201, "{\"message\":\"Registration successful. You can now log in.\"}");
        } catch (SQLException exception) {
            if (exception.getErrorCode() == 1062) {
                respond(exchange, 409, "{\"message\":\"An account with this email already exists.\"}");
            } else {
                respond(exchange, 500, "{\"message\":\"Registration failed. Check the database connection.\"}");
                exception.printStackTrace();
            }
        } catch (Exception exception) {
            respond(exchange, 500, "{\"message\":\"Registration failed.\"}");
            exception.printStackTrace();
        }
    }

    private static void login(HttpExchange exchange) throws java.io.IOException {
        if (!prepareRequest(exchange)) return;
        if (!"POST".equals(exchange.getRequestMethod())) {
            respond(exchange, 405, "{\"message\":\"POST required\"}");
            return;
        }

        Map<String, String> values = readForm(exchange);
        String email = values.getOrDefault("email", "").trim().toLowerCase();
        String password = values.getOrDefault("password", "");
        try (Connection connection = connect();
             PreparedStatement statement = connection.prepareStatement(
                 "SELECT password_salt, password_hash FROM quiz_students WHERE email = ?")) {
            statement.setString(1, email);
            try (ResultSet result = statement.executeQuery()) {
                if (result.next() && verifyPassword(password, result.getString("password_salt"), result.getString("password_hash"))) {
                    respond(exchange, 200, "{\"message\":\"Login successful.\",\"email\":\""
                        + jsonEscape(email) + "\"}");
                } else {
                    respond(exchange, 401, "{\"message\":\"Invalid email or password.\"}");
                }
            }
        } catch (Exception exception) {
            respond(exchange, 500, "{\"message\":\"Login failed. Check the database connection.\"}");
            exception.printStackTrace();
        }
    }

    private static void saveResult(HttpExchange exchange) throws java.io.IOException {
        if (!prepareRequest(exchange)) return;
        if (!"POST".equals(exchange.getRequestMethod())) {
            respond(exchange, 405, "{\"message\":\"POST required\"}");
            return;
        }

        Map<String, String> values = readForm(exchange);
        String email = values.getOrDefault("email", "").trim().toLowerCase();
        try {
            int totalQuestions = Integer.parseInt(values.getOrDefault("totalQuestions", "0"));
            int score = Integer.parseInt(values.getOrDefault("score", "-1"));
            if (email.isEmpty() || totalQuestions <= 0 || score < 0 || score > totalQuestions) {
                respond(exchange, 400, "{\"message\":\"Invalid quiz result.\"}");
                return;
            }

            try (Connection connection = connect();
                 PreparedStatement student = connection.prepareStatement(
                     "SELECT 1 FROM quiz_students WHERE email = ?")) {
                student.setString(1, email);
                try (ResultSet result = student.executeQuery()) {
                    if (!result.next()) {
                        respond(exchange, 404, "{\"message\":\"Student account not found. Please log in again.\"}");
                        return;
                    }
                }
                try (PreparedStatement insert = connection.prepareStatement(
                    "INSERT INTO quiz_results (email, total_questions, score, percentage) VALUES (?, ?, ?, ?)")) {
                    insert.setString(1, email);
                    insert.setInt(2, totalQuestions);
                    insert.setInt(3, score);
                    insert.setDouble(4, score * 100.0 / totalQuestions);
                    insert.executeUpdate();
                }
            }
            respond(exchange, 201, "{\"message\":\"Quiz result saved.\"}");
        } catch (NumberFormatException exception) {
            respond(exchange, 400, "{\"message\":\"Invalid quiz result.\"}");
        } catch (SQLException exception) {
            respond(exchange, 500, "{\"message\":\"Could not save quiz result.\"}");
            exception.printStackTrace();
        }
    }

    private static boolean prepareRequest(HttpExchange exchange) throws java.io.IOException {
        exchange.getResponseHeaders().set("Access-Control-Allow-Origin", "*");
        exchange.getResponseHeaders().set("Access-Control-Allow-Methods", "POST, OPTIONS");
        exchange.getResponseHeaders().set("Access-Control-Allow-Headers", "Content-Type");
        if ("OPTIONS".equals(exchange.getRequestMethod())) {
            exchange.sendResponseHeaders(204, -1);
            return false;
        }
        return true;
    }

    private static Map<String, String> readForm(HttpExchange exchange) throws java.io.IOException {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        byte[] buffer = new byte[1024];
        int bytesRead;
        while ((bytesRead = exchange.getRequestBody().read(buffer)) != -1) {
            body.write(buffer, 0, bytesRead);
        }
        Map<String, String> values = new HashMap<>();
        for (String pair : new String(body.toByteArray(), StandardCharsets.UTF_8).split("&")) {
            String[] parts = pair.split("=", 2);
            String key = URLDecoder.decode(parts[0], "UTF-8");
            String value = parts.length > 1 ? URLDecoder.decode(parts[1], "UTF-8") : "";
            values.put(key, value);
        }
        return values;
    }

    private static void respond(HttpExchange exchange, int status, String body) throws java.io.IOException {
        byte[] response = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.sendResponseHeaders(status, response.length);
        exchange.getResponseBody().write(response);
        exchange.close();
    }

    private static String createSalt() {
        byte[] salt = new byte[16];
        RANDOM.nextBytes(salt);
        return Base64.getEncoder().encodeToString(salt);
    }

    private static String hashPassword(String password, String salt) throws Exception {
        KeySpec spec = new PBEKeySpec(password.toCharArray(), Base64.getDecoder().decode(salt), 120000, 256);
        byte[] hash = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        return Base64.getEncoder().encodeToString(hash);
    }

    private static boolean verifyPassword(String password, String salt, String expectedHash) throws Exception {
        return java.security.MessageDigest.isEqual(
            Base64.getDecoder().decode(expectedHash), Base64.getDecoder().decode(hashPassword(password, salt)));
    }

    private static String jsonEscape(String value) {
        return value.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}