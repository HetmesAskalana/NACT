package com.unacas.nact.bootstrap;

import com.unacas.nact.auth.Permissions;
import com.unacas.nact.auth.PasswordPolicy;
import com.unacas.nact.auth.AccountValidation;
import com.unacas.nact.auth.UserHandleService;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import org.springframework.boot.CommandLineRunner;
import org.springframework.core.annotation.Order;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

@Component
@Order(1)
public class CreateSuperAdminCommand implements CommandLineRunner {
    private static final String COMMAND = "create-super-admin";
    private static final String LOCK_NAME = "nact:create-super-admin";
    private static final AtomicInteger EXIT_CODE = new AtomicInteger(0);

    private final JdbcTemplate jdbc;
    private final BCryptPasswordEncoder encoder;
    private final TransactionTemplate transactions;
    private final UserHandleService userHandles;

    public CreateSuperAdminCommand(
            JdbcTemplate jdbc,
            BCryptPasswordEncoder encoder,
            PlatformTransactionManager transactionManager,
            UserHandleService userHandles) {
        this.jdbc = jdbc;
        this.encoder = encoder;
        this.transactions = new TransactionTemplate(transactionManager);
        this.userHandles = userHandles;
    }

    public static boolean isCommand(String[] args) {
        return args.length > 0 && COMMAND.equals(args[0]);
    }

    public static int exitCode() {
        return EXIT_CODE.get();
    }

    @Override
    public void run(String... args) {
        if (!isCommand(args)) return;
        try {
            Map<String, String> options = parse(args);
            if (options.containsKey("help")) {
                printUsage();
                return;
            }

            String username = required(options, "username").trim();
            String email = required(options, "email").trim();
            String password = password(options);
            String displayName = options.getOrDefault("display-name", username).trim();
            String effectiveDisplayName = displayName.isBlank() ? username : displayName;
            validate(username, email, password, effectiveDisplayName);
            create(username, email, password, effectiveDisplayName);
        } catch (Exception e) {
            EXIT_CODE.set(1);
            System.err.println("NACT create-super-admin failed: " + rootMessage(e));
        }
    }

    private void create(String username, String email, String password, String displayName) {
        transactions.executeWithoutResult(transaction ->
                createWithAdvisoryLock(username, email, password, displayName));
    }

    private void createWithAdvisoryLock(
            String username, String email, String password, String displayName) {
        Integer locked = jdbc.queryForObject("SELECT GET_LOCK(?, 10)", Integer.class, LOCK_NAME);
        if (locked == null || locked != 1)
            throw new IllegalStateException("Failed to acquire super admin creation lock.");
        try {
            Long existing = jdbc.queryForObject(
                    "SELECT COUNT(*) FROM users WHERE self_permission_mask=-1",
                    Long.class);
            if (existing != null && existing > 0) {
                throw new IllegalStateException(
                        "A super administrator already exists. This command can only run before the first super administrator is created.");
            }
            Permissions.ensureRoles(jdbc);
            LocalDateTime now = LocalDateTime.now();
            try {
                jdbc.update(
                        "INSERT INTO users(username,email,email_verified,password_hash,self_permission_mask,status,display_name,webauthn_user_handle,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                        username,
                        email,
                        true,
                        encoder.encode(password),
                        -1L,
                        "ACTIVE",
                        displayName,
                        userHandles.newHandle(),
                        now,
                        now);
            } catch (DuplicateKeyException e) {
                throw new IllegalStateException("Username or email already exists.", e);
            }
            Long id = jdbc.queryForObject(
                    "SELECT id FROM users WHERE username=?",
                    Long.class,
                    username);
            jdbc.update(
                    "INSERT INTO notification_settings(user_id,email_enabled,email_policy,digest_interval_minutes,ready_notify_immediately,default_task_email_enabled,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
                    id,
                    true,
                    "DIGEST",
                    1,
                    true,
                    true,
                    now,
                    now);
            jdbc.update(
                    "INSERT INTO audit_logs(actor_user_id,action,target_type,target_id,success,ip,detail,category,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                    null,
                    "BOOTSTRAP_SUPER_ADMIN",
                    "USER",
                    String.valueOf(id),
                    true,
                    "local-command",
                    "created by local jar command",
                    "SECURITY",
                    now);
            System.out.println("Created super administrator: username=" + username + ", id=" + id);
        } finally {
            org.springframework.transaction.support.TransactionSynchronizationManager
                    .registerSynchronization(new org.springframework.transaction.support.TransactionSynchronization() {
                        @Override
                        public void afterCompletion(int status) {
                            jdbc.queryForObject("SELECT RELEASE_LOCK(?)", Integer.class, LOCK_NAME);
                        }
                    });
        }
    }

    private static Map<String, String> parse(String[] args) {
        Map<String, String> options = new LinkedHashMap<>();
        for (int i = 1; i < args.length; i++) {
            String arg = args[i];
            if ("--help".equals(arg) || "-h".equals(arg)) {
                options.put("help", "true");
                continue;
            }
            if ("--password-stdin".equals(arg)) {
                options.put("password-stdin", "true");
                continue;
            }
            if (!arg.startsWith("--")) {
                throw new IllegalArgumentException("Unexpected argument: " + arg);
            }
            String key;
            String value;
            int split = arg.indexOf('=');
            if (split > 0) {
                key = arg.substring(2, split);
                value = arg.substring(split + 1);
            } else {
                key = arg.substring(2);
                if (i + 1 >= args.length || args[i + 1].startsWith("--")) {
                    throw new IllegalArgumentException("Missing value for --" + key);
                }
                value = args[++i];
            }
            if (!Set.of("username", "email", "password", "display-name").contains(key)) {
                throw new IllegalArgumentException("Unknown option: --" + key);
            }
            options.put(key, value);
        }
        return options;
    }

    private static String password(Map<String, String> options) throws IOException {
        boolean hasPassword = options.containsKey("password");
        boolean hasStdin = Boolean.parseBoolean(options.getOrDefault("password-stdin", "false"));
        if (hasPassword == hasStdin)
            throw new IllegalArgumentException(
                    "Provide exactly one of --password or --password-stdin.");
        if (hasPassword) return options.get("password");
        return new String(System.in.readAllBytes(), StandardCharsets.UTF_8).trim();
    }

    private static String required(Map<String, String> options, String key) {
        String value = options.get(key);
        if (value == null || value.isBlank())
            throw new IllegalArgumentException("Missing required option --" + key);
        return value;
    }

    private static void validate(
            String username, String email, String password, String displayName) {
        AccountValidation.username(username);
        AccountValidation.email(email);
        AccountValidation.displayName(displayName, username);
        PasswordPolicy.validate(password);
    }

    private static void printUsage() {
        System.out.println("""
        Usage:
            java -jar backend/nact.jar create-super-admin --username superadmin --email admin@example.com --password 'replace-with-a-strong-password'
            printf '%s' 'replace-with-a-strong-password' | java -jar backend/nact.jar create-super-admin --username superadmin --email admin@example.com --password-stdin

        This is a local server command, not an HTTP API. It starts without listening on a port and only works when no user with self_permission_mask=-1 exists.
        """);
    }

    private static String rootMessage(Throwable error) {
        String topMessage = error.getMessage();
        if (topMessage != null && !topMessage.isBlank()) return topMessage;
        Throwable current = error;
        while (current.getCause() != null) current = current.getCause();
        String message = current.getMessage();
        return message == null || message.isBlank() ? current.getClass().getSimpleName() : message;
    }
}
