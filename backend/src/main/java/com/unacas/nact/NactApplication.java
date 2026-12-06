package com.unacas.nact;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.unacas.nact.auth.Permissions;
import com.unacas.nact.auth.WebAuthnAuthorizationService;
import com.unacas.nact.bootstrap.CreateSuperAdminCommand;
import com.unacas.nact.pki.PkiService;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.util.EnumSet;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.core.annotation.Order;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.concurrent.ThreadPoolTaskScheduler;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

@SpringBootApplication
@EnableScheduling
public class NactApplication {
    public static void main(String[] args) {
        loadDeploymentEnvironmentFile();
        boolean commandMode = CreateSuperAdminCommand.isCommand(args);
        SpringApplication app = new SpringApplication(NactApplication.class);
        if (commandMode) app.setWebApplicationType(WebApplicationType.NONE);
        ConfigurableApplicationContext context = app.run(args);
        if (commandMode) {
            int exitCode = CreateSuperAdminCommand.exitCode();
            SpringApplication.exit(context);
            System.exit(exitCode);
        }
    }

    @Bean
    public BCryptPasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    public ThreadPoolTaskScheduler taskScheduler() {
        ThreadPoolTaskScheduler scheduler = new ThreadPoolTaskScheduler();
        scheduler.setPoolSize(4);
        scheduler.setThreadNamePrefix("nact-scheduler-");
        scheduler.setWaitForTasksToCompleteOnShutdown(false);
        scheduler.setAwaitTerminationSeconds(10);
        return scheduler;
    }

    @Bean
    public ObjectMapper objectMapper() {
        return new ObjectMapper()
                .findAndRegisterModules()
                .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);
    }

    @Bean
    @Order(0)
    public CommandLineRunner seed(
            JdbcTemplate jdbc,
            PkiService pki,
            com.unacas.nact.pki.ServerInteractionService serverIdentity,
            WebAuthnAuthorizationService webAuthnAuthorizations) {
        return args -> {
            Permissions.ensureRoles(jdbc);
            jdbc.update(
                    "UPDATE users SET display_name=username WHERE display_name IS NULL OR TRIM(display_name)='' OR (self_permission_mask=-1 AND display_name='Super Admin')");
            webAuthnAuthorizations.invalidatePendingWhenDisabled();
            if (!CreateSuperAdminCommand.isCommand(args)) {
                pki.ensureActiveIssuer();
                pki.agentMessagePublicKey();
                serverIdentity.ensureCurrent();
            }
        };
    }

    private static void loadDeploymentEnvironmentFile() {
        Path env = Path.of("backend", "nact.env");
        if (!Files.isRegularFile(env)) return;
        try {
            if (Files.getFileAttributeView(env, PosixFileAttributeView.class) != null) {
                var securePermissions = EnumSet.of(
                        PosixFilePermission.OWNER_READ,
                        PosixFilePermission.OWNER_WRITE);
                if (!Files.getPosixFilePermissions(env).equals(securePermissions)) {
                    Files.setPosixFilePermissions(env, securePermissions);
                }
            }
            for (String line : Files.readAllLines(env)) {
                String trimmed = line.trim();
                if (trimmed.isEmpty() || trimmed.startsWith("#") || !trimmed.contains("="))
                    continue;
                int split = trimmed.indexOf('=');
                String key = trimmed.substring(0, split).trim();
                String value = trimmed.substring(split + 1).trim();
                if ((value.startsWith("\"") && value.endsWith("\""))
                        || (value.startsWith("'") && value.endsWith("'"))) {
                    value = value.substring(1, value.length() - 1);
                }
                if (!key.isBlank()
                        && System.getenv(key) == null
                        && System.getProperty(key) == null) {
                    System.setProperty(key, value);
                }
            }
        } catch (IOException e) {
            throw new IllegalStateException("Failed to read backend/nact.env", e);
        }
    }
}
