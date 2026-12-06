CREATE TABLE users (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    username VARCHAR(64) NOT NULL UNIQUE,
    email VARCHAR(255) NOT NULL UNIQUE,
    email_verified BOOLEAN NOT NULL DEFAULT FALSE,
    password_hash VARCHAR(255) NOT NULL,
    self_permission_mask BIGINT NOT NULL DEFAULT 0,
    status VARCHAR(32) NOT NULL DEFAULT 'ACTIVE',
    display_name VARCHAR(128),
    preferred_locale VARCHAR(8) NULL,
    webauthn_user_handle BINARY(32) NOT NULL UNIQUE,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    last_login_at DATETIME NULL
);

CREATE TABLE roles (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    code VARCHAR(64) NOT NULL UNIQUE,
    name VARCHAR(128) NOT NULL,
    description VARCHAR(512),
    permission_mask BIGINT NOT NULL DEFAULT 0,
    system_role BOOLEAN NOT NULL DEFAULT FALSE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
);

CREATE TABLE user_roles (
    user_id BIGINT NOT NULL,
    role_id BIGINT NOT NULL,
    granted_by BIGINT NULL,
    granted_at DATETIME NOT NULL,
    PRIMARY KEY (user_id, role_id)
);

CREATE TABLE sessions (
    token CHAR(64) PRIMARY KEY,
    user_id BIGINT NOT NULL,
    auth_method VARCHAR(32) NOT NULL DEFAULT 'PASSWORD',
    auth_time DATETIME NOT NULL,
    security_verified_at DATETIME NOT NULL,
    webauthn_user_verified BOOLEAN NOT NULL DEFAULT FALSE,
    webauthn_credential_row_id BIGINT NULL,
    expires_at DATETIME NOT NULL,
    created_at DATETIME NOT NULL,
    INDEX idx_sessions_user (user_id),
    INDEX idx_sessions_webauthn_credential (webauthn_credential_row_id),
    INDEX idx_sessions_expires (expires_at)
);

CREATE TABLE webauthn_credentials (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    user_id BIGINT NOT NULL,
    credential_id VARBINARY(1024) NOT NULL UNIQUE,
    public_key_cose BLOB NOT NULL,
    public_key_cose_sha256 CHAR(64) NOT NULL,
    cose_algorithm BIGINT NOT NULL,
    signature_count BIGINT NOT NULL DEFAULT 0,
    transports VARCHAR(255) NULL,
    aaguid VARBINARY(16) NULL,
    authenticator_attachment VARCHAR(32) NULL,
    backup_eligible BOOLEAN NOT NULL DEFAULT FALSE,
    backup_state BOOLEAN NOT NULL DEFAULT FALSE,
    discoverable BOOLEAN NOT NULL DEFAULT TRUE,
    device_identifier VARCHAR(160) NOT NULL,
    note VARCHAR(128) NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'ACTIVE',
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    last_used_at DATETIME NULL,
    revoked_at DATETIME NULL,
    corrupted_at DATETIME NULL,
    INDEX idx_webauthn_credentials_user (user_id, status, id)
);

CREATE TABLE webauthn_challenges (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    ceremony_token_hash VARCHAR(64) NOT NULL UNIQUE,
    challenge_hash VARCHAR(64) NOT NULL,
    ceremony_type VARCHAR(32) NOT NULL,
    user_id BIGINT NULL,
    authorization_id BIGINT NULL,
    requester_hash VARCHAR(64) NULL,
    request_json MEDIUMTEXT NOT NULL,
    expires_at DATETIME NOT NULL,
    created_at DATETIME NOT NULL,
    consumed_at DATETIME NULL,
    INDEX idx_webauthn_challenges_active (ceremony_type, consumed_at, expires_at),
    INDEX idx_webauthn_challenges_user (user_id, ceremony_type, consumed_at),
    INDEX idx_webauthn_challenges_authorization (authorization_id, ceremony_type, consumed_at, expires_at),
    INDEX idx_webauthn_challenges_requester (requester_hash, ceremony_type, consumed_at, expires_at)
);

CREATE TABLE webauthn_authorizations (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    email_token_hash VARCHAR(64) NOT NULL UNIQUE,
    flow_token_hash VARCHAR(64) NOT NULL UNIQUE,
    continuation_token_hash VARCHAR(64) NOT NULL UNIQUE,
    browser_binding_hash VARCHAR(64) NOT NULL,
    initiating_session_hash VARCHAR(64) NOT NULL,
    authorization_token_hash VARCHAR(64) NULL UNIQUE,
    user_id BIGINT NOT NULL,
    requested_by BIGINT NOT NULL,
    purpose VARCHAR(32) NOT NULL,
    email_snapshot VARCHAR(255) NOT NULL,
    new_device_identifier VARCHAR(160) NULL,
    request_device VARCHAR(160) NOT NULL,
    request_browser VARCHAR(128) NOT NULL,
    request_platform VARCHAR(128) NOT NULL,
    request_ip VARCHAR(64) NOT NULL,
    continuation_owner VARCHAR(32) NOT NULL,
    requested_locale VARCHAR(8) NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'EMAIL_PENDING',
    email_expires_at DATETIME NOT NULL,
    authorization_expires_at DATETIME NULL,
    created_at DATETIME NOT NULL,
    email_verified_at DATETIME NULL,
    authorization_issued_at DATETIME NULL,
    authorization_consumed_at DATETIME NULL,
    completed_at DATETIME NULL,
    consumed_at DATETIME NULL,
    INDEX idx_webauthn_authorizations_active (user_id, purpose, status, email_expires_at),
    INDEX idx_webauthn_authorizations_lock_order (user_id, id)
);

CREATE TABLE webauthn_authorization_targets (
    authorization_id BIGINT NOT NULL,
    credential_row_id BIGINT NOT NULL,
    device_identifier VARCHAR(160) NOT NULL,
    PRIMARY KEY (authorization_id, credential_row_id),
    INDEX idx_webauthn_authorization_targets_credential (credential_row_id, authorization_id)
);

CREATE TABLE tasks (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    task_key VARCHAR(64) NOT NULL UNIQUE,
    user_id BIGINT NOT NULL,
    title VARCHAR(255),
    summary TEXT,
    email_notifications_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    status VARCHAR(64) NOT NULL DEFAULT 'CREATED',
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    last_reported_at DATETIME NULL,
    last_status_checked_at DATETIME NULL,
    ready_at DATETIME NULL,
    confirmed_done_at DATETIME NULL,
    cancelled_at DATETIME NULL,
    INDEX idx_tasks_user (user_id),
    INDEX idx_tasks_status (status)
);

CREATE TABLE task_events (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    task_id BIGINT NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    summary VARCHAR(512),
    detail TEXT,
    cert_id BIGINT NULL,
    source_ip VARCHAR(64),
    user_agent VARCHAR(255),
    body_hash VARCHAR(128),
    created_at DATETIME NOT NULL,
    INDEX idx_task_events_task (task_id, id),
    INDEX idx_task_events_created (created_at, task_id)
);

CREATE TABLE ca_issuers (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    issuer_key_id VARCHAR(128) NOT NULL UNIQUE,
    subject_dn VARCHAR(512) NOT NULL,
    serial_number VARCHAR(128) NOT NULL,
    cert_fingerprint VARCHAR(128) NOT NULL UNIQUE,
    cert_pem TEXT NOT NULL,
    chain_pem TEXT,
    mode VARCHAR(32) NOT NULL,
    status VARCHAR(32) NOT NULL,
    trusted BOOLEAN NOT NULL DEFAULT TRUE,
    not_before DATETIME NOT NULL,
    not_after DATETIME NOT NULL,
    created_at DATETIME NOT NULL,
    activated_at DATETIME NULL,
    deactivated_at DATETIME NULL,
    untrusted_at DATETIME NULL,
    untrusted_by BIGINT NULL
);

CREATE TABLE task_certificates (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    task_id BIGINT NOT NULL,
    issuer_id BIGINT NOT NULL,
    cert_serial VARCHAR(128) NOT NULL,
    cert_fingerprint VARCHAR(128) NOT NULL UNIQUE,
    cert_pem TEXT NOT NULL,
    public_key_pem TEXT NOT NULL,
    private_key_pem TEXT NULL,
    not_before DATETIME NOT NULL,
    not_after DATETIME NOT NULL,
    status VARCHAR(64) NOT NULL,
    revoked_at DATETIME NULL,
    superseded_by BIGINT NULL,
    bundle_version INT NOT NULL,
    created_at DATETIME NOT NULL,
    active_task_id BIGINT GENERATED ALWAYS AS (
        CASE WHEN status = 'ACTIVE' THEN task_id ELSE NULL END
    ) STORED,
    INDEX idx_task_certificates_task (task_id, status),
    UNIQUE KEY uk_task_certificates_one_active (active_task_id)
);

CREATE TABLE request_nonces (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    cert_fingerprint VARCHAR(128) NOT NULL,
    nonce VARCHAR(128) NOT NULL,
    created_at DATETIME NOT NULL,
    expires_at DATETIME NOT NULL,
    UNIQUE KEY uk_cert_nonce (cert_fingerprint, nonce),
    INDEX idx_request_nonces_expires (expires_at)
);

CREATE TABLE notification_settings (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    user_id BIGINT NOT NULL UNIQUE,
    email_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    email_policy VARCHAR(32) NOT NULL DEFAULT 'DIGEST',
    digest_interval_minutes INT NOT NULL DEFAULT 1,
    ready_notify_immediately BOOLEAN NOT NULL DEFAULT TRUE,
    default_task_email_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
);

CREATE TABLE email_threads (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    task_id BIGINT NOT NULL UNIQUE,
    root_message_id VARCHAR(255),
    subject VARCHAR(255),
    last_sent_at DATETIME NULL,
    created_at DATETIME NOT NULL
);

CREATE TABLE notification_outbox (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    user_id BIGINT NOT NULL,
    task_id BIGINT NOT NULL,
    event_id BIGINT NULL,
    channel VARCHAR(32) NOT NULL DEFAULT 'EMAIL',
    policy VARCHAR(32) NOT NULL,
    recipient VARCHAR(255) NOT NULL,
    subject VARCHAR(255) NOT NULL,
    body TEXT NOT NULL,
    thread_root_message_id VARCHAR(255),
    in_reply_to VARCHAR(255),
    status VARCHAR(32) NOT NULL DEFAULT 'PENDING',
    error TEXT,
    delivery_attempts INT NOT NULL DEFAULT 0,
    last_delivery_attempt_at DATETIME NULL,
    created_at DATETIME NOT NULL,
    sent_at DATETIME NULL,
    INDEX idx_notification_outbox_status (status, delivery_attempts, created_at),
    INDEX idx_notification_outbox_task (task_id, user_id, status, delivery_attempts, id)
);

CREATE TABLE task_security_notifications (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    reason_code VARCHAR(64) NOT NULL DEFAULT 'ISSUER_NOT_TRUSTED',
    last_reason_code VARCHAR(64) NOT NULL DEFAULT 'ISSUER_NOT_TRUSTED',
    notification_date DATE NOT NULL,
    user_id BIGINT NOT NULL,
    task_id BIGINT NOT NULL,
    issuer_id BIGINT NOT NULL,
    cert_id BIGINT NOT NULL,
    cert_fingerprint VARCHAR(128) NOT NULL,
    recipient VARCHAR(255) NOT NULL,
    locale VARCHAR(8) NULL,
    event_type VARCHAR(64) NOT NULL,
    source_ip VARCHAR(64) NULL,
    last_source_ip VARCHAR(64) NULL,
    attempted_at DATETIME NOT NULL,
    last_attempted_at DATETIME NOT NULL,
    attempt_count INT NOT NULL DEFAULT 1,
    status VARCHAR(32) NOT NULL DEFAULT 'QUEUED',
    error TEXT NULL,
    delivery_attempts INT NOT NULL DEFAULT 0,
    last_delivery_attempt_at DATETIME NULL,
    created_at DATETIME NOT NULL,
    sent_at DATETIME NULL,
    UNIQUE KEY uk_task_security_daily (task_id, notification_date),
    INDEX idx_issuer_security_status_created (status, delivery_attempts, created_at),
    INDEX idx_issuer_security_user_created (user_id, created_at)
);

CREATE TABLE audit_logs (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    actor_user_id BIGINT NULL,
    action VARCHAR(128) NOT NULL,
    target_type VARCHAR(64),
    target_id VARCHAR(128),
    success BOOLEAN NOT NULL,
    ip VARCHAR(64),
    detail TEXT,
    category VARCHAR(16) NOT NULL DEFAULT 'ACTIVITY',
    created_at DATETIME NOT NULL,
    INDEX idx_audit_category_created (category, created_at),
    INDEX idx_audit_created (created_at)
);

CREATE TABLE system_settings (
    setting_key VARCHAR(128) PRIMARY KEY,
    setting_value TEXT,
    updated_by BIGINT NULL,
    updated_at DATETIME NOT NULL
);

CREATE TABLE email_verifications (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    user_id BIGINT NULL,
    email VARCHAR(255) NOT NULL,
    token_hash VARCHAR(64) NOT NULL,
    purpose VARCHAR(32) NOT NULL,
    requested_locale VARCHAR(8) NULL,
    consumed BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at DATETIME NOT NULL,
    created_at DATETIME NOT NULL,
    consumed_at DATETIME NULL,
    UNIQUE KEY uk_email_verifications_token_hash (token_hash),
    INDEX idx_email_verifications_active (purpose, user_id, email, consumed, expires_at)
);

CREATE TABLE task_package_links (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    token_hash VARCHAR(128) NOT NULL UNIQUE,
    token_value VARCHAR(256) NOT NULL,
    task_id BIGINT NOT NULL,
    user_id BIGINT NOT NULL,
    platform VARCHAR(16) NOT NULL,
    expires_at DATETIME NOT NULL,
    created_at DATETIME NOT NULL,
    used_count BIGINT NOT NULL DEFAULT 0,
    last_used_at DATETIME NULL,
    package_path VARCHAR(1024) NULL,
    package_filename VARCHAR(255) NULL,
    package_content_type VARCHAR(128) NULL,
    package_created_at DATETIME NULL,
    INDEX idx_task_package_links_expires (expires_at),
    INDEX idx_task_package_links_task (task_id),
    INDEX idx_task_package_links_user_created (user_id, created_at),
    INDEX idx_task_package_links_active (task_id, user_id, platform, expires_at)
);
