CREATE TABLE task_agent_messages (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    task_id BIGINT NOT NULL,
    content TEXT NOT NULL,
    receipt_token VARCHAR(43) NULL,
    created_at DATETIME NOT NULL,
    offered_at DATETIME NULL,
    received_at DATETIME NULL,
    cancelled_at DATETIME NULL,
    INDEX idx_task_agent_messages_queue (task_id, received_at, cancelled_at, id),
    INDEX idx_task_agent_messages_history (task_id, id),
    INDEX idx_task_agent_messages_retention (created_at),
    CONSTRAINT fk_task_agent_messages_task FOREIGN KEY (task_id) REFERENCES tasks (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

INSERT INTO system_settings(setting_key,setting_value,updated_at)
VALUES('pki.agent-response-signing-key','UNINITIALIZED',CURRENT_TIMESTAMP);
