CREATE TABLE task_folders (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    user_id BIGINT NOT NULL,
    name VARCHAR(80) NOT NULL,
    name_key VARCHAR(240) NOT NULL,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    UNIQUE KEY uk_task_folders_user_name (user_id, name_key),
    INDEX idx_task_folders_user_id (user_id, id),
    CONSTRAINT fk_task_folders_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE task_folder_tasks (
    folder_id BIGINT NOT NULL,
    task_id BIGINT NOT NULL,
    PRIMARY KEY (folder_id, task_id),
    INDEX idx_task_folder_tasks_task (task_id, folder_id),
    CONSTRAINT fk_task_folder_tasks_folder FOREIGN KEY (folder_id) REFERENCES task_folders (id) ON DELETE CASCADE,
    CONSTRAINT fk_task_folder_tasks_task FOREIGN KEY (task_id) REFERENCES tasks (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
