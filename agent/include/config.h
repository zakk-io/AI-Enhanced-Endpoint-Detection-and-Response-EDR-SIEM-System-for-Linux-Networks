#ifndef CONFIG_H
#define CONFIG_H

#define CONFIG_MAX_LOG_SOURCES 16
#define CONFIG_MAX_STRING 256

typedef struct {
    char agent_id[CONFIG_MAX_STRING];
    char manager_host[CONFIG_MAX_STRING];
    int manager_port;
    char log_sources[CONFIG_MAX_LOG_SOURCES][CONFIG_MAX_STRING];
    int log_source_count;
    /* Optional: specific files to watch in real time for modification,
     * for built-in file-integrity monitoring (e.g. /etc/passwd) - see
     * log_watcher_watch_critical_files. Not required; agent works fine
     * with this left empty. */
    char critical_files[CONFIG_MAX_LOG_SOURCES][CONFIG_MAX_STRING];
    int critical_file_count;
    int reconnect_initial_delay_seconds;
    int reconnect_max_delay_seconds;
} agent_config_t;

/* Loads key=value pairs from path into config (blank lines and lines
 * starting with '#' are ignored). Returns 0 on success, -1 if the file
 * can't be opened or a required field (agent_id, manager_host, at least
 * one log_sources entry) is missing. */
int config_load(const char *path, agent_config_t *config);

#endif
