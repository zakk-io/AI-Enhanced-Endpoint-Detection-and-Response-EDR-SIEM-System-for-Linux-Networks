#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void trim(char *s) {
    char *start = s;
    while (*start == ' ' || *start == '\t') {
        start++;
    }
    if (start != s) {
        memmove(s, start, strlen(start) + 1);
    }

    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r' || s[len - 1] == ' ' || s[len - 1] == '\t')) {
        s[--len] = '\0';
    }
}

static void parse_comma_list(const char *value, char dest[][CONFIG_MAX_STRING], int *count) {
    char buffer[2048];
    strncpy(buffer, value, sizeof(buffer) - 1);
    buffer[sizeof(buffer) - 1] = '\0';

    *count = 0;
    char *token = strtok(buffer, ",");
    while (token != NULL && *count < CONFIG_MAX_LOG_SOURCES) {
        trim(token);
        if (token[0] != '\0') {
            strncpy(dest[*count], token, CONFIG_MAX_STRING - 1);
            dest[*count][CONFIG_MAX_STRING - 1] = '\0';
            (*count)++;
        }
        token = strtok(NULL, ",");
    }
}

int config_load(const char *path, agent_config_t *config) {
    FILE *file = fopen(path, "r");
    if (file == NULL) {
        fprintf(stderr, "config: cannot open %s\n", path);
        return -1;
    }

    memset(config, 0, sizeof(*config));
    config->manager_port = 9000;
    config->reconnect_initial_delay_seconds = 1;
    config->reconnect_max_delay_seconds = 30;

    char line[2048];
    while (fgets(line, sizeof(line), file) != NULL) {
        trim(line);
        if (line[0] == '\0' || line[0] == '#') {
            continue;
        }

        char *eq = strchr(line, '=');
        if (eq == NULL) {
            continue;
        }

        *eq = '\0';
        char *key = line;
        char *value = eq + 1;
        trim(key);
        trim(value);

        if (strcmp(key, "agent_id") == 0) {
            strncpy(config->agent_id, value, CONFIG_MAX_STRING - 1);
        } else if (strcmp(key, "manager_host") == 0) {
            strncpy(config->manager_host, value, CONFIG_MAX_STRING - 1);
        } else if (strcmp(key, "manager_port") == 0) {
            config->manager_port = atoi(value);
        } else if (strcmp(key, "log_sources") == 0) {
            parse_comma_list(value, config->log_sources, &config->log_source_count);
        } else if (strcmp(key, "critical_files") == 0) {
            parse_comma_list(value, config->critical_files, &config->critical_file_count);
        } else if (strcmp(key, "reconnect_initial_delay_seconds") == 0) {
            config->reconnect_initial_delay_seconds = atoi(value);
        } else if (strcmp(key, "reconnect_max_delay_seconds") == 0) {
            config->reconnect_max_delay_seconds = atoi(value);
        }
    }

    fclose(file);

    if (config->agent_id[0] == '\0' || config->manager_host[0] == '\0' || config->log_source_count == 0) {
        fprintf(stderr, "config: agent_id, manager_host, and log_sources are required\n");
        return -1;
    }

    return 0;
}
