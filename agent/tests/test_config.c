#include "config.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void write_file(const char *path, const char *contents) {
    FILE *f = fopen(path, "w");
    fputs(contents, f);
    fclose(f);
}

static void test_loads_valid_config(void) {
    const char *path = "/tmp/test_agent_config_valid.conf";
    write_file(path,
                "agent_id=agent001\n"
                "manager_host=127.0.0.1\n"
                "manager_port=9000\n"
                "log_sources=/var/log/auth.log, /var/log/syslog\n"
                "reconnect_initial_delay_seconds=2\n"
                "reconnect_max_delay_seconds=60\n");

    agent_config_t config;
    int rc = config_load(path, &config);
    assert(rc == 0);
    assert(strcmp(config.agent_id, "agent001") == 0);
    assert(strcmp(config.manager_host, "127.0.0.1") == 0);
    assert(config.manager_port == 9000);
    assert(config.log_source_count == 2);
    assert(strcmp(config.log_sources[0], "/var/log/auth.log") == 0);
    assert(strcmp(config.log_sources[1], "/var/log/syslog") == 0);
    assert(config.reconnect_initial_delay_seconds == 2);
    assert(config.reconnect_max_delay_seconds == 60);

    remove(path);
}

static void test_ignores_comments_and_blank_lines(void) {
    const char *path = "/tmp/test_agent_config_comments.conf";
    write_file(path,
                "# this is a comment\n"
                "\n"
                "agent_id=agent002\n"
                "manager_host=10.0.0.1\n"
                "log_sources=/var/log/syslog\n");

    agent_config_t config;
    int rc = config_load(path, &config);
    assert(rc == 0);
    assert(strcmp(config.agent_id, "agent002") == 0);

    remove(path);
}

static void test_rejects_missing_required_fields(void) {
    const char *path = "/tmp/test_agent_config_invalid.conf";
    write_file(path, "manager_host=127.0.0.1\n");

    agent_config_t config;
    int rc = config_load(path, &config);
    assert(rc == -1);

    remove(path);
}

static void test_applies_defaults(void) {
    const char *path = "/tmp/test_agent_config_defaults.conf";
    write_file(path,
                "agent_id=agent001\n"
                "manager_host=127.0.0.1\n"
                "log_sources=/var/log/auth.log\n");

    agent_config_t config;
    int rc = config_load(path, &config);
    assert(rc == 0);
    assert(config.manager_port == 9000);
    assert(config.reconnect_initial_delay_seconds == 1);
    assert(config.reconnect_max_delay_seconds == 30);

    remove(path);
}

static void test_missing_file_fails(void) {
    agent_config_t config;
    int rc = config_load("/tmp/does-not-exist-agent.conf", &config);
    assert(rc == -1);
}

int main(void) {
    test_loads_valid_config();
    test_ignores_comments_and_blank_lines();
    test_rejects_missing_required_fields();
    test_applies_defaults();
    test_missing_file_fails();
    printf("test_config: all tests passed\n");
    return 0;
}
