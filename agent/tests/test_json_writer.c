#include "json_writer.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_basic_event(void) {
    char buf[1024];
    int rc = json_build_event(buf, sizeof(buf), "agent001", "web-01", "10.0.0.5", "/var/log/auth.log",
                               "2026-06-20T10:00:00Z", "Failed password for root from 10.0.0.5");
    assert(rc == 0);
    assert(strstr(buf, "\"agent_id\":\"agent001\"") != NULL);
    assert(strstr(buf, "\"hostname\":\"web-01\"") != NULL);
    assert(strstr(buf, "\"ip_address\":\"10.0.0.5\"") != NULL);
    assert(strstr(buf, "\"log_source\":\"/var/log/auth.log\"") != NULL);
    assert(strstr(buf, "\"timestamp\":\"2026-06-20T10:00:00Z\"") != NULL);
    assert(strstr(buf, "\"message\":\"Failed password for root from 10.0.0.5\"") != NULL);
}

static void test_omits_empty_ip_address(void) {
    char buf[1024];
    int rc = json_build_event(buf, sizeof(buf), "agent001", "web-01", NULL, "/var/log/auth.log",
                               "2026-06-20T10:00:00Z", "hello");
    assert(rc == 0);
    assert(strstr(buf, "ip_address") == NULL);

    rc = json_build_event(buf, sizeof(buf), "agent001", "web-01", "", "/var/log/auth.log", "2026-06-20T10:00:00Z",
                           "hello");
    assert(rc == 0);
    assert(strstr(buf, "ip_address") == NULL);
}

static void test_escapes_quotes_and_backslashes(void) {
    char buf[1024];
    int rc = json_build_event(buf, sizeof(buf), "agent001", "web-01", NULL, "/var/log/auth.log",
                               "2026-06-20T10:00:00Z", "path \"C:\\temp\" was accessed");
    assert(rc == 0);
    assert(strstr(buf, "\\\"C:\\\\temp\\\"") != NULL);
}

static void test_escapes_control_characters(void) {
    char buf[1024];
    char message[16];
    message[0] = 'a';
    message[1] = '\x01';
    message[2] = 'b';
    message[3] = '\0';

    int rc = json_build_event(buf, sizeof(buf), "agent001", "web-01", NULL, "/var/log/auth.log",
                               "2026-06-20T10:00:00Z", message);
    assert(rc == 0);
    assert(strstr(buf, "\\u0001") != NULL);
}

static void test_buffer_too_small_fails_safely(void) {
    char buf[8];
    int rc = json_build_event(buf, sizeof(buf), "agent001", "web-01", NULL, "/var/log/auth.log",
                               "2026-06-20T10:00:00Z", "hello");
    assert(rc == -1);
}

int main(void) {
    test_basic_event();
    test_omits_empty_ip_address();
    test_escapes_quotes_and_backslashes();
    test_escapes_control_characters();
    test_buffer_too_small_fails_safely();
    printf("test_json_writer: all tests passed\n");
    return 0;
}
