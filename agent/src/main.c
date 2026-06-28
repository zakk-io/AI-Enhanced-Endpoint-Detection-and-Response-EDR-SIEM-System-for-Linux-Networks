/* EDR Endpoint Agent entry point: loads config, watches the configured
 * log files, and forwards new lines to the Central Manager over TCP per
 * docs/protocol.md, reconnecting with capped exponential backoff if the
 * manager is unreachable. Best-effort forwarding: lines that can't be
 * sent while disconnected are dropped, not queued (see agent/README.md).
 */

#include "config.h"
#include "json_writer.h"
#include "log_watcher.h"
#include "tcp_client.h"

#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/select.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_running = 1;

static agent_config_t g_config;
static int g_socket_fd = -1;
static int g_reconnect_delay;
static time_t g_next_reconnect_attempt = 0;
static char g_hostname[256];
static char g_local_ip[64] = "";

static void handle_signal(int sig) {
    (void)sig;
    g_running = 0;
}

static void get_local_ip(char *buf, size_t buf_size) {
    buf[0] = '\0';
    struct ifaddrs *ifaddr;
    if (getifaddrs(&ifaddr) == -1) {
        return;
    }

    for (struct ifaddrs *ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr == NULL || ifa->ifa_addr->sa_family != AF_INET) {
            continue;
        }
        if (strcmp(ifa->ifa_name, "lo") == 0) {
            continue;
        }
        struct sockaddr_in *addr = (struct sockaddr_in *)ifa->ifa_addr;
        inet_ntop(AF_INET, &addr->sin_addr, buf, buf_size);
        break;
    }

    freeifaddrs(ifaddr);
}

static void iso8601_now(char *buf, size_t buf_size) {
    time_t now = time(NULL);
    struct tm tm_utc;
    gmtime_r(&now, &tm_utc);
    strftime(buf, buf_size, "%Y-%m-%dT%H:%M:%SZ", &tm_utc);
}

static void schedule_reconnect(void) {
    g_next_reconnect_attempt = time(NULL) + g_reconnect_delay;
    fprintf(stderr, "agent: will retry connecting in %ds\n", g_reconnect_delay);
    g_reconnect_delay *= 2;
    if (g_reconnect_delay > g_config.reconnect_max_delay_seconds) {
        g_reconnect_delay = g_config.reconnect_max_delay_seconds;
    }
}

static void try_connect(void) {
    g_socket_fd = tcp_client_connect(g_config.manager_host, g_config.manager_port);
    if (g_socket_fd >= 0) {
        printf("agent: connected to %s:%d\n", g_config.manager_host, g_config.manager_port);
        g_reconnect_delay = g_config.reconnect_initial_delay_seconds;
    } else {
        fprintf(stderr, "agent: connect to %s:%d failed\n", g_config.manager_host, g_config.manager_port);
        schedule_reconnect();
    }
}

static void on_new_line(const log_source_t *source, const char *line) {
    if (g_socket_fd < 0) {
        fprintf(stderr, "agent: dropped line from %s (not connected): %s\n", source->path, line);
        return;
    }

    char timestamp[32];
    iso8601_now(timestamp, sizeof(timestamp));

    char json[8704];
    if (json_build_event(json, sizeof(json), g_config.agent_id, g_hostname, g_local_ip, source->path, timestamp,
                          line) != 0) {
        fprintf(stderr, "agent: event too large to encode, dropping one line from %s\n", source->path);
        return;
    }

    if (tcp_client_send_line(g_socket_fd, json) != 0) {
        fprintf(stderr, "agent: send failed, connection lost\n");
        tcp_client_close(g_socket_fd);
        g_socket_fd = -1;
        g_reconnect_delay = g_config.reconnect_initial_delay_seconds;
        schedule_reconnect();
    }
}

int main(int argc, char **argv) {
    const char *config_path = (argc > 1) ? argv[1] : "config/agent.conf";

    /* Line-buffer stdout so log output appears promptly even when
     * redirected to a file or journal, not just on an interactive TTY. */
    setvbuf(stdout, NULL, _IOLBF, 0);

    if (config_load(config_path, &g_config) != 0) {
        return 1;
    }

    if (gethostname(g_hostname, sizeof(g_hostname)) != 0) {
        strncpy(g_hostname, "unknown-host", sizeof(g_hostname) - 1);
    }
    get_local_ip(g_local_ip, sizeof(g_local_ip));

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    log_watcher_t watcher;
    if (log_watcher_init(&watcher, g_config.log_sources, g_config.log_source_count) != 0) {
        fprintf(stderr, "agent: failed to watch any configured log source\n");
        return 1;
    }

    int critical_files_watched = 0;
    if (g_config.critical_file_count > 0) {
        critical_files_watched =
            log_watcher_watch_critical_files(&watcher, g_config.critical_files, g_config.critical_file_count);
    }

    g_reconnect_delay = g_config.reconnect_initial_delay_seconds;
    try_connect();

    printf("agent: %s monitoring %d log source(s), forwarding to %s:%d\n", g_config.agent_id,
           g_config.log_source_count, g_config.manager_host, g_config.manager_port);
    if (g_config.critical_file_count > 0) {
        printf("agent: real-time file-integrity watch active on %d of %d configured critical file(s)\n",
               critical_files_watched, g_config.critical_file_count);
    }

    while (g_running) {
        if (g_socket_fd < 0 && time(NULL) >= g_next_reconnect_attempt) {
            try_connect();
        }

        fd_set read_fds;
        FD_ZERO(&read_fds);
        FD_SET(watcher.inotify_fd, &read_fds);

        struct timeval timeout = {.tv_sec = 2, .tv_usec = 0};
        int ready = select(watcher.inotify_fd + 1, &read_fds, NULL, NULL, &timeout);

        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        log_watcher_poll(&watcher, on_new_line);
    }

    printf("agent: shutting down\n");
    log_watcher_close(&watcher);
    tcp_client_close(g_socket_fd);
    return 0;
}
