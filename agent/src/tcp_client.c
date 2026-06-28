#include "tcp_client.h"

#include <netdb.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int tcp_client_connect(const char *host, int port) {
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *result = NULL;
    if (getaddrinfo(host, port_str, &hints, &result) != 0) {
        return -1;
    }

    int fd = -1;
    for (struct addrinfo *rp = result; rp != NULL; rp = rp->ai_next) {
        fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd == -1) {
            continue;
        }
        if (connect(fd, rp->ai_addr, rp->ai_addrlen) == 0) {
            break;
        }
        close(fd);
        fd = -1;
    }

    freeaddrinfo(result);

    if (fd != -1) {
        /* The manager replies only after the event is fully processed -
         * rule engine, then (for suspicious/critical events) a Gemini AI
         * call plus an SMTP send for any resulting alert. That round trip
         * routinely takes 10+ seconds, so the timeout must comfortably
         * exceed it; otherwise recv() times out on exactly the events that
         * matter most (the ones that trigger an alert), the agent logs a
         * false "connection lost", and reconnects even though the manager
         * already stored the event and sent the alert successfully. */
        struct timeval timeout = {.tv_sec = 30, .tv_usec = 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    }

    return fd;
}

int tcp_client_send_line(int fd, const char *line) {
    char buf[8704];
    int written = snprintf(buf, sizeof(buf), "%s\n", line);
    if (written < 0 || (size_t)written >= sizeof(buf)) {
        return -1;
    }

    ssize_t sent = send(fd, buf, (size_t)written, 0);
    if (sent <= 0 || (size_t)sent != (size_t)written) {
        return -1;
    }

    char response[4096];
    ssize_t received = recv(fd, response, sizeof(response) - 1, 0);
    if (received <= 0) {
        return -1;
    }
    response[received] = '\0';

    return 0;
}

void tcp_client_close(int fd) {
    if (fd >= 0) {
        close(fd);
    }
}
