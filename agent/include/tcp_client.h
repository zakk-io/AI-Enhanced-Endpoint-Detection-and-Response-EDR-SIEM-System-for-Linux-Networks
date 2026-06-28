#ifndef TCP_CLIENT_H
#define TCP_CLIENT_H

/* Connects to host:port. Returns a connected socket fd, or -1 on failure. */
int tcp_client_connect(const char *host, int port);

/* Sends one line (newline-free) terminated with '\n', then reads and
 * discards the manager's single-line JSON ack (best-effort, with a
 * short timeout). Returns 0 on success, -1 on any I/O failure - the
 * caller should treat -1 as a dropped connection and reconnect. */
int tcp_client_send_line(int fd, const char *line);

void tcp_client_close(int fd);

#endif
