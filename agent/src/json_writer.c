/* Minimal, dependency-free JSON encoder for the fixed event shape the
 * manager expects (docs/protocol.md). Hand-rolled rather than vendoring
 * a JSON library, since the agent only ever needs to encode, never parse,
 * full objects - parsing the manager's ack is a much smaller problem
 * handled separately in tcp_client.c.
 */

#include "json_writer.h"

#include <stdio.h>
#include <string.h>

static int append_str(char *buf, size_t buf_size, size_t *offset, const char *s, size_t len) {
    if (*offset + len >= buf_size) {
        return -1;
    }
    memcpy(buf + *offset, s, len);
    *offset += len;
    return 0;
}

int json_escape_append(char *buf, size_t buf_size, size_t *offset, const char *value) {
    if (append_str(buf, buf_size, offset, "\"", 1) != 0) {
        return -1;
    }

    for (const unsigned char *p = (const unsigned char *)value; *p; p++) {
        char escaped[8];
        const char *out;
        size_t out_len;

        switch (*p) {
            case '"':
                out = "\\\"";
                out_len = 2;
                break;
            case '\\':
                out = "\\\\";
                out_len = 2;
                break;
            case '\n':
                out = "\\n";
                out_len = 2;
                break;
            case '\r':
                out = "\\r";
                out_len = 2;
                break;
            case '\t':
                out = "\\t";
                out_len = 2;
                break;
            default:
                if (*p < 0x20) {
                    snprintf(escaped, sizeof(escaped), "\\u%04x", *p);
                    out = escaped;
                    out_len = 6;
                } else {
                    out = (const char *)p;
                    out_len = 1;
                }
        }

        if (append_str(buf, buf_size, offset, out, out_len) != 0) {
            return -1;
        }
    }

    return append_str(buf, buf_size, offset, "\"", 1);
}

int json_build_event(
    char *buf,
    size_t buf_size,
    const char *agent_id,
    const char *hostname,
    const char *ip_address,
    const char *log_source,
    const char *timestamp,
    const char *message
) {
    size_t offset = 0;

#define APPEND_LIT(lit)                                                        \
    do {                                                                       \
        if (append_str(buf, buf_size, &offset, lit, strlen(lit)) != 0) {       \
            return -1;                                                        \
        }                                                                      \
    } while (0)

#define APPEND_FIELD(key, value)                                               \
    do {                                                                       \
        APPEND_LIT("\"" key "\":");                                            \
        if (json_escape_append(buf, buf_size, &offset, value) != 0) {          \
            return -1;                                                        \
        }                                                                      \
    } while (0)

    APPEND_LIT("{");
    APPEND_FIELD("agent_id", agent_id);
    APPEND_LIT(",");
    APPEND_FIELD("hostname", hostname);
    APPEND_LIT(",");
    if (ip_address != NULL && ip_address[0] != '\0') {
        APPEND_FIELD("ip_address", ip_address);
        APPEND_LIT(",");
    }
    APPEND_FIELD("log_source", log_source);
    APPEND_LIT(",");
    APPEND_FIELD("timestamp", timestamp);
    APPEND_LIT(",");
    APPEND_FIELD("message", message);
    APPEND_LIT("}");

#undef APPEND_LIT
#undef APPEND_FIELD

    if (offset >= buf_size) {
        return -1;
    }
    buf[offset] = '\0';
    return 0;
}
