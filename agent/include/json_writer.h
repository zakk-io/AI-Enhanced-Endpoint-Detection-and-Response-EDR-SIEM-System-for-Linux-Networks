#ifndef JSON_WRITER_H
#define JSON_WRITER_H

#include <stddef.h>

/* Appends an escaped, quoted JSON string value to buf at *offset.
 * Returns 0 on success, -1 if buf is too small. */
int json_escape_append(char *buf, size_t buf_size, size_t *offset, const char *value);

/* Builds one agent event object matching docs/protocol.md.
 * ip_address may be NULL or empty to omit the optional field.
 * Returns 0 on success, -1 if buf is too small to hold the result. */
int json_build_event(
    char *buf,
    size_t buf_size,
    const char *agent_id,
    const char *hostname,
    const char *ip_address,
    const char *log_source,
    const char *timestamp,
    const char *message
);

#endif
