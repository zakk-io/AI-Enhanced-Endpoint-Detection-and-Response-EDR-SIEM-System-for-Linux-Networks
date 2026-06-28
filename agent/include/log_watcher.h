#ifndef LOG_WATCHER_H
#define LOG_WATCHER_H

#include <sys/types.h>
#include <time.h>

#define LOG_WATCHER_MAX_SOURCES 16
#define LOG_WATCHER_MAX_LINE 8192
#define LOG_WATCHER_MAX_PATH 256
#define LOG_WATCHER_MAX_FILE_WATCHES 16

typedef struct {
    char path[LOG_WATCHER_MAX_PATH];
    int fd;
    int watch_descriptor;
    ino_t inode;
    off_t offset;
    char pending[LOG_WATCHER_MAX_LINE];
    size_t pending_len;
    /* Last complete line successfully forwarded - used to find a resume
     * point after a detected shrink, instead of blindly replaying
     * everything still in the file (see handle_rotation_if_needed). */
    char last_line[LOG_WATCHER_MAX_LINE];
    size_t last_line_len;
} log_source_t;

/* A real-time watch on one specific file (e.g. /etc/passwd) rather than
 * an append-only log: any modification/attribute change to the file
 * itself is reported, instead of tailing new lines appended to it. */
typedef struct {
    char path[LOG_WATCHER_MAX_PATH];
    int watch_descriptor;
    time_t last_reported;
} file_watch_t;

typedef struct {
    int inotify_fd;
    log_source_t sources[LOG_WATCHER_MAX_SOURCES];
    int source_count;
    file_watch_t file_watches[LOG_WATCHER_MAX_FILE_WATCHES];
    int file_watch_count;
} log_watcher_t;

typedef void (*log_line_callback_t)(const log_source_t *source, const char *line);

/* Opens and watches each path, seeking to the end of each file first -
 * the agent only forwards lines appended after it starts, never replays
 * history. Returns 0 if at least one source was opened successfully,
 * -1 if none could be (e.g. all paths missing). */
int log_watcher_init(log_watcher_t *watcher, const char paths[][LOG_WATCHER_MAX_PATH], int path_count);

/* Adds a real-time watch on each given file (e.g. /etc/passwd) for
 * modification/attribute-change events, separate from the append-only
 * log tailing above. A path that can't be watched (missing, or no
 * permission - e.g. /etc/shadow without root) is skipped with a
 * warning, same graceful-degradation behavior as log_watcher_init.
 * Returns the number of files successfully watched (0 is valid - the
 * agent still works, just without real-time file-integrity events). */
int log_watcher_watch_critical_files(log_watcher_t *watcher, const char paths[][LOG_WATCHER_MAX_PATH],
                                      int path_count);

/* Call after the inotify fd is readable, or periodically on a timeout -
 * this also re-checks every source for rotation/truncation regardless
 * of whether inotify fired, so a missed event doesn't wedge a source. */
void log_watcher_poll(log_watcher_t *watcher, log_line_callback_t callback);

void log_watcher_close(log_watcher_t *watcher);

#endif
