/* Watches one or more log files for appended lines, using inotify as a
 * wakeup signal only (not for its event payload - we just re-scan every
 * source on any wakeup, which is simpler and more robust than matching
 * inotify_event watch descriptors back to sources).
 *
 * Handles log rotation (logrotate's create+rename, or copytruncate) by
 * comparing the inode and size of the path on disk against what we have
 * open; a mismatch means the file was replaced or truncated, so we
 * reopen. On reopen we don't always replay from byte 0: see
 * find_resume_offset's comment for why a real file - bash's
 * ~/.bash_history - shrinks without actually resetting to empty, and
 * why blindly replaying from 0 there would re-forward the same already-
 * seen lines every time any shell exits.
 *
 * Also supports a second, different kind of watch: real-time file
 * integrity monitoring on specific files (log_watcher_watch_critical_files),
 * where we *do* need to match the inotify_event's watch descriptor back
 * to the exact file, since each one is reported as its own event rather
 * than tailed for new lines.
 */

#include "log_watcher.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* Real modifications to a watched file can fire several inotify events
 * in quick succession for one logical edit (open+write+close); without
 * this, a single `echo ... >> /etc/hosts` could be reported 2-3 times. */
#define FILE_WATCH_DEBOUNCE_SECONDS 2

/* Cap how much of a shrunk file we'll scan looking for a resume point,
 * so a pathologically large file can't stall the agent - falls back to
 * full replay from 0 beyond this, same as if no match were found. */
#define ROTATION_RESUME_SCAN_CAP (8 * 1024 * 1024)

static int open_and_seek_end(log_source_t *source) {
    source->fd = open(source->path, O_RDONLY);
    if (source->fd == -1) {
        fprintf(stderr, "log_watcher: cannot open %s\n", source->path);
        return -1;
    }

    struct stat st;
    if (fstat(source->fd, &st) == -1) {
        close(source->fd);
        source->fd = -1;
        return -1;
    }

    source->inode = st.st_ino;
    source->offset = st.st_size; /* start at end: never replay history */
    source->pending_len = 0;
    return 0;
}

int log_watcher_init(log_watcher_t *watcher, const char paths[][LOG_WATCHER_MAX_PATH], int path_count) {
    watcher->inotify_fd = inotify_init1(IN_NONBLOCK);
    if (watcher->inotify_fd == -1) {
        fprintf(stderr, "log_watcher: inotify_init1 failed\n");
        return -1;
    }

    watcher->source_count = 0;
    watcher->file_watch_count = 0;
    for (int i = 0; i < path_count && watcher->source_count < LOG_WATCHER_MAX_SOURCES; i++) {
        log_source_t *source = &watcher->sources[watcher->source_count];
        memset(source, 0, sizeof(*source));
        strncpy(source->path, paths[i], LOG_WATCHER_MAX_PATH - 1);

        if (open_and_seek_end(source) != 0) {
            continue;
        }

        source->watch_descriptor = inotify_add_watch(watcher->inotify_fd, source->path, IN_MODIFY);
        if (source->watch_descriptor == -1) {
            fprintf(stderr, "log_watcher: cannot watch %s\n", source->path);
            close(source->fd);
            continue;
        }

        watcher->source_count++;
    }

    return watcher->source_count > 0 ? 0 : -1;
}

int log_watcher_watch_critical_files(log_watcher_t *watcher, const char paths[][LOG_WATCHER_MAX_PATH],
                                      int path_count) {
    watcher->file_watch_count = 0;
    for (int i = 0; i < path_count && watcher->file_watch_count < LOG_WATCHER_MAX_FILE_WATCHES; i++) {
        file_watch_t *watch = &watcher->file_watches[watcher->file_watch_count];
        memset(watch, 0, sizeof(*watch));
        strncpy(watch->path, paths[i], LOG_WATCHER_MAX_PATH - 1);

        watch->watch_descriptor = inotify_add_watch(watcher->inotify_fd, watch->path, IN_MODIFY | IN_ATTRIB);
        if (watch->watch_descriptor == -1) {
            fprintf(stderr,
                    "log_watcher: cannot watch critical file %s (missing, or needs root - e.g. "
                    "/etc/shadow/sudoers are unreadable by a normal user by design)\n",
                    watch->path);
            continue;
        }

        watcher->file_watch_count++;
    }

    return watcher->file_watch_count;
}

static void report_critical_file_change(file_watch_t *watch, log_line_callback_t callback) {
    time_t now = time(NULL);
    if (watch->last_reported != 0 && now - watch->last_reported < FILE_WATCH_DEBOUNCE_SECONDS) {
        return;
    }
    watch->last_reported = now;

    char message[LOG_WATCHER_MAX_PATH + 64];
    snprintf(message, sizeof(message), "%s has been modified (detected in real time by the agent)", watch->path);

    /* Tagged with the fixed "file_integrity" log_source, not the real
     * file's own path, so the manager's existing classification table
     * (which only recognizes that exact string) routes it to the
     * critical_file_modification rule with no server-side config change. */
    log_source_t synthetic_source;
    memset(&synthetic_source, 0, sizeof(synthetic_source));
    strncpy(synthetic_source.path, "file_integrity", LOG_WATCHER_MAX_PATH - 1);

    callback(&synthetic_source, message);
}

/* bash trims ~/.bash_history down to HISTFILESIZE lines on every shell
 * exit by rewriting the whole file - it shrinks, but it's a sliding
 * window of recent history, not a reset to empty the way logrotate's
 * copytruncate is. Naively replaying everything still in the file after
 * any shrink would re-forward up to HISTFILESIZE already-seen lines as
 * if they were new, every single time any terminal closes (confirmed
 * live: this produced thousands of duplicate events in one burst).
 *
 * To resume correctly for both cases, look for the last line we'd
 * already forwarded (source->last_line) somewhere in the shrunk file:
 * if found, resume right after it (only genuinely new lines get
 * forwarded). If not found - which is exactly what a true rotation
 * looks like, since the old content is actually gone - fall back to
 * replaying from byte 0, identical to the original behavior. */
static off_t find_resume_offset(int fd, const char *last_line, size_t last_line_len, off_t file_size) {
    if (last_line_len == 0 || file_size <= 0) {
        return 0;
    }

    size_t cap = (size_t)file_size < ROTATION_RESUME_SCAN_CAP ? (size_t)file_size : ROTATION_RESUME_SCAN_CAP;
    char *buf = malloc(cap);
    if (buf == NULL) {
        return 0;
    }

    ssize_t n = pread(fd, buf, cap, 0);
    if (n <= 0) {
        free(buf);
        return 0;
    }

    off_t resume_offset = 0;
    size_t line_start = 0;
    for (ssize_t i = 0; i < n; i++) {
        if (buf[i] == '\n') {
            size_t line_len = (size_t)i - line_start;
            if (line_len == last_line_len && memcmp(buf + line_start, last_line, last_line_len) == 0) {
                resume_offset = (off_t)i + 1; /* the byte right after this line's newline */
            }
            line_start = (size_t)i + 1;
        }
    }

    free(buf);
    return resume_offset;
}

static void handle_rotation_if_needed(log_source_t *source) {
    struct stat st;
    if (stat(source->path, &st) == -1) {
        return; /* file may be momentarily missing mid-rotation; retry next poll */
    }

    if (st.st_ino != source->inode || st.st_size < source->offset) {
        if (source->fd >= 0) {
            close(source->fd);
        }
        source->fd = open(source->path, O_RDONLY);
        if (source->fd == -1) {
            return;
        }
        source->inode = st.st_ino;
        source->offset = find_resume_offset(source->fd, source->last_line, source->last_line_len, st.st_size);
        source->pending_len = 0;
    }
}

static void drain_source(log_source_t *source, log_line_callback_t callback) {
    handle_rotation_if_needed(source);
    if (source->fd < 0) {
        return;
    }

    char chunk[4096];
    for (;;) {
        ssize_t n = pread(source->fd, chunk, sizeof(chunk), source->offset);
        if (n <= 0) {
            break;
        }
        source->offset += n;

        for (ssize_t i = 0; i < n; i++) {
            char c = chunk[i];
            if (c == '\n') {
                source->pending[source->pending_len] = '\0';
                if (source->pending_len > 0) {
                    callback(source, source->pending);
                    memcpy(source->last_line, source->pending, source->pending_len);
                    source->last_line_len = source->pending_len;
                }
                source->pending_len = 0;
            } else if (source->pending_len < LOG_WATCHER_MAX_LINE - 1) {
                source->pending[source->pending_len++] = c;
            }
            /* else: pathologically long line - silently truncated */
        }
    }
}

void log_watcher_poll(log_watcher_t *watcher, log_line_callback_t callback) {
    char event_buf[4096] __attribute__((aligned(__alignof__(struct inotify_event))));
    ssize_t len;
    while ((len = read(watcher->inotify_fd, event_buf, sizeof(event_buf))) > 0) {
        /* For log_source watches, the presence of any event is enough to
         * trigger the unconditional re-scan below - we don't need to
         * match watch descriptors for those. For critical-file watches,
         * we do need to know exactly which file fired, since each one
         * reports itself individually rather than being tailed. */
        ssize_t offset = 0;
        while (offset < len) {
            struct inotify_event *event = (struct inotify_event *)(event_buf + offset);
            for (int f = 0; f < watcher->file_watch_count; f++) {
                if (watcher->file_watches[f].watch_descriptor == event->wd) {
                    report_critical_file_change(&watcher->file_watches[f], callback);
                }
            }
            offset += (ssize_t)(sizeof(struct inotify_event) + event->len);
        }
    }

    for (int i = 0; i < watcher->source_count; i++) {
        drain_source(&watcher->sources[i], callback);
    }
}

void log_watcher_close(log_watcher_t *watcher) {
    for (int i = 0; i < watcher->source_count; i++) {
        if (watcher->sources[i].fd >= 0) {
            close(watcher->sources[i].fd);
        }
    }
    if (watcher->inotify_fd >= 0) {
        close(watcher->inotify_fd);
    }
}
