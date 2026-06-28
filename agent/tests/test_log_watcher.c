#include "log_watcher.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define MAX_CAPTURED 32
static char g_captured_lines[MAX_CAPTURED][LOG_WATCHER_MAX_LINE];
static char g_captured_sources[MAX_CAPTURED][LOG_WATCHER_MAX_PATH];
static int g_captured_count;

static void capture_line(const log_source_t *source, const char *line) {
    if (g_captured_count < MAX_CAPTURED) {
        strncpy(g_captured_sources[g_captured_count], source->path, LOG_WATCHER_MAX_PATH - 1);
        strncpy(g_captured_lines[g_captured_count], line, LOG_WATCHER_MAX_LINE - 1);
        g_captured_count++;
    }
}

static void reset_capture(void) {
    g_captured_count = 0;
}

static void write_file(const char *path, const char *contents) {
    FILE *f = fopen(path, "w");
    fputs(contents, f);
    fclose(f);
}

static void append_file(const char *path, const char *contents) {
    FILE *f = fopen(path, "a");
    fputs(contents, f);
    fclose(f);
}

static void test_only_forwards_lines_appended_after_init(void) {
    const char *path = "/tmp/test_log_watcher_basic.log";
    write_file(path, "old line that existed before the agent started\n");

    char paths[1][LOG_WATCHER_MAX_PATH];
    strncpy(paths[0], path, LOG_WATCHER_MAX_PATH - 1);

    log_watcher_t watcher;
    int rc = log_watcher_init(&watcher, paths, 1);
    assert(rc == 0);

    reset_capture();
    log_watcher_poll(&watcher, capture_line);
    assert(g_captured_count == 0); /* nothing new yet, pre-existing content not replayed */

    append_file(path, "Failed password for root from 10.0.0.5\n");
    log_watcher_poll(&watcher, capture_line);
    assert(g_captured_count == 1);
    assert(strcmp(g_captured_lines[0], "Failed password for root from 10.0.0.5") == 0);

    log_watcher_close(&watcher);
    remove(path);
}

static void test_handles_multiple_lines_in_one_write(void) {
    const char *path = "/tmp/test_log_watcher_multiline.log";
    write_file(path, "");

    char paths[1][LOG_WATCHER_MAX_PATH];
    strncpy(paths[0], path, LOG_WATCHER_MAX_PATH - 1);

    log_watcher_t watcher;
    assert(log_watcher_init(&watcher, paths, 1) == 0);

    append_file(path, "line one\nline two\nline three\n");
    reset_capture();
    log_watcher_poll(&watcher, capture_line);

    assert(g_captured_count == 3);
    assert(strcmp(g_captured_lines[0], "line one") == 0);
    assert(strcmp(g_captured_lines[1], "line two") == 0);
    assert(strcmp(g_captured_lines[2], "line three") == 0);

    log_watcher_close(&watcher);
    remove(path);
}

static void test_holds_partial_line_until_newline(void) {
    const char *path = "/tmp/test_log_watcher_partial.log";
    write_file(path, "");

    char paths[1][LOG_WATCHER_MAX_PATH];
    strncpy(paths[0], path, LOG_WATCHER_MAX_PATH - 1);

    log_watcher_t watcher;
    assert(log_watcher_init(&watcher, paths, 1) == 0);

    append_file(path, "incomplete line without newline yet");
    reset_capture();
    log_watcher_poll(&watcher, capture_line);
    assert(g_captured_count == 0);

    append_file(path, " - now complete\n");
    log_watcher_poll(&watcher, capture_line);
    assert(g_captured_count == 1);
    assert(strcmp(g_captured_lines[0], "incomplete line without newline yet - now complete") == 0);

    log_watcher_close(&watcher);
    remove(path);
}

static void test_detects_truncation_and_rereads_from_start(void) {
    const char *path = "/tmp/test_log_watcher_truncate.log";
    write_file(path, "this is a long line that will be truncated away\n");

    char paths[1][LOG_WATCHER_MAX_PATH];
    strncpy(paths[0], path, LOG_WATCHER_MAX_PATH - 1);

    log_watcher_t watcher;
    assert(log_watcher_init(&watcher, paths, 1) == 0);

    /* Simulate copytruncate-style rotation: file shrinks below our offset. */
    write_file(path, "hi\n");
    reset_capture();
    log_watcher_poll(&watcher, capture_line);

    assert(g_captured_count == 1);
    assert(strcmp(g_captured_lines[0], "hi") == 0);

    log_watcher_close(&watcher);
    remove(path);
}

static void test_shrink_resumes_after_last_seen_line_instead_of_replaying(void) {
    /* Reproduces bash's HISTFILESIZE trim-on-exit: the file shrinks, but
     * it's a sliding window of recent lines (the tail survives), not a
     * reset to empty - confirmed live to otherwise cause mass duplicate
     * re-forwarding of already-seen history every time a shell exits. */
    const char *path = "/tmp/test_log_watcher_trim.log";
    write_file(path, "older line 1\nolder line 2\nthe last line we will have seen\n");

    char paths[1][LOG_WATCHER_MAX_PATH];
    strncpy(paths[0], path, LOG_WATCHER_MAX_PATH - 1);

    log_watcher_t watcher;
    assert(log_watcher_init(&watcher, paths, 1) == 0);

    /* Forward all three lines first, like the agent already having
     * tailed this file for a while before the trim happens. */
    log_source_t *source = &watcher.sources[0];
    source->offset = 0;
    reset_capture();
    log_watcher_poll(&watcher, capture_line);
    assert(g_captured_count == 3);
    assert(strcmp(g_captured_lines[2], "the last line we will have seen") == 0);

    /* Simulate the trim: file shrinks, keeping the tail (last line) and
     * appending exactly one genuinely new line - same shape as bash
     * rewriting HISTFILE to its last N lines plus the newest command. */
    write_file(path, "the last line we will have seen\na genuinely new command\n");
    reset_capture();
    log_watcher_poll(&watcher, capture_line);

    assert(g_captured_count == 1);
    assert(strcmp(g_captured_lines[0], "a genuinely new command") == 0);

    log_watcher_close(&watcher);
    remove(path);
}

static void test_shrink_falls_back_to_full_replay_when_anchor_line_is_gone(void) {
    /* True logrotate copytruncate: the old content is genuinely gone
     * (not just shifted), so there's no anchor line to find - this must
     * still replay everything after the shrink, exactly like before
     * this resume-point logic was added. */
    const char *path = "/tmp/test_log_watcher_trim_no_anchor.log";
    write_file(path, "this line will be completely gone after rotation\n");

    char paths[1][LOG_WATCHER_MAX_PATH];
    strncpy(paths[0], path, LOG_WATCHER_MAX_PATH - 1);

    log_watcher_t watcher;
    assert(log_watcher_init(&watcher, paths, 1) == 0);
    watcher.sources[0].offset = 0;
    reset_capture();
    log_watcher_poll(&watcher, capture_line);
    assert(g_captured_count == 1);

    write_file(path, "hi\n");
    reset_capture();
    log_watcher_poll(&watcher, capture_line);
    assert(g_captured_count == 1);
    assert(strcmp(g_captured_lines[0], "hi") == 0);

    log_watcher_close(&watcher);
    remove(path);
}

static void test_missing_path_does_not_prevent_other_sources(void) {
    const char *good_path = "/tmp/test_log_watcher_good.log";
    write_file(good_path, "");

    char paths[2][LOG_WATCHER_MAX_PATH];
    strncpy(paths[0], "/tmp/test_log_watcher_does_not_exist.log", LOG_WATCHER_MAX_PATH - 1);
    strncpy(paths[1], good_path, LOG_WATCHER_MAX_PATH - 1);

    log_watcher_t watcher;
    int rc = log_watcher_init(&watcher, paths, 2);
    assert(rc == 0);
    assert(watcher.source_count == 1);

    append_file(good_path, "still works\n");
    reset_capture();
    log_watcher_poll(&watcher, capture_line);
    assert(g_captured_count == 1);
    assert(strcmp(g_captured_lines[0], "still works") == 0);

    log_watcher_close(&watcher);
    remove(good_path);
}

static void test_critical_file_watch_reports_real_modification(void) {
    const char *path = "/tmp/test_log_watcher_critical_file.conf";
    write_file(path, "original content\n");

    char paths[1][LOG_WATCHER_MAX_PATH];
    strncpy(paths[0], "/tmp/test_log_watcher_no_sources_needed.log", LOG_WATCHER_MAX_PATH - 1);
    write_file(paths[0], "");

    log_watcher_t watcher;
    assert(log_watcher_init(&watcher, paths, 1) == 0);

    char critical[1][LOG_WATCHER_MAX_PATH];
    strncpy(critical[0], path, LOG_WATCHER_MAX_PATH - 1);
    int watched = log_watcher_watch_critical_files(&watcher, critical, 1);
    assert(watched == 1);

    reset_capture();
    log_watcher_poll(&watcher, capture_line);
    assert(g_captured_count == 0); /* no real change yet */

    append_file(path, "a real modification\n");
    log_watcher_poll(&watcher, capture_line);
    assert(g_captured_count == 1);
    assert(strstr(g_captured_lines[0], path) != NULL);
    assert(strstr(g_captured_lines[0], "has been modified") != NULL);

    log_watcher_close(&watcher);
    remove(path);
    remove(paths[0]);
}

static void test_critical_file_watch_tags_synthetic_source_as_file_integrity(void) {
    const char *path = "/tmp/test_log_watcher_critical_source.conf";
    write_file(path, "");

    char paths[1][LOG_WATCHER_MAX_PATH];
    strncpy(paths[0], "/tmp/test_log_watcher_no_sources_needed2.log", LOG_WATCHER_MAX_PATH - 1);
    write_file(paths[0], "");

    log_watcher_t watcher;
    assert(log_watcher_init(&watcher, paths, 1) == 0);

    char critical[1][LOG_WATCHER_MAX_PATH];
    strncpy(critical[0], path, LOG_WATCHER_MAX_PATH - 1);
    assert(log_watcher_watch_critical_files(&watcher, critical, 1) == 1);

    append_file(path, "irrelevant\n");
    reset_capture();
    log_watcher_poll(&watcher, capture_line);
    assert(g_captured_count == 1);
    /* The manager only classifies the exact string "file_integrity" as
     * event_type file_integrity - not the real underlying file's path -
     * so the synthetic source must use that fixed string. */
    assert(strcmp(g_captured_sources[0], "file_integrity") == 0);

    log_watcher_close(&watcher);
    remove(path);
    remove(paths[0]);
}

static void test_missing_critical_file_does_not_fail_watch_setup(void) {
    char paths[1][LOG_WATCHER_MAX_PATH];
    strncpy(paths[0], "/tmp/test_log_watcher_no_sources_needed3.log", LOG_WATCHER_MAX_PATH - 1);
    write_file(paths[0], "");

    log_watcher_t watcher;
    assert(log_watcher_init(&watcher, paths, 1) == 0);

    char critical[1][LOG_WATCHER_MAX_PATH];
    strncpy(critical[0], "/tmp/test_log_watcher_does_not_exist.conf", LOG_WATCHER_MAX_PATH - 1);
    int watched = log_watcher_watch_critical_files(&watcher, critical, 1);
    assert(watched == 0);
    assert(watcher.file_watch_count == 0);

    log_watcher_close(&watcher);
    remove(paths[0]);
}

int main(void) {
    test_only_forwards_lines_appended_after_init();
    test_handles_multiple_lines_in_one_write();
    test_holds_partial_line_until_newline();
    test_detects_truncation_and_rereads_from_start();
    test_shrink_resumes_after_last_seen_line_instead_of_replaying();
    test_shrink_falls_back_to_full_replay_when_anchor_line_is_gone();
    test_missing_path_does_not_prevent_other_sources();
    test_critical_file_watch_reports_real_modification();
    test_critical_file_watch_tags_synthetic_source_as_file_integrity();
    test_missing_critical_file_does_not_fail_watch_setup();
    printf("test_log_watcher: all tests passed\n");
    return 0;
}
