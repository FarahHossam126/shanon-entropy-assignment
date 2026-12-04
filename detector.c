#define _POSIX_C_SOURCE 200809L

#include "detector.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_SAMPLE_BYTES (1024u * 1024u)

double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0) {
        return 0.0;
    }

    size_t counts[256] = {0};
    for (size_t i = 0; i < len; i++) {
        counts[buf[i]]++;
    }

    double entropy = 0.0;
    double dlen = (double)len;

    for (size_t i = 0; i < 256; i++) {
        if (counts[i] > 0) {
            double p = (double)counts[i] / dlen;
            entropy -= p * log2(p);
        }
    }

    if (entropy == -0.0) {
        entropy = 0.0;
    }

    return entropy;
}

int looks_encrypted(const char *path, double threshold)
{
    if (path == NULL) {
        return -1;
    }

    struct stat st;
    if (lstat(path, &st) != 0) {
        return -1;
    }

    if (S_ISLNK(st.st_mode) || !S_ISREG(st.st_mode)) {
        return -1;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        return -1;
    }

    uint8_t *buf = malloc(MAX_SAMPLE_BYTES);
    if (buf == NULL) {
        close(fd);
        return -1;
    }

    size_t total_read = 0;
    while (total_read < MAX_SAMPLE_BYTES) {
        ssize_t n = read(fd, buf + total_read, MAX_SAMPLE_BYTES - total_read);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            free(buf);
            close(fd);
            return -1;
        }
        if (n == 0) {
            break;
        }
        total_read += (size_t)n;
    }

    close(fd);

    if (total_read == 0) {
        free(buf);
        return 0;
    }

    double h = shannon_entropy(buf, total_read);
    free(buf);

    return (h >= threshold) ? 1 : 0;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0) {
        return 0;
    }

    DIR *d = opendir(dir);
    if (d == NULL) {
        return 0;
    }

    size_t count = 0;
    size_t dir_len = strlen(dir);
    int needs_slash = (dir_len > 0 && dir[dir_len - 1] != '/');

    struct dirent *entry;
    while (count < max) {
        errno = 0;
        entry = readdir(d);
        if (entry == NULL) {
            break;
        }

        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }

        size_t name_len = strlen(entry->d_name);
        size_t full_len = dir_len + (needs_slash ? 1 : 0) + name_len + 1;
        char *full_path = malloc(full_len);
        if (full_path == NULL) {
            break;
        }

        if (needs_slash) {
            snprintf(full_path, full_len, "%s/%s", dir, entry->d_name);
        } else {
            snprintf(full_path, full_len, "%s%s", dir, entry->d_name);
        }

        int enc = looks_encrypted(full_path, threshold);
        if (enc == 1) {
            flagged[count] = full_path;
            count++;
        } else {
            free(full_path);
        }
    }

    closedir(d);
    return count;
}

/* =========================================================================
 * Bonus Task: Track directories where multiple files jump from low to high
 * entropy within a short time window.
 * ========================================================================= */

#include <time.h>

#define BONUS_MAX_SAMPLE (1024u * 1024u)

typedef struct {
    char *path;
    double last_entropy;
    double last_time;
    double jump_time;
    int has_jumped;
} TrackedFileEntry;

typedef struct {
    TrackedFileEntry *entries;
    size_t count;
    size_t capacity;
} EntropyTracker;

static double bonus_now_sec(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0.0;
    }
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static int bonus_measure_regular_file(const char *path, double *out_entropy)
{
    if (path == NULL || out_entropy == NULL) {
        return -1;
    }

    struct stat st;
    if (lstat(path, &st) != 0) {
        return -1;
    }

    if (S_ISLNK(st.st_mode) || !S_ISREG(st.st_mode)) {
        return -1;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        return -1;
    }

    uint8_t *buf = malloc(BONUS_MAX_SAMPLE);
    if (buf == NULL) {
        close(fd);
        return -1;
    }

    size_t total_read = 0;
    while (total_read < BONUS_MAX_SAMPLE) {
        ssize_t n = read(fd, buf + total_read, BONUS_MAX_SAMPLE - total_read);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            free(buf);
            close(fd);
            return -1;
        }
        if (n == 0) {
            break;
        }
        total_read += (size_t)n;
    }

    close(fd);

    if (total_read == 0) {
        *out_entropy = 0.0;
    } else {
        *out_entropy = shannon_entropy(buf, total_read);
    }

    free(buf);
    return 0;
}

EntropyTracker *entropy_tracker_create(void)
{
    EntropyTracker *tr = calloc(1, sizeof *tr);
    if (tr == NULL) {
        return NULL;
    }
    tr->capacity = 16;
    tr->entries = calloc(tr->capacity, sizeof *tr->entries);
    if (tr->entries == NULL) {
        free(tr);
        return NULL;
    }
    return tr;
}

void entropy_tracker_destroy(EntropyTracker *tr)
{
    if (tr == NULL) {
        return;
    }
    for (size_t i = 0; i < tr->count; i++) {
        free(tr->entries[i].path);
    }
    free(tr->entries);
    free(tr);
}

static TrackedFileEntry *tracker_find_or_add(EntropyTracker *tr, const char *path, int *is_new)
{
    *is_new = 0;
    for (size_t i = 0; i < tr->count; i++) {
        if (strcmp(tr->entries[i].path, path) == 0) {
            return &tr->entries[i];
        }
    }

    if (tr->count == tr->capacity) {
        size_t new_cap = tr->capacity * 2;
        TrackedFileEntry *resized = realloc(tr->entries, new_cap * sizeof *resized);
        if (resized == NULL) {
            return NULL;
        }
        tr->entries = resized;
        tr->capacity = new_cap;
    }

    size_t len = strlen(path);
    char *copy = malloc(len + 1);
    if (copy == NULL) {
        return NULL;
    }
    memcpy(copy, path, len + 1);

    TrackedFileEntry *ent = &tr->entries[tr->count];
    ent->path = copy;
    ent->last_entropy = 0.0;
    ent->last_time = 0.0;
    ent->jump_time = 0.0;
    ent->has_jumped = 0;
    tr->count++;
    *is_new = 1;
    return ent;
}

int track_dir_entropy_jump(EntropyTracker *tr,
                           const char *dir,
                           double low_threshold,
                           double high_threshold,
                           double window_sec,
                           size_t min_files)
{
    if (tr == NULL || dir == NULL || min_files == 0 || window_sec < 0.0) {
        return 0;
    }

    DIR *d = opendir(dir);
    if (d == NULL) {
        return 0;
    }

    double now = bonus_now_sec();
    size_t dir_len = strlen(dir);
    int needs_slash = (dir_len > 0 && dir[dir_len - 1] != '/');
    size_t recent_jumps = 0;

    struct dirent *entry;
    while (1) {
        errno = 0;
        entry = readdir(d);
        if (entry == NULL) {
            break;
        }

        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }

        size_t name_len = strlen(entry->d_name);
        size_t full_len = dir_len + (needs_slash ? 1 : 0) + name_len + 1;
        char *full_path = malloc(full_len);
        if (full_path == NULL) {
            continue;
        }

        if (needs_slash) {
            snprintf(full_path, full_len, "%s/%s", dir, entry->d_name);
        } else {
            snprintf(full_path, full_len, "%s%s", dir, entry->d_name);
        }

        double curr_entropy = 0.0;
        if (bonus_measure_regular_file(full_path, &curr_entropy) == 0) {
            int is_new = 0;
            TrackedFileEntry *item = tracker_find_or_add(tr, full_path, &is_new);
            if (item != NULL) {
                if (!is_new &&
                    item->last_entropy < low_threshold &&
                    curr_entropy >= high_threshold) {
                    item->has_jumped = 1;
                    item->jump_time = now;
                }
                item->last_entropy = curr_entropy;
                item->last_time = now;

                if (item->has_jumped && (now - item->jump_time) <= window_sec) {
                    recent_jumps++;
                }
            }
        }

        free(full_path);
    }

    closedir(d);
    return (recent_jumps >= min_files) ? 1 : 0;
}
