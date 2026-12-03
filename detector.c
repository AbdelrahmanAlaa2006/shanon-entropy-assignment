#include "detector.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define SAMPLE_LIMIT (1024u * 1024u)   /* first 1 MiB */
#define CHUNK_SIZE   (64u * 1024u)

/* ------------------------------------------------------------------ */
/* Bonus: burst detector                                               */
/*                                                                     */
/* Ransomware encrypts many files one after another, so a lot of files */
/* in the same directory go from low entropy (text, documents) to high */
/* entropy (ciphertext) within a short time. The monitor keeps the     */
/* entropy of every file from the previous scan; on each check it      */
/* records which files crossed from below `low` to at least `high`,    */
/* and raises an alert when `min_files` or more of those jumps happened */
/* within the last `window` seconds.                                   */
/*                                                                     */
/* Usage:                                                              */
/*   entropy_monitor *m = monitor_create("/home/user/docs");  baseline */
/*   ... later, periodically ...                                       */
/*   int r = monitor_check(m, 5.0, 7.5, 60, 5);                        */
/*   r == 1 -> alert, 0 -> fine, -1 -> error                           */
/*   monitor_free(m);                                                  */
/* ------------------------------------------------------------------ */

typedef struct entropy_monitor entropy_monitor;

entropy_monitor *monitor_create(const char *dir);
int monitor_check(entropy_monitor *m, double low, double high,
                  time_t window, size_t min_files);
size_t monitor_recent_jumps(const entropy_monitor *m, time_t window);
void monitor_free(entropy_monitor *m);

/* ------------------------------------------------------------------ */
/* Entropy                                                             */
/* ------------------------------------------------------------------ */

/* H = -sum(p * log2(p)) over byte values that actually occur. */
static double entropy_from_counts(const size_t counts[256], size_t total)
{
    if (total == 0)
        return 0.0;

    double h = 0.0;
    for (int i = 0; i < 256; i++) {
        if (counts[i] == 0)
            continue;
        double p = (double)counts[i] / (double)total;
        h -= p * log2(p);
    }
    /* Guard against tiny negative values from rounding (e.g. -0.0). */
    return h < 0.0 ? 0.0 : h;
}

double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t counts[256] = {0};
    for (size_t i = 0; i < len; i++)
        counts[buf[i]]++;

    return entropy_from_counts(counts, len);
}

/* Entropy of the first 1 MiB of a regular, non-symlink file.
 * On success stores the entropy (0.0 for an empty file) and, if st_out
 * is not NULL, the file's stat; returns 0. Returns -1 on error. */
static int file_entropy(const char *path, double *out, struct stat *st_out)
{
    if (path == NULL || out == NULL)
        return -1;

    /* lstat() does not follow symlinks: reject anything not a plain file. */
    struct stat st;
    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode))
        return -1;

    /* O_NOFOLLOW closes the race where path is swapped for a symlink
     * between lstat() and open(); O_NONBLOCK avoids hanging on a FIFO. */
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return -1;

    /* Re-check on the descriptor we actually opened. */
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    size_t counts[256] = {0};
    size_t total = 0;
    uint8_t *chunk = malloc(CHUNK_SIZE);
    if (chunk == NULL) {
        close(fd);
        return -1;
    }

    while (total < SAMPLE_LIMIT) {
        size_t want = SAMPLE_LIMIT - total;
        if (want > CHUNK_SIZE)
            want = CHUNK_SIZE;

        ssize_t n = read(fd, chunk, want);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            free(chunk);
            close(fd);
            return -1;
        }
        if (n == 0)
            break;                      /* end of file */

        for (ssize_t i = 0; i < n; i++)
            counts[chunk[i]]++;
        total += (size_t)n;
    }

    free(chunk);
    close(fd);

    *out = entropy_from_counts(counts, total);   /* 0.0 if empty */
    if (st_out != NULL)
        *st_out = st;
    return 0;
}

int looks_encrypted(const char *path, double threshold)
{
    double h;
    struct stat st;
    if (file_entropy(path, &h, &st) != 0)
        return -1;
    if (st.st_size == 0)
        return 0;                       /* empty file */
    return h >= threshold ? 1 : 0;
}

/* Builds "dir/name" in a new malloc'd string, or returns NULL. */
static char *join_path(const char *dir, const char *name)
{
    size_t dlen = strlen(dir);
    int need_slash = (dlen == 0 || dir[dlen - 1] != '/');
    size_t len = dlen + (size_t)need_slash + strlen(name) + 1;
    char *full = malloc(len);
    if (full != NULL)
        snprintf(full, len, "%s%s%s", dir, need_slash ? "/" : "", name);
    return full;
}

static int is_dot_entry(const char *name)
{
    return strcmp(name, ".") == 0 || strcmp(name, "..") == 0;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    DIR *d = opendir(dir);
    if (d == NULL)
        return 0;

    size_t stored = 0;
    struct dirent *ent;

    while (stored < max && (ent = readdir(d)) != NULL) {
        if (is_dot_entry(ent->d_name))
            continue;

        char *full = join_path(dir, ent->d_name);
        if (full == NULL)
            break;

        /* looks_encrypted() rejects symlinks, subdirectories and other
         * non-regular files with -1, so only real files can be flagged. */
        if (looks_encrypted(full, threshold) == 1)
            flagged[stored++] = full;
        else
            free(full);
    }

    closedir(d);
    return stored;
}

/* ------------------------------------------------------------------ */
/* Bonus: burst detector implementation                                */
/* ------------------------------------------------------------------ */

struct file_record {
    char   *name;       /* entry name inside the directory */
    double  entropy;    /* entropy at the last scan */
    int     jumped;     /* crossed low -> high at some scan */
    time_t  jumped_at;  /* when that happened */
    int     seen;       /* present in the current scan */
};

struct entropy_monitor {
    char               *dir;
    struct file_record *files;
    size_t              count;
    size_t              cap;
};

static struct file_record *find_record(entropy_monitor *m, const char *name)
{
    for (size_t i = 0; i < m->count; i++)
        if (strcmp(m->files[i].name, name) == 0)
            return &m->files[i];
    return NULL;
}

static struct file_record *add_record(entropy_monitor *m, const char *name,
                                      double entropy)
{
    if (m->count == m->cap) {
        size_t ncap = m->cap ? m->cap * 2 : 16;
        struct file_record *nf = realloc(m->files, ncap * sizeof *nf);
        if (nf == NULL)
            return NULL;
        m->files = nf;
        m->cap = ncap;
    }

    char *copy = malloc(strlen(name) + 1);
    if (copy == NULL)
        return NULL;
    strcpy(copy, name);

    struct file_record *r = &m->files[m->count++];
    r->name = copy;
    r->entropy = entropy;
    r->jumped = 0;
    r->jumped_at = 0;
    r->seen = 1;
    return r;
}

/* Scans m->dir once. If track_jumps is set, marks files whose entropy
 * went from < low to >= high since the previous scan. Files that have
 * disappeared are dropped. Returns 0, or -1 if the dir cannot be read. */
static int monitor_scan(entropy_monitor *m, int track_jumps,
                        double low, double high)
{
    DIR *d = opendir(m->dir);
    if (d == NULL)
        return -1;

    for (size_t i = 0; i < m->count; i++)
        m->files[i].seen = 0;

    time_t now = time(NULL);
    struct dirent *ent;

    while ((ent = readdir(d)) != NULL) {
        if (is_dot_entry(ent->d_name))
            continue;

        char *full = join_path(m->dir, ent->d_name);
        if (full == NULL)
            break;

        double h;
        struct stat st;
        int ok = file_entropy(full, &h, &st);   /* skips symlinks/dirs */
        free(full);
        if (ok != 0)
            continue;

        struct file_record *r = find_record(m, ent->d_name);
        if (r == NULL) {
            /* New file: becomes part of the baseline, no jump yet. */
            if (add_record(m, ent->d_name, h) == NULL)
                break;
            continue;
        }

        r->seen = 1;
        if (track_jumps && r->entropy < low && h >= high) {
            /* Use the modification time as the moment of the jump,
             * clamped so a future timestamp cannot extend the window. */
            time_t when = st.st_mtime;
            if (when > now)
                when = now;
            r->jumped = 1;
            r->jumped_at = when;
        }
        r->entropy = h;
    }

    closedir(d);

    /* Drop records for files that no longer exist. */
    size_t keep = 0;
    for (size_t i = 0; i < m->count; i++) {
        if (m->files[i].seen)
            m->files[keep++] = m->files[i];
        else
            free(m->files[i].name);
    }
    m->count = keep;
    return 0;
}

entropy_monitor *monitor_create(const char *dir)
{
    if (dir == NULL)
        return NULL;

    entropy_monitor *m = calloc(1, sizeof *m);
    if (m == NULL)
        return NULL;

    m->dir = malloc(strlen(dir) + 1);
    if (m->dir == NULL) {
        free(m);
        return NULL;
    }
    strcpy(m->dir, dir);

    if (monitor_scan(m, 0, 0.0, 0.0) != 0) {    /* baseline snapshot */
        monitor_free(m);
        return NULL;
    }
    return m;
}

size_t monitor_recent_jumps(const entropy_monitor *m, time_t window)
{
    if (m == NULL)
        return 0;

    time_t now = time(NULL);
    size_t n = 0;
    for (size_t i = 0; i < m->count; i++)
        if (m->files[i].jumped && now - m->files[i].jumped_at <= window)
            n++;
    return n;
}

int monitor_check(entropy_monitor *m, double low, double high,
                  time_t window, size_t min_files)
{
    if (m == NULL || low > high || window < 0 || min_files == 0)
        return -1;
    if (monitor_scan(m, 1, low, high) != 0)
        return -1;
    return monitor_recent_jumps(m, window) >= min_files ? 1 : 0;
}

void monitor_free(entropy_monitor *m)
{
    if (m == NULL)
        return;
    for (size_t i = 0; i < m->count; i++)
        free(m->files[i].name);
    free(m->files);
    free(m->dir);
    free(m);
}
