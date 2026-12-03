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
#include <unistd.h>

#define SAMPLE_LIMIT (1024u * 1024u)   /* first 1 MiB */
#define CHUNK_SIZE   (64u * 1024u)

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

int looks_encrypted(const char *path, double threshold)
{
    if (path == NULL)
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

    if (total == 0)
        return 0;                       /* empty file */

    return entropy_from_counts(counts, total) >= threshold ? 1 : 0;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    DIR *d = opendir(dir);
    if (d == NULL)
        return 0;

    size_t dlen = strlen(dir);
    int need_slash = (dlen == 0 || dir[dlen - 1] != '/');
    size_t stored = 0;
    struct dirent *ent;

    while (stored < max && (ent = readdir(d)) != NULL) {
        const char *name = ent->d_name;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
            continue;

        size_t len = dlen + (size_t)need_slash + strlen(name) + 1;
        char *full = malloc(len);
        if (full == NULL)
            break;
        snprintf(full, len, "%s%s%s", dir, need_slash ? "/" : "", name);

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
