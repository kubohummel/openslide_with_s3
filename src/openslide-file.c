/*
 *  OpenSlide, a library for reading whole slide image files
 *
 *  Copyright (c) 2007-2015 Carnegie Mellon University
 *  Copyright (c) 2015 Benjamin Gilbert
 *  All rights reserved.
 *
 *  OpenSlide is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU Lesser General Public License as
 *  published by the Free Software Foundation, version 2.1.
 *
 *  OpenSlide is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 *  GNU Lesser General Public License for more details.
 *
 *  You should have received a copy of the GNU Lesser General Public
 *  License along with OpenSlide. If not, see
 *  <http://www.gnu.org/licenses/>.
 *
 */

/*
 * Hybrid file I/O layer: dispatches between local filesystem and S3
 * based on an "s3://" prefix in the path at runtime.
 *
 *   _openslide_fopen("s3://data/slide.svs", &err)   -> S3 backend
 *   _openslide_fopen("/mnt/data/slide.svs", &err)    -> local backend
 *
 * Paths derived via g_path_get_dirname / g_build_filename preserve the
 * s3:// prefix automatically, so vendor code needs no changes.
 */

#include "openslide.h"

#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <errno.h>
#include <glib.h>
#include <stdlib.h>
#include <stdint.h>
#include <inttypes.h>

#include "config.h"
#include "openslide-private.h"
#include "openslide-file-s3.h"

/* Local-only headers */
#ifndef _WIN32
#include <unistd.h>
#include <fcntl.h>
#endif

/* S3 headers */
#include <curl/curl.h>

/* ================================================================
 *  s3:// prefix helpers
 * ================================================================ */

static char *s3_prefix = NULL;
static size_t s3_prefix_len = 0;

static const char *get_s3_prefix(void)
{
    if (!s3_prefix) {
        s3_prefix = g_strdup("s3://");
        s3_prefix_len = 5;
    }
    return s3_prefix;
}

static size_t get_s3_prefix_len(void)
{
    get_s3_prefix();
    return s3_prefix_len;
}

static bool path_is_s3(const char *path)
{
    return path && strncmp(path, get_s3_prefix(), get_s3_prefix_len()) == 0;
}

static const char *strip_s3_prefix(const char *path)
{
    return path + get_s3_prefix_len();
}

/* ================================================================
 *  Unified opaque structures
 * ================================================================ */

/* struct _openslide_file is defined in openslide-file-s3.h */

struct _openslide_dir
{
    bool is_s3;

    /* --- local backend --- */
    GDir *dir;
    char *path;

    /* --- S3 backend --- */
    char *prefix;
    char **entries;
    size_t count;
    size_t pos;
    int done;
};

/* ================================================================
 *  Local filesystem helpers
 * ================================================================ */

/**
 * Wrapper around fclose() so it can be used with G_DEFINE_AUTOPTR_CLEANUP_FUNC.
 */
static void wrap_fclose(FILE *fp)
{
    fclose(fp); // ci-allow
}

G_DEFINE_AUTOPTR_CLEANUP_FUNC(FILE, wrap_fclose)

static void io_error(GError **err, const char *fmt, ...) G_GNUC_PRINTF(2, 3);

static void io_error(GError **err, const char *fmt, ...)
{
    int my_errno = errno;
    va_list ap;

    va_start(ap, fmt);
    g_autofree
    char *msg = g_strdup_vprintf(fmt, ap);
    g_set_error(err, G_FILE_ERROR, g_file_error_from_errno(my_errno),
                "%s: %s", msg, g_strerror(my_errno));
    va_end(ap);
}

/**
 * Platform-aware fopen() wrapper.
 */
static FILE *do_fopen(const char *path, const char *mode, GError **err)
{
    FILE *f;

#ifdef _WIN32
    g_autofree wchar_t *path16 =
    (wchar_t *)g_utf8_to_utf16(path, -1, NULL, NULL, err);
    if (path16 == NULL) {
        g_prefix_error(err, "Couldn't open %s: ", path);
        return NULL;
    }
    g_autofree wchar_t *mode16 =
    (wchar_t *)g_utf8_to_utf16(mode, -1, NULL, NULL, err);
    if (mode16 == NULL) {
        g_prefix_error(err, "Bad file mode %s: ", mode);
        return NULL;
    }
    f = _wfopen(path16, mode16);
    if (f == NULL) {
        io_error(err, "Couldn't open %s", path);
    }
#else
    f = fopen(path, mode); // ci-allow
    if (f == NULL) {
        io_error(err, "Couldn't open %s", path);
    }
#endif

    return f;
}

/* ================================================================
 *  S3 backend helpers
 * ================================================================ */

/* Simple read-ahead cache block size for S3-backed files. */
static long S3_READAHEAD_BLOCK;
static bool readahead_block_user_set = false;

static void ensure_readahead_block(void)
{
    if (!S3_READAHEAD_BLOCK)
    {
        if (!readahead_block_user_set)
        {
            const char *env = g_getenv("S3_READAHEAD_BLOCK");
            if (env)
            {
                long v = strtol(env, NULL, 10);
                if (v > 0)
                {
                    S3_READAHEAD_BLOCK = v;
                }
            }
        }
        if (!S3_READAHEAD_BLOCK)
        {
            S3_READAHEAD_BLOCK = 1024 * 256; /* 256 KB default */
        }
    }
}

/* ================================================================
 *  _openslide_fopen  — open a file (local or S3)
 * ================================================================ */

struct _openslide_file *_openslide_fopen(const char *path, GError **err)
{
    
    if (path_is_s3(path))
    {
        /* ---- S3 path ---- */
        const char *key = strip_s3_prefix(path);

        char *url = build_https_url(key);
        if (!url)
        {
            g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED,
                        "Failed to build S3 URL for %s "
                        "(check S3_ENDPOINT and S3_BUCKET env vars)", path);
            return NULL;
        }

        struct _openslide_file *f = g_new0(struct _openslide_file, 1);
        f->is_s3  = true;
        f->path   = g_strdup(path);
        f->url    = url;
        f->offset = 0;
        f->length = -1;
        f->curl   = curl_easy_init();
        if (!f->curl)
        {
            g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED,
                        "curl init failed");
            _openslide_fclose(f);
            return NULL;
        }

        curl_easy_setopt(f->curl, CURLOPT_FOLLOWLOCATION, 1L);
        curl_easy_setopt(f->curl, CURLOPT_TCP_KEEPALIVE, 1L);
#if LIBCURL_VERSION_NUM >= 0x073400
        curl_easy_setopt(f->curl, CURLOPT_HTTP_VERSION, CURL_HTTP_VERSION_2TLS);
#endif
        curl_easy_setopt(f->curl, CURLOPT_NOPROGRESS, 1L);

        off_t size = -1;
        if (s3_head_size(f, &size) != 0)
        {
            g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED,
                        "Couldn't open %s", path);
            _openslide_fclose(f);
            return NULL;
        }
        f->length = size;
        return f;
    }
    printf("Opening file: %s\n", path);

    /* ---- local path ---- */
    g_autoptr(FILE)
    fp = do_fopen(path, "rb", err);
    if (fp == NULL)
    {
        return NULL;
    }

    /* Unnecessary if FOPEN_CLOEXEC_FLAG is non-empty, but compile-checked */
#ifndef _WIN32
    if (!FOPEN_CLOEXEC_FLAG[0])
    {
        int fd = fileno(fp);
        if (fd == -1) {
            io_error(err, "Couldn't fileno() %s", path);
            return NULL;
        }
        long flags = fcntl(fd, F_GETFD);
        if (flags == -1) {
            io_error(err, "Couldn't F_GETFD %s", path);
            return NULL;
        }
        if (fcntl(fd, F_SETFD, flags | FD_CLOEXEC)) {
            io_error(err, "Couldn't F_SETFD %s", path);
            return NULL;
        }
    }
#endif

    struct _openslide_file *file = g_new0(struct _openslide_file, 1);
    file->is_s3 = false;
    file->fp    = g_steal_pointer(&fp);
    file->path  = g_strdup(path);
    return file;
}

/* ================================================================
 *  _openslide_fread  — read from file
 * ================================================================ */

size_t _openslide_fread(struct _openslide_file *file, void *buf, size_t size,
                        GError **err)
{
    if (file->is_s3)
    {
        /* ---- S3 read with read-ahead cache ---- */
        if (!file || !buf)
        {
            g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED,
                        "Bad args");
            return 0;
        }

        off_t remaining = file->length - file->offset;
        if (remaining <= 0) return 0;
        if ((off_t)size > remaining) size = (size_t)remaining;

        unsigned char *out = buf;
        size_t total = 0;

        while (total < size)
        {
            off_t cur_off = file->offset + (off_t)total;

            /* Try cache first */
            if (file->cache &&
                file->cache_len > 0 &&
                cur_off >= file->cache_start &&
                cur_off < file->cache_start + (off_t)file->cache_len)
            {
                size_t cache_off = (size_t)(cur_off - file->cache_start);
                size_t can_copy  = file->cache_len - cache_off;
                size_t need      = size - total;
                if (can_copy > need) can_copy = need;

                memcpy(out + total, file->cache + cache_off, can_copy);
                total += can_copy;
                continue;
            }

            ensure_readahead_block();

            off_t block_start = (cur_off / S3_READAHEAD_BLOCK) * S3_READAHEAD_BLOCK;
            size_t to_fetch   = S3_READAHEAD_BLOCK;
            if (block_start + (off_t)to_fetch > file->length)
                to_fetch = (size_t)(file->length - block_start);
            if (to_fetch == 0) break;

            if (!file->cache)
                file->cache = g_malloc(S3_READAHEAD_BLOCK);

            size_t got = 0;
            int attempts = 0, rc = 0;
            while (attempts < 3)
            {
                rc = s3_get_range_into(file, block_start,
                                       file->cache, to_fetch, &got);
                if (rc == 0 && got > 0) break;
                attempts++;
            }

            if (rc != 0 || got == 0)
            {
                if (total == 0 && err)
                {
                    g_set_error(err, G_FILE_ERROR, G_FILE_ERROR_IO,
                                "I/O error reading file %s", file->path);
                }
                break;
            }

            file->cache_start = block_start;
            file->cache_len   = got;
        }

        file->offset += (off_t)total;
        return total;
    }

    /* ---- local read ---- */
    char *bufp = buf;
    size_t total = 0;
    while (total < size)
    {
        size_t count = fread(bufp + total, 1, size - total, file->fp); // ci-allow
        if (count == 0) break;
        total += count;
    }
    if (total == 0 && ferror(file->fp))
    {
        g_set_error(err, G_FILE_ERROR, G_FILE_ERROR_IO,
                    "I/O error reading file %s", file->path);
    }
    return total;
}

/* ================================================================
 *  _openslide_fread_exact
 * ================================================================ */

bool _openslide_fread_exact(struct _openslide_file *file,
                            void *buf, size_t size, GError **err)
{
    GError *tmp_err = NULL;
    size_t count = _openslide_fread(file, buf, size, &tmp_err);
    if (tmp_err)
    {
        g_propagate_error(err, tmp_err);
        return false;
    }
    if (count < size)
    {
        g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED,
                    "Short read of file %s: %" PRIu64 " < %" PRIu64,
                    file->path, (uint64_t)count, (uint64_t)size);
        return false;
    }
    return true;
}

/* ================================================================
 *  _openslide_fseek
 * ================================================================ */

bool _openslide_fseek(struct _openslide_file *file, off_t offset, int whence,
                      GError **err)
{
    if (file->is_s3)
    {
        off_t new_off;
        switch (whence)
        {
        case SEEK_SET:
            new_off = offset;
            break;
        case SEEK_CUR:
            new_off = file->offset + offset;
            break;
        case SEEK_END:
            if (file->length < 0)
            {
                g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED,
                            "Unknown file length for seek on %s", file->path);
                return false;
            }
            new_off = file->length + offset;
            break;
        default:
            g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED,
                        "Invalid whence for seek on %s", file->path);
            return false;
        }

        if (new_off < 0)
        {
            g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED,
                        "Invalid seek offset %" PRId64 " on %s",
                        (int64_t)new_off, file->path);
            return false;
        }
        file->offset = new_off;
        return true;
    }

    /* local */
    if (fseeko(file->fp, offset, whence)) // ci-allow
    {
        io_error(err, "Couldn't seek file %s", file->path);
        return false;
    }
    return true;
}

/* ================================================================
 *  _openslide_ftell
 * ================================================================ */

off_t _openslide_ftell(struct _openslide_file *file, GError **err)
{
    if (!file)
    {
        g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED,
                    "Bad file");
        return -1;
    }

    if (file->is_s3)
    {
        return file->offset;
    }

    off_t ret = ftello(file->fp); // ci-allow
    if (ret == -1)
    {
        io_error(err, "Couldn't get offset of %s", file->path);
    }
    return ret;
}

/* ================================================================
 *  _openslide_fsize
 * ================================================================ */

off_t _openslide_fsize(struct _openslide_file *file, GError **err)
{
    if (!file)
    {
        g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED,
                    "Bad file");
        return -1;
    }

    if (file->is_s3)
    {
        return file->length;
    }

    /* local: seek to end and back */
    off_t orig = _openslide_ftell(file, err);
    if (orig == -1) {
        g_prefix_error(err, "Couldn't get size: ");
        return -1;
    }
    if (!_openslide_fseek(file, 0, SEEK_END, err)) {
        g_prefix_error(err, "Couldn't get size: ");
        return -1;
    }
    off_t ret = _openslide_ftell(file, err);
    if (ret == -1) {
        g_prefix_error(err, "Couldn't get size: ");
        return -1;
    }
    if (!_openslide_fseek(file, orig, SEEK_SET, err)) {
        g_prefix_error(err, "Couldn't get size: ");
        return -1;
    }
    return ret;
}

/* ================================================================
 *  _openslide_fclose
 * ================================================================ */

void _openslide_fclose(struct _openslide_file *file)
{
    if (!file) return;

    if (file->is_s3)
    {
        if (file->curl) curl_easy_cleanup(file->curl);
        g_free(file->cache);
        g_free(file->url);
    }
    else
    {
        if (file->fp) fclose(file->fp); // ci-allow
    }

    g_free(file->path);
    g_free(file);
}

/* ================================================================
 *  _openslide_fexists
 * ================================================================ */

bool _openslide_fexists(const char *path, GError **err)
{
    if (path_is_s3(path))
    {
        const char *key = strip_s3_prefix(path);

        char *url = build_https_url(key);
        if (!url)
        {
            if (err)
            {
                g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED,
                            "URL build failed for %s", path);
            }
            return false;
        }

        CURL *curl = curl_easy_init();
        if (!curl)
        {
            g_free(url);
            if (err)
            {
                g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED,
                            "curl init failed");
            }
            return false;
        }

        struct _openslide_file tmp = {
            .is_s3  = true,
            .path   = (char *)path,
            .url    = url,
            .offset = 0,
            .length = -1,
            .curl   = curl,
        };

        off_t size = -1;
        int rc = s3_head_size(&tmp, &size);

        curl_easy_cleanup(curl);
        g_free(url);

        return rc == 0;
    }

    /* local */
    (void)err;
    return g_file_test(path, G_FILE_TEST_EXISTS); // ci-allow
}

/* ================================================================
 *  _openslide_dir_open
 * ================================================================ */

struct _openslide_dir *_openslide_dir_open(const char *dirname, GError **err)
{
    if (path_is_s3(dirname))
    {
        const char *key = strip_s3_prefix(dirname);

        struct _openslide_dir *d = g_new0(struct _openslide_dir, 1);
        d->is_s3 = true;

        const char *in_prefix = key ? key : "";
        size_t len = strlen(in_prefix);

        if (len == 0)
        {
            d->prefix = g_strdup("");
        }
        else
        {
            if (in_prefix[len - 1] == '/')
                d->prefix = g_strdup(in_prefix);
            else
            {
                d->prefix = g_malloc(len + 2);
                memcpy(d->prefix, in_prefix, len);
                d->prefix[len]     = '/';
                d->prefix[len + 1] = '\0';
            }
        }

        if (s3_list_objects_once(d->prefix, &d->entries, &d->count, err) != 0)
        {
            g_free(d->prefix);
            g_free(d);
            return NULL;
        }

        d->pos  = 0;
        d->done = 1;
        return d;
    }

    /* local */
    struct _openslide_dir *d = g_new0(struct _openslide_dir, 1);
    d->is_s3 = false;
    d->dir   = g_dir_open(dirname, 0, err);
    if (!d->dir)
    {
        g_free(d);
        return NULL;
    }
    d->path = g_strdup(dirname);
    return d;
}

/* ================================================================
 *  _openslide_dir_next
 * ================================================================ */

const char *_openslide_dir_next(struct _openslide_dir *d, GError **err)
{
    if (!d) return NULL;

    if (d->is_s3)
    {
        if (d->pos >= d->count) return NULL;
        (void)err;
        return d->entries[d->pos++];
    }

    /* local */
    errno = 0;
    const char *ret = g_dir_read_name(d->dir);
    if (!ret && errno)
    {
        io_error(err, "Reading directory %s", d->path);
    }
    return ret;
}

/* ================================================================
 *  _openslide_dir_close
 * ================================================================ */

void _openslide_dir_close(struct _openslide_dir *d)
{
    if (!d) return;

    if (d->is_s3)
    {
        for (size_t i = 0; i < d->count; i++) g_free(d->entries[i]);
        g_free(d->entries);
        g_free(d->prefix);
    }
    else
    {
        if (d->dir) g_dir_close(d->dir);
        g_free(d->path);
    }

    g_free(d);
}

/* ================================================================
 *  Public S3 configuration setters (prefix and readahead)
 * ================================================================ */

OPENSLIDE_PUBLIC()
void openslide_set_s3_prefix(const char *prefix)
{
    if (!prefix || prefix[0] == '\0') return;
    g_free(s3_prefix);
    s3_prefix = g_strdup(prefix);
    s3_prefix_len = strlen(s3_prefix);
}

OPENSLIDE_PUBLIC()
void openslide_set_s3_readahead_block(long size)
{
    if (size > 0) {
        S3_READAHEAD_BLOCK = size;
        readahead_block_user_set = true;
    }
}
