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

#include "openslide.h"

#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <errno.h>
#include <glib.h>
#include <stdlib.h>

#include "config.h"
#include "openslide-private.h"

#ifndef S3
/* Filesystem implementation (when S3 is NOT defined) */

#ifndef _WIN32
#include <unistd.h>
#include <fcntl.h>
#endif

struct _openslide_file
{
    FILE* fp;
    char* path;
};

struct _openslide_dir
{
    GDir* dir;
    char* path;
};

/**
 * Wrapper around fclose() so it can be used with G_DEFINE_AUTOPTR_CLEANUP_FUNC.
 *
 * This function should not be called directly; instead, use g_autoptr(FILE)
 * variables which will be cleaned up automatically.
 */
static void wrap_fclose(FILE* fp)
{
    fclose(fp); // ci-allow
}

G_DEFINE_AUTOPTR_CLEANUP_FUNC(FILE, wrap_fclose)

static void io_error(GError** err, const char* fmt, ...) G_GNUC_PRINTF(2, 3);

/**
 * Set a GError describing the current errno as a file I/O error.
 *
 * The formatted message becomes the human-readable part of the error,
 * and the errno at the time of the call is converted to a G_FILE_ERROR
 * code.
 */
static void io_error(GError** err, const char* fmt, ...)
{
    int my_errno = errno;
    va_list ap;

    va_start(ap, fmt);
    g_autofree
    char* msg = g_strdup_vprintf(fmt, ap);
    g_set_error(err, G_FILE_ERROR, g_file_error_from_errno(my_errno),
                "%s: %s", msg, g_strerror(my_errno));
    va_end(ap);
}

/**
 * Platform-aware fopen() wrapper.
 *
 * On Windows, converts the UTF-8 path and mode to UTF-16 and calls _wfopen().
 * On POSIX systems, calls fopen() directly.
 *
 * On failure, a GError is returned describing the problem.
 */
static FILE* do_fopen(const char* path, const char* mode, GError** err)
{
    FILE* f;

#ifdef _WIN32
    g_autofree wchar_t* path16 =
    (wchar_t*)g_utf8_to_utf16(path, -1, NULL, NULL, err);
    if (path16== NULL) {
        g_prefix_error(err, "Couldn't open %s: ", path);
        return NULL;
    }
    g_autofree wchar_t* mode16 =
    (wchar_t*)g_utf8_to_utf16(mode, -1, NULL, NULL, err);
    if (mode16== NULL) {
        g_prefix_error(err, "Bad file mode %s: ", mode);
        return NULL;
    }
f = _wfopen(path16, mode16);
    if (f== NULL) {
        io_error(err, "Couldn't open %s", path);
    }
#else
f = fopen(path, mode); // ci-allow
    if (f== NULL) {
        io_error(err, "Couldn't open %s", path);
    }
#endif

return f;
}

/**
 * Open a filesystem-backed file for reading and wrap it in an _openslide_file.
 *
 * The returned object owns the FILE* and the duplicated path string and must
 * be closed with _openslide_fclose().
 *
 * @param path Filesystem path to open.
 * @param err  Optional return location for a GError describing any failure.
 *
 * @return Newly allocated _openslide_file on success, or NULL on error.
 */
struct _openslide_file* _openslide_fopen(const char* path, GError** err)
{
    g_autoptr(FILE)
    f = do_fopen(path, "rb", err);
    if (f == NULL)
    {
        return NULL;
    }

    /* Unnecessary if FOPEN_CLOEXEC_FLAG is non-empty, but compile-checked */
#ifndef _WIN32
if (!FOPEN_CLOEXEC_FLAG[0]) {
        int fd = fileno(f);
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

struct _openslide_file* file = g_new0(struct _openslide_file, 1);
file->fp = g_steal_pointer(&f);
file->path = g_strdup(path);
    return file;
}

/**
 * Read up to @size bytes from the underlying FILE*.
 *
 * This function may return fewer than @size bytes on EOF. If zero bytes are
 * read and ferror() is set, a G_FILE_ERROR is reported via @err.
 *
 * @param file File object to read from.
 * @param buf  Destination buffer that will receive the data.
 * @param size Maximum number of bytes to read into @p buf.
 * @param err  Optional return location for a GError on I/O failure.
 *
 * @return The number of bytes actually read (0 on EOF or I/O error).
 */
size_t _openslide_fread(struct _openslide_file* file, void* buf, size_t size,
                        GError** err)
{
    char* bufp = buf;
    size_t total = 0;
    while (total < size)
    {
        size_t count = fread(bufp + total, 1, size - total, file->fp); // ci-allow
        if (count == 0)
        {
            break;
        }
        total += count;
    }
    if (total == 0 && ferror(file->fp))
    {
        g_set_error(err, G_FILE_ERROR, G_FILE_ERROR_IO,
                    "I/O error reading file %s", file->path);
    }
    return total;
}

/**
 * Read exactly @size bytes from the file or fail.
 *
 * On success, fills @buf completely and returns true. On EOF or I/O error,
 * returns false and reports a suitable error via @err.
 *
 * @param file File object to read from.
 * @param buf  Destination buffer that must be at least @p size bytes long.
 * @param size Number of bytes that must be read.
 * @param err  Optional return location for a GError.
 *
 * @return true on success, false if EOF or I/O error occurs.
 */
bool _openslide_fread_exact(struct _openslide_file* file,
                            void* buf, size_t size, GError** err)
{
    GError* tmp_err = NULL;
    size_t count = _openslide_fread(file, buf, size, &tmp_err);
    if (tmp_err)
    {
        g_propagate_error(err, tmp_err);
        return false;
    }
    else if (count < size)
    {
        g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED,
                    "Short read of file %s: %" PRIu64 " < %" PRIu64,
                    file->path, (uint64_t)count, (uint64_t)size);
        return false;
    }
    return true;
}

/**
 * Seek within a filesystem-backed file.
 *
 * Wraps fseeko() and reports any failures via @err.
 *
 * @param file   File object to seek within.
 * @param offset Offset value interpreted according to @p whence.
 * @param whence One of SEEK_SET, SEEK_CUR, or SEEK_END.
 * @param err    Optional return location for a GError.
 *
 * @return true on success, false on failure.
 */
bool _openslide_fseek(struct _openslide_file* file, off_t offset, int whence,
                      GError** err)
{
    if (fseeko(file->fp, offset, whence))
    {
        // ci-allow
        io_error(err, "Couldn't seek file %s", file->path);
        return false;
    }
    return true;
}

/**
 * Return the current file offset using ftello().
 *
 * @param file File object to query.
 * @param err  Optional return location for a GError on failure.
 *
 * @return Current offset on success, or -1 on error.
 */
off_t _openslide_ftell(struct _openslide_file* file, GError** err)
{
    off_t ret = ftello(file->fp); // ci-allow
    if (ret == -1)
    {
        io_error(err, "Couldn't get offset of %s", file->path);
    }
    return ret;
}

/**
 * Compute the total size of a filesystem-backed file.
 *
 * This helper seeks to the end of the file and back to the original
 * position, returning the size in bytes.
 *
 * @param file File object whose size to compute.
 * @param err  Optional return location for a GError on failure.
 *
 * @return Size of the file in bytes, or -1 on error.
 */
off_t _openslide_fsize(struct _openslide_file* file, GError** err)
{
    off_t orig = _openslide_ftell(file, err);
    if (orig == -1)
    {
        g_prefix_error(err, "Couldn't get size: ");
        return -1;
    }
    if (!_openslide_fseek(file, 0, SEEK_END, err))
    {
        g_prefix_error(err, "Couldn't get size: ");
        return -1;
    }
    off_t ret = _openslide_ftell(file, err);
    if (ret == -1)
    {
        g_prefix_error(err, "Couldn't get size: ");
        return -1;
    }
    if (!_openslide_fseek(file, orig, SEEK_SET, err))
    {
        g_prefix_error(err, "Couldn't get size: ");
        return -1;
    }
    return ret;
}

/**
 * Close a filesystem-backed _openslide_file and release all resources.
 *
 * @param file File object to close (may be NULL).
 */
void _openslide_fclose(struct _openslide_file* file)
{
    fclose(file->fp); // ci-allow
    g_free(file->path);
    g_free(file);
}

/**
 * Check whether a path exists on the local filesystem.
 *
 * This is a simple wrapper around g_file_test().
 *
 * @param path Filesystem path to test.
 * @param err  Unused error parameter (present for API symmetry).
 *
 * @return true if the path exists, false otherwise.
 */
bool _openslide_fexists(const char* path, GError** err G_GNUC_UNUSED)
{
    return g_file_test(path, G_FILE_TEST_EXISTS); // ci-allow
}

/**
 * Open a directory for iteration using GDir.
 *
 * On success, returns a newly allocated _openslide_dir, which must be
 * closed with _openslide_dir_close(). On failure, returns NULL and sets
 * @err.
 *
 * @param dirname Filesystem directory path to open.
 * @param err     Optional return location for a GError on failure.
 *
 * @return Newly allocated _openslide_dir on success, or NULL on error.
 */
struct _openslide_dir* _openslide_dir_open(const char* dirname, GError** err)
{
    g_autoptr(_openslide_dir)
    d = g_new0(struct _openslide_dir, 1);
    d->dir = g_dir_open(dirname, 0, err);
    if (!d->dir)
    {
        return NULL;
    }
    d->path = g_strdup(dirname);
    return g_steal_pointer(&d);
}

/**
 * Read the next entry name from an open directory.
 *
 * On success, returns a pointer to an internal string owned by GDir.
 * Returns NULL on end-of-directory. If a read error occurs, @err is set
 * with details.
 *
 * @param d   Directory iterator returned by _openslide_dir_open().
 * @param err Optional return location for a GError on failure.
 *
 * @return Entry name, or NULL on end-of-directory or error.
 */
const char* _openslide_dir_next(struct _openslide_dir* d, GError** err)
{
    errno = 0;
    const char* ret = g_dir_read_name(d->dir);
    if (!ret && errno)
    {
        io_error(err, "Reading directory %s", d->path);
    }
    return ret;
}

/**
 * Close a directory iterator and free all associated resources.
 *
 * @param d Directory iterator to close (may be NULL).
 */
void _openslide_dir_close(struct _openslide_dir* d)
{
    if (d->dir)
    {
        g_dir_close(d->dir);
    }
    g_free(d->path);
    g_free(d);
}

#else /* S3 */
/* S3-backed implementation (when S3 IS defined) */
#include <curl/curl.h>
#include <stdint.h>
#include <inttypes.h>

/* Simple read-ahead cache size for S3-backed files. */
static long S3_READAHEAD_BLOCK;

struct _openslide_file
{
    char* path;
    char* url;
    off_t offset;
    off_t length;
    CURL* curl;

    /* Read-ahead cache */
    unsigned char* cache;
    off_t cache_start;
    size_t cache_len;
};

struct _openslide_dir
{
    char* prefix;
    char** entries;
    size_t count;
    size_t pos;
    int done;
};

/* S3 helper functions declared in openslide-file-s3.c */
#include "openslide-file-s3.h"

/**
 * Open an S3-backed file through the helper routines in openslide-file-s3.c.
 *
 * The path is interpreted as an object key within the configured bucket.
 * This function builds the HTTPS URL, initializes a CURL handle, and issues
 * a HEAD request to discover the object size.
 *
 * @param path S3 object key (path within the bucket).
 * @param err  Optional return location for a GError on failure.
 *
 * @return Newly allocated _openslide_file on success, or NULL on error.
 */
_openslide_file* _openslide_fopen(const char* path, GError** err)
{
    char* url = build_https_url(path);
    if (!url)
    {
        g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED,
                    "Failed to build S3 URL for %s (check S3_ENDPOINT and S3_BUCKET env vars)", path);
        return NULL;
    }

    struct _openslide_file* f = g_new0(struct _openslide_file, 1);
    f->path = g_strdup(path);
    f->url = url;
    f->offset = 0;
    f->length = -1;
    f->curl = curl_easy_init();
    if (!f->curl)
    {
        g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED, "curl init failed");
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
        g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED, "Couldn't open %s", path);
        _openslide_fclose(f);
        return NULL;
    }
    f->length = size;
    return f;
}

/**
 * Read data from an S3-backed file with a simple read-ahead cache.
 *
 * This function never reads past EOF and may return fewer than @size bytes
 * if the end of the object is reached. On I/O errors, @err is set for the
 * first failed read attempt.
 *
 * @param file S3-backed file object.
 * @param buf  Destination buffer for the data.
 * @param size Maximum number of bytes to read.
 * @param err  Optional return location for a GError.
 *
 * @return Number of bytes actually read (0 on EOF or I/O error).
 */
size_t _openslide_fread(_openslide_file* file, void* buf, size_t size, GError** err)
{
    if (!file || !buf)
    {
        g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED, "Bad args");
        return 0;
    }

    /* Don't read past EOF */
    off_t remaining = file->length - file->offset;
    if (remaining <= 0)
    {
        return 0;
    }
    if ((off_t)size > remaining)
    {
        size = (size_t)remaining;
    }

    unsigned char* out = buf;
    size_t total = 0;

    while (total < size)
    {
        off_t cur_off = file->offset + (off_t)total;

        if (file->cache &&
            file->cache_len > 0 &&
            cur_off >= file->cache_start &&
            cur_off < file->cache_start + (off_t)file->cache_len)
        {
            size_t cache_off = (size_t)(cur_off - file->cache_start);
            size_t can_copy = file->cache_len - cache_off;
            size_t need = size - total;
            if (can_copy > need)
            {
                can_copy = need;
            }

            memcpy(out + total, file->cache + cache_off, can_copy);
            total += can_copy;
            continue;
        }

        if (!S3_READAHEAD_BLOCK)
        {
            const char* env = g_getenv("S3_READAHEAD_BLOCK");
            if (env)
            {
                long v = strtol(env, NULL, 10);
                if (v > 0)
                {
                    S3_READAHEAD_BLOCK = v;
                }
            }
            if (!S3_READAHEAD_BLOCK)
            {
                S3_READAHEAD_BLOCK = 1024 * 256; /* 256 KB default */
            }
        }

        off_t block_start = (cur_off / S3_READAHEAD_BLOCK) * S3_READAHEAD_BLOCK;
        size_t to_fetch = S3_READAHEAD_BLOCK;
        if (block_start + (off_t)to_fetch > file->length)
        {
            to_fetch = (size_t)(file->length - block_start);
        }

        if (to_fetch == 0)
        {
            break;
        }

        if (!file->cache)
        {
            file->cache = g_malloc(S3_READAHEAD_BLOCK);
        }

        size_t got = 0;
        int attempts = 0;
        int rc = 0;

        while (attempts < 3)
        {
            rc = s3_get_range_into(file, block_start, file->cache, to_fetch, &got);
            if (rc == 0 && got > 0)
            {
                break;
            }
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
        file->cache_len = got;
    }

    file->offset += (off_t)total;
    return total;
}

/**
 * Read exactly @size bytes from an S3-backed file or fail.
 *
 * Behaves like the filesystem-backed _openslide_fread_exact(): either fills
 * the buffer completely and returns true, or sets @err and returns false.
 *
 * @param file S3-backed file object.
 * @param buf  Destination buffer; must be at least @p size bytes.
 * @param size Number of bytes that must be read.
 * @param err  Optional return location for a GError.
 *
 * @return true on success, false on short read or error.
 */
bool _openslide_fread_exact(_openslide_file* file, void* buf, size_t size, GError** err)
{
    GError* tmp_err = NULL;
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

/**
 * Adjust the logical offset in an S3-backed file.
 *
 * This is a purely logical seek implemented in terms of the known file
 * length and current offset; no network I/O is performed here.
 *
 * @param file   S3-backed file object.
 * @param offset Offset value interpreted according to @p whence.
 * @param whence One of SEEK_SET, SEEK_CUR, or SEEK_END.
 * @param err    Optional return location for a GError.
 *
 * @return true on success, false on invalid arguments or range.
 */
bool _openslide_fseek(_openslide_file* file,
                      off_t offset,
                      int whence,
                      GError** err)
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

/**
 * Return the current logical offset within an S3-backed file.
 *
 * @param file S3-backed file object.
 * @param err  Optional return location for a GError on failure.
 *
 * @return Current offset, or -1 on error.
 */
off_t _openslide_ftell(_openslide_file* file, GError** err)
{
    if (!file)
    {
        g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED, "Bad file");
        return -1;
    }
    return file->offset;
}

/**
 * Return the size of an S3-backed file in bytes.
 *
 * @param file S3-backed file object.
 * @param err  Optional return location for a GError on failure.
 *
 * @return File size in bytes, or -1 on error.
 */
off_t _openslide_fsize(_openslide_file* file, GError** err)
{
    if (!file)
    {
        g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED, "Bad file");
        return -1;
    }
    return file->length;
}

/**
 * Close an S3-backed file and free all associated resources.
 *
 * @param file S3-backed file object to close (may be NULL).
 */
void _openslide_fclose(_openslide_file* file)
{
    if (!file) return;
    if (file->curl) curl_easy_cleanup(file->curl);
    g_free(file->cache);
    g_free(file->path);
    g_free(file->url);
    g_free(file);
}

/**
 * Check for existence of an S3 object corresponding to @path.
 *
 * This builds the S3 URL, performs a HEAD request via s3_head_size(), and
 * returns true if the object is reachable.
 *
 * @param path S3 object key to test.
 * @param err  Optional return location for a GError on failure.
 *
 * @return true if the object exists and is reachable, false otherwise.
 */
bool _openslide_fexists(const char* path, GError** err)
{
    char* url = build_https_url(path);
    if (!url)
    {
        g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED,
                    "URL build failed for %s", path);
        return false;
    }

    CURL* curl = curl_easy_init();
    if (!curl)
    {
        g_free(url);
        g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED,
                    "curl init failed");
        return false;
    }

    _openslide_file tmp = {
        .path = (char*)path,
        .url = url,
        .offset = 0,
        .length = -1,
        .curl = curl
    };

    off_t size = -1;
    int rc = s3_head_size(&tmp, &size);

    curl_easy_cleanup(curl);
    g_free(url);

    return rc == 0;
}

/**
 * Open an S3-backed "directory" by listing objects under a common prefix.
 *
 * This helper transforms a filesystem-style directory name into an S3 prefix,
 * ensures it ends with '/', and then calls s3_list_objects_once() to obtain
 * the initial set of entries.
 *
 * @param dirname Prefix representing the directory to open (may be NULL for root).
 * @param err     Optional return location for a GError on failure.
 *
 * @return Newly allocated _openslide_dir on success, or NULL on error.
 */
_openslide_dir* _openslide_dir_open(const char* dirname, GError** err)
{
    _openslide_dir* d = g_new0(struct _openslide_dir, 1);

    const char* in_prefix = dirname ? dirname : "";
    size_t len = strlen(in_prefix);

    if (len == 0)
    {
        // root of the bucket
        d->prefix = g_strdup("");
    }
    else
    {
        // ensure trailing '/'
        if (in_prefix[len - 1] == '/')
        {
            d->prefix = g_strdup(in_prefix);
        }
        else
        {
            d->prefix = g_malloc(len + 2);
            memcpy(d->prefix, in_prefix, len);
            d->prefix[len] = '/';
            d->prefix[len + 1] = '\0';
        }
    }

    if (s3_list_objects_once(d->prefix, &d->entries, &d->count, err) != 0)
    {
        g_free(d->prefix);
        g_free(d);
        return NULL;
    }

    d->pos = 0;
    d->done = 1; // still single-page for now
    return d;
}

/**
 * Return the next entry name from an S3-backed directory listing.
 *
 * The returned pointer is owned by the _openslide_dir and remains valid
 * until _openslide_dir_close() is called.
 *
 * @param d   Directory iterator returned by _openslide_dir_open().
 * @param err Unused error parameter (present for API symmetry).
 *
 * @return Entry name, or NULL when no more entries are available.
 */
const char* _openslide_dir_next(_openslide_dir* d, GError** err)
{
    (void)err;
    if (!d || d->pos >= d->count) return NULL;
    return d->entries[d->pos++];
}

/**
 * Close an S3-backed directory listing and free all associated memory.
 *
 * @param d Directory iterator to close (may be NULL).
 */
void _openslide_dir_close(_openslide_dir* d)
{
    if (!d) return;
    for (size_t i = 0; i < d->count; i++) g_free(d->entries[i]);
    g_free(d->entries);
    g_free(d->prefix);
    g_free(d);
}

#endif /* S3 */
