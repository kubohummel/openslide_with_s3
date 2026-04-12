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

#ifndef OPENSLIDE_FILE_S3_H
#define OPENSLIDE_FILE_S3_H

#include <stdbool.h>
#include <stdio.h>
#include <glib.h>
#include <sys/types.h>
#include <curl/curl.h>

/*
 * Canonical definition of the hybrid file handle shared between
 * openslide-file.c and openslide-file-s3.c.  Both compilation units
 * must see the SAME layout so that pointer casts and field accesses
 * agree on offsets.
 */
struct _openslide_file {
    bool    is_s3;
    char   *path;       /* original path (with s3:// if applicable) */

    /* local backend */
    FILE   *fp;

    /* S3 backend */
    char   *url;
    off_t   offset;
    off_t   length;
    CURL   *curl;

    /* S3 read-ahead cache */
    unsigned char *cache;
    off_t   cache_start;
    size_t  cache_len;
};

char* build_https_url(const char* path);
int s3_head_size(struct _openslide_file* f, off_t* size);
int s3_get_range_into(struct _openslide_file* f, off_t offset,
                      unsigned char* out_buf, size_t buf_size, size_t* out_len);
int s3_list_objects_once(const char* prefix, char*** out_keys,
                         size_t* out_n, GError** err);

#endif 
