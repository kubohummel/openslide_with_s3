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

#include <glib.h>
#include <sys/types.h>


struct _openslide_file;

char* build_https_url(const char* path);
int s3_head_size(struct _openslide_file* f, off_t* size);
int s3_get_range_into(struct _openslide_file* f, off_t offset,
                      unsigned char* out_buf, size_t buf_size, size_t* out_len);
int s3_list_objects_once(const char* prefix, char*** out_keys,
                         size_t* out_n, GError** err);

#endif 
