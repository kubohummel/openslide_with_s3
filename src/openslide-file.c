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
#include <stdlib.h> // added for malloc, atoi

#include "config.h"
#include "openslide-private.h"

#ifdef S3
/* S3-backed implementation */
#include <curl/curl.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>
#include <openssl/evp.h>
#include <ctype.h>
#include <stdbool.h>
#include <strings.h>
#include <stdint.h>
#include <inttypes.h>
#include <time.h>

#define HAS_TIMEGM 1
#define REGION "us-east-1"
#define ENDPOINT "https://s3-rationai.cloud.trusted.e-infra.cz"
#define BUCKET   "mlflow"
#define DEBUG_SIG 1
#define USE_VIRTUAL_HOST 0
#define USE_UNSIGNED_PAYLOAD 0

static const char *ACCESS_KEY;
static const char *SECRET_KEY;

static time_t server_time_secs = 0;

/* Simple read-ahead cache size for S3-backed files.
 * Tune this based on your workload; 256k–1M is usually a good starting point.
 */
#define S3_READAHEAD_BLOCK (256 * 1024)

#define S3_PREFETCH_FRONT S3_READAHEAD_BLOCK


// Added S3 HEAD cache structures
typedef struct {
    off_t size;
    time_t saved;
} HeadCacheEntry;

static GHashTable *head_cache = NULL;
static GMutex head_cache_mutex; // will be initialized once
static int head_cache_ttl = 60; /* seconds; override with OPENSLIDE_S3_HEAD_CACHE_TTL */


struct _openslide_file {
    char* path;
    char* url;
    off_t offset;
    off_t length;
    CURL* curl;

    /* Read-ahead cache */
    unsigned char* cache;
    off_t cache_start;  /* file offset corresponding to cache[0] */
    size_t cache_len;   /* valid bytes in cache */
};

struct _openslide_dir
{
    char* prefix;
    char** entries;
    size_t count;
    size_t pos;
    int done;
};

static void head_cache_entry_free(gpointer data) {
    g_free(data);
}

static void init_head_cache(void) {
    static gsize initialized = 0;
    if (g_once_init_enter(&initialized)) {
        g_mutex_init(&head_cache_mutex);
        const char *ttl_env = g_getenv("OPENSLIDE_S3_HEAD_CACHE_TTL");
        if (ttl_env) {
            int v = atoi(ttl_env);
            if (v >= 0) head_cache_ttl = v; /* 0 disables caching */
        }
        head_cache = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, head_cache_entry_free);
        g_once_init_leave(&initialized, 1);
    }
}

static void load_aws_creds(void) {
    if (!ACCESS_KEY)  ACCESS_KEY  = getenv("AWS_ACCESS_KEY_ID");
    if (!SECRET_KEY)  SECRET_KEY  = getenv("AWS_SECRET_ACCESS_KEY");
}


static void hex_encode(const unsigned char* in, size_t len, char* out)
{
    static const char* h = "0123456789abcdef";
    for (size_t i = 0; i < len; i++)
    {
        out[2 * i] = h[in[i] >> 4];
        out[2 * i + 1] = h[in[i] & 0xF];
    }
    out[2 * len] = '\0';
}

static void sha256_hex(const unsigned char* data, size_t len, char out[65])
{
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int hash_len = 0;
    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
    if (!mdctx)
    {
        out[0] = '\0';
        return;
    }
    if (EVP_DigestInit_ex(mdctx, EVP_sha256(), NULL) != 1 ||
        EVP_DigestUpdate(mdctx, data, len) != 1 ||
        EVP_DigestFinal_ex(mdctx, hash, &hash_len) != 1 ||
        hash_len != SHA256_DIGEST_LENGTH)
    {
        EVP_MD_CTX_free(mdctx);
        out[0] = '\0';
        return; /* failure */
    }
    EVP_MD_CTX_free(mdctx);
    hex_encode(hash, SHA256_DIGEST_LENGTH, out);
#else
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    SHA256_Update(&ctx, data, len);
    SHA256_Final(hash, &ctx);
    hex_encode(hash, SHA256_DIGEST_LENGTH, out);
#endif
}

static void hmac_sha256(const unsigned char* key, size_t keylen,
                        const unsigned char* data, size_t datalen,
                        unsigned char out[32])
{
    unsigned int olen = 0;
    unsigned char* res = HMAC(EVP_sha256(), key, (int)keylen, data, datalen, NULL, &olen);
    if (res) memcpy(out, res, 32);
}

static void derive_sigv4_key(const char* secret, const char* date, const char* service,
                             unsigned char out[32])
{
    unsigned char k_date[32], k_region[32], k_service[32];
    char seed[256];
    snprintf(seed, sizeof(seed), "AWS4%s", secret);
    hmac_sha256((unsigned char*)seed, strlen(seed), (unsigned char*)date, 8, k_date);
    hmac_sha256(k_date, 32, (unsigned char*)REGION, strlen(REGION), k_region);
    hmac_sha256(k_region, 32, (unsigned char*)service, strlen(service), k_service);
    hmac_sha256(k_service, 32, (unsigned char*)"aws4_request", 12, out);
}

static void get_sigv4_key_cached(const char* date, unsigned char out[32])
{
    /* Cached signing key for a given date (YYYYMMDD). */
    static unsigned char cached_signing_key[32];
    static char cached_date[9] = {0};

    static GMutex signing_key_mutex;
    static gsize initialized = 0;

    /* One-time mutex init */
    if (g_once_init_enter(&initialized)) {
        g_mutex_init(&signing_key_mutex);
        g_once_init_leave(&initialized, 1);
    }

    g_mutex_lock(&signing_key_mutex);

    if (cached_date[0] != '\0' && strcmp(cached_date, date) == 0) {
        /* Same date: just reuse the cached key */
        memcpy(out, cached_signing_key, 32);
    } else {
        /* New date: derive and cache */
        derive_sigv4_key(SECRET_KEY, date, "s3", cached_signing_key);
        memcpy(cached_date, date, 9);   /* includes terminating NUL */
        memcpy(out, cached_signing_key, 32);
    }

    g_mutex_unlock(&signing_key_mutex);
}


static int uri_encode_path(const char* in, char* out, size_t outsz)
{
    size_t o = 0;
    for (size_t i = 0; in[i]; i++)
    {
        char c = in[i];
        int unreserved = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c ==
            '_' || c == '.' || c == '~';
        if (c == '/')
        {
            if (o + 1 >= outsz) return 0;
            out[o++] = '/';
        }
        else if (unreserved)
        {
            if (o + 1 >= outsz) return 0;
            out[o++] = c;
        }
        else
        {
            if (o + 3 >= outsz) return 0;
            static const char* h = "0123456789ABCDEF";
            out[o++] = '%';
            out[o++] = h[c >> 4];
            out[o++] = h[c & 0xF];
        }
    }
    if (o >= outsz) return 0;
    out[o] = '\0';
    return 1;
}

static char* build_https_url(const char* path)
{
    char key_enc[4096];
    if (!uri_encode_path(path, key_enc, sizeof(key_enc))) return NULL;
    const char* scheme_end = strstr(ENDPOINT, "://");
    if (!scheme_end) return NULL;
    const char* host = scheme_end + 3;
    char* url;
    if (USE_VIRTUAL_HOST)
    {
        size_t need = strlen("https://") + strlen(BUCKET) + 1 + strlen(host) + 1 + strlen(key_enc) + 1;
        url = (char*)malloc(need);
        if (!url) return NULL;
        snprintf(url, need, "https://%s.%s/%s", BUCKET, host, key_enc);

        return url;
    }
    size_t need = strlen(ENDPOINT) + 1 + strlen(BUCKET) + 1 + strlen(key_enc) + 1;
    url = (char*)malloc(need);
    if (!url) return NULL;
    snprintf(url, need, "%s/%s/%s", ENDPOINT, BUCKET, key_enc);

    return url;
}

static char* dup_path_only(const char* https_url)
{
    const char* p = strstr(https_url, "://");
    if (!p) return NULL;
    p += 3;
    const char* slash = strchr(p, '/');
    if (!slash) return strdup("/");
    return strdup(slash);
}

struct MemBufCtx
{
    unsigned char* data;
    size_t cap;
    size_t have;
};

static size_t write_cb_mem(const char* ptr, size_t size, size_t nmemb, void* ud)
{
    size_t n = size * nmemb;
    struct MemBufCtx* ctx = ud;
    if (ctx->have + n > ctx->cap)
        n = ctx->cap - ctx->have;
    memcpy(ctx->data + ctx->have, ptr, n);
    ctx->have += n;
    return n;
}


static size_t header_cb(const char* buffer, size_t size, size_t nitems, const void* ud)
{
    (void)ud;
    size_t len = size * nitems;
    if (len > 6 && !strncasecmp(buffer, "Date:", 5))
    {
        /* Copy and NUL-terminate */
        char line[128];
        size_t copy_len = (len < sizeof(line) - 1) ? len : (sizeof(line) - 1);
        memcpy(line, buffer, copy_len);
        line[copy_len] = '\0';

        char* p = line + 5;
        while (*p == ' ') p++;

        struct tm gm = {0};
        if (strftime(p,256, "%a, %d %b %Y %H:%M:%S GMT", &gm))
        {
#ifdef HAS_TIMEGM
            server_time_secs = timegm(&gm);
#else
            server_time_secs = _mkgmtime(&gm);
#endif
        }
    }
    return len;
}

static char* iso8601_now(char date8[9])
{
    time_t t = time(NULL);
    struct tm gm;
#if defined(_WIN32)
    gmtime_s(&gm, &t);
#else
    gmtime_r(&t, &gm);
#endif
    char* full = (char*)malloc(17);
    if (!full) return NULL;
    strftime(full, 17, "%Y%m%dT%H%M%SZ", &gm);
    memcpy(date8, full, 8);
    date8[8] = '\0';
    return full;
}


static void trim_spaces(char* s)
{
    while (*s && isspace((unsigned char)*s)) memmove(s, s + 1, strlen(s));
    size_t w = 0;
    int in_space = 0;
    for (size_t r = 0; s[r]; r++)
    {
        if (isspace((unsigned char)s[r])) in_space = 1;
        else
        {
            if (in_space && w > 0) s[w++] = ' ';
            s[w++] = s[r];
            in_space = 0;
        }
    }
    s[w] = '\0';
    if (w > 0 && s[w - 1] == ' ') s[w - 1] = '\0';
}

typedef struct
{
    char* name;
    char* value;
} H;

static bool push_header(H **hs, size_t *hcount, const char *n, const char *v) {
    H *temp = g_realloc(*hs, (*hcount + 1) * sizeof(H));
    if (!temp) {
        return false;
    }
    *hs = temp;
    size_t idx = *hcount;
    (*hs)[idx].name  = g_strdup(n);
    (*hs)[idx].value = g_strdup(v);
    (*hcount)++;
    return true;
}


static struct curl_slist* sign_request(const char* method,
                                       const char* https_url,
                                       const char* range_opt,
                                       const char* canonical_query_opt)
{
    load_aws_creds();
    if (!ACCESS_KEY || !*ACCESS_KEY || !SECRET_KEY || !*SECRET_KEY)
    {
        return NULL;
    }

    char date8[9];
    char* amz_date = iso8601_now(date8);
    char* path = dup_path_only(https_url);
    if (!amz_date || !path)
    {
        free(amz_date);
        free(path);
        return NULL;
    }

    const char* payload_hash = USE_UNSIGNED_PAYLOAD
                                   ? "UNSIGNED-PAYLOAD"
                                   : "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    const char* scheme = strstr(https_url, "://");
    const char* host_start = scheme ? scheme + 3 : https_url;
    const char* path_start = strchr(host_start, '/');
    size_t host_len = path_start ? (size_t)(path_start - host_start) : strlen(host_start);
    char* host = malloc(host_len + 1);
    if (!host)
    {
        free(amz_date);
        free(path);
        return NULL;
    }
    memcpy(host, host_start, host_len);
    host[host_len] = '\0';

    H *hs = NULL;
    size_t hcount = 0;

    push_header(&hs, &hcount, "host", host);
    push_header(&hs, &hcount, "x-amz-date", amz_date);
    push_header(&hs, &hcount, "x-amz-content-sha256", payload_hash);
    if (range_opt) {
        push_header(&hs, &hcount, "range", range_opt);
    }

    for (size_t i = 0; i < hcount; i++) trim_spaces(hs[i].value);

    for (size_t i = 0; i < hcount; i++)
        for (size_t j = i + 1; j < hcount; j++)
            if (strcmp(hs[i].name, hs[j].name) > 0)
            {
                H tmp = hs[i];
                hs[i] = hs[j];
                hs[j] = tmp;
            }

    size_t can_cap = 2048;
    char* canon = g_malloc(can_cap);
    canon[0] = '\0';
    size_t sh_cap = 512;
    char* signed_list = g_malloc(sh_cap);
    signed_list[0] = '\0';

    for (size_t i = 0; i < hcount; i++)
    {
        char line[1024];
        snprintf(line, sizeof(line), "%s:%s\n", hs[i].name, hs[i].value);
        size_t need = strlen(canon) + strlen(line) + 1;
        if (need > can_cap)
        {
            while (need > can_cap) can_cap *= 2;
            canon = g_realloc(canon, can_cap);
        }
        strcat(canon, line);
        if (signed_list[0]) strcat(signed_list, ";");
        size_t need2 = strlen(signed_list) + strlen(hs[i].name) + 2;
        if (need2 > sh_cap)
        {
            while (need2 > sh_cap) sh_cap *= 2;
            signed_list = g_realloc(signed_list, sh_cap);
        }
        strcat(signed_list, hs[i].name);
    }

    const char* canonical_query = canonical_query_opt ? canonical_query_opt : "";
    const char* tpl = "%s\n%s\n%s\n%s\n%s\n%s";
    int cr_needed = snprintf(NULL, 0, tpl, method, path, canonical_query,
                             canon, signed_list, payload_hash);
    char* canonical_request = g_malloc((size_t)cr_needed + 1);
    snprintf(canonical_request, (size_t)cr_needed + 1, tpl, method, path,
             canonical_query, canon, signed_list, payload_hash);

    char cr_hash[65];
    sha256_hex((unsigned char*)canonical_request, strlen(canonical_request), cr_hash);

    char scope[256];
    snprintf(scope, sizeof(scope), "%s/%s/s3/aws4_request", date8, REGION);

    const char* algo = "AWS4-HMAC-SHA256";
    int sts_needed = snprintf(NULL, 0, "%s\n%s\n%s\n%s", algo, amz_date, scope, cr_hash);
    char* string_to_sign = g_malloc((size_t)sts_needed + 1);
    snprintf(string_to_sign, (size_t)sts_needed + 1, "%s\n%s\n%s\n%s", algo, amz_date, scope, cr_hash);

    unsigned char signing_key[32];
    get_sigv4_key_cached(date8, signing_key);

    unsigned char sig_bin[32];
    hmac_sha256(signing_key, 32, (unsigned char*)string_to_sign, strlen(string_to_sign), sig_bin);
    char sig_hex[65];
    hex_encode(sig_bin, 32, sig_hex);

    struct curl_slist* out = NULL;
    char auth_line[2048];
    snprintf(auth_line, sizeof(auth_line),
             "Authorization: %s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
             algo, ACCESS_KEY, scope, signed_list, sig_hex);
    out = curl_slist_append(out, auth_line);
    for (size_t i = 0; i < hcount; i++)
    {
        char real[1200];
        snprintf(real, sizeof(real), "%s: %s", hs[i].name, hs[i].value);
        out = curl_slist_append(out, real);
    }

    for (size_t i = 0; i < hcount; i++)
    {
        g_free(hs[i].name);
        g_free(hs[i].value);
    }
    g_free(hs);
    g_free(host);
    g_free(amz_date);
    g_free(path);
    g_free(canon);
    g_free(signed_list);
    g_free(canonical_request);
    g_free(string_to_sign);
    return out;
}

static int s3_head_size(struct _openslide_file* f, off_t* size)
{
    init_head_cache();
    if (head_cache_ttl > 0) {
        g_mutex_lock(&head_cache_mutex);
        HeadCacheEntry *e = (HeadCacheEntry *) g_hash_table_lookup(head_cache, f->url);
        time_t now = time(NULL);
        if (e && (now - e->saved) < head_cache_ttl) {
            *size = e->size;
            g_mutex_unlock(&head_cache_mutex);
            g_debug("S3 HEAD cache hit: url=%s size=%" PRId64, f->url, (int64_t)*size);
            return 0;
        }
        g_mutex_unlock(&head_cache_mutex);
    }
    g_debug("S3 HEAD request: url=%s", f->url);
    struct curl_slist* hdrs = sign_request("HEAD", f->url, NULL, NULL);
    if (!hdrs) return 1;


    curl_easy_setopt(f->curl, CURLOPT_URL, f->url);
    curl_easy_setopt(f->curl, CURLOPT_NOBODY, 1L);
    curl_easy_setopt(f->curl, CURLOPT_HTTPHEADER, hdrs);
    curl_easy_setopt(f->curl, CURLOPT_HEADERFUNCTION, header_cb);
    curl_easy_setopt(f->curl, CURLOPT_WRITEFUNCTION, NULL);
    curl_easy_setopt(f->curl, CURLOPT_WRITEDATA, NULL);
    CURLcode rc = curl_easy_perform(f->curl);
    long code = 0;
    curl_easy_getinfo(f->curl, CURLINFO_RESPONSE_CODE, &code);

    curl_slist_free_all(hdrs);
    curl_easy_setopt(f->curl, CURLOPT_NOBODY, 0L); /* reset */

    if (rc != CURLE_OK || code >= 400)
    {
        return 1;
    }

#if LIBCURL_VERSION_NUM >= 0x072C00
    curl_off_t cl = -1;
    if (curl_easy_getinfo(f->curl, CURLINFO_CONTENT_LENGTH_DOWNLOAD_T, &cl) == CURLE_OK && cl >= 0)
        *size = (off_t)cl;
    else
        *size = -1;
#else
    double cl = -1;
    if (curl_easy_getinfo(f->curl, CURLINFO_CONTENT_LENGTH_DOWNLOAD, &cl) == CURLE_OK && cl >= 0)
        *size = (off_t)cl;
    else
        *size = -1;
#endif
    if (*size < 0)
    {
        return 1;
    }
    // fprintf(stderr, "S3 HEAD success: url=%s http=%ld size=%" PRId64, f->url, code, (int64_t)*size);

    if (head_cache_ttl > 0) {
        g_mutex_lock(&head_cache_mutex);
        HeadCacheEntry *e = g_new(HeadCacheEntry, 1);
        e->size = *size;
        e->saved = time(NULL);
        g_hash_table_replace(head_cache, g_strdup(f->url), e);
        g_mutex_unlock(&head_cache_mutex);
        g_debug("S3 HEAD cache store: url=%s size=%" PRId64, f->url, (int64_t)*size);
    }
    return 0;
}

static int s3_get_range_into(struct _openslide_file* f,
                             off_t offset,
                             unsigned char* out_buf,
                             size_t buf_size,
                             size_t* out_len)
{
    // fprintf(stderr, "FREADAAAAAAAAAAD\n");
    *out_len = 0;
    if (!f || !f->curl || !out_buf || !buf_size) return 1;

    char range_spec[128];
    snprintf(range_spec, sizeof(range_spec), "bytes=%" PRIu64 "-%" PRIu64,
             (uint64_t)offset,
             (uint64_t)(offset + (off_t)buf_size - 1));

    struct curl_slist* hdrs = sign_request("GET", f->url, range_spec, NULL);
    if (!hdrs) return 1;

    struct MemBufCtx ctx = {.data = out_buf, .cap = buf_size, .have = 0};

    curl_easy_setopt(f->curl, CURLOPT_URL, f->url);
    curl_easy_setopt(f->curl, CURLOPT_HTTPHEADER, hdrs);
    curl_easy_setopt(f->curl, CURLOPT_WRITEFUNCTION, write_cb_mem);
    curl_easy_setopt(f->curl, CURLOPT_WRITEDATA, &ctx);
    curl_easy_setopt(f->curl, CURLOPT_HEADERFUNCTION, header_cb);
    curl_easy_setopt(f->curl, CURLOPT_NOBODY, 0L);

    CURLcode rc = curl_easy_perform(f->curl);
    long code = 0;
    curl_easy_getinfo(f->curl, CURLINFO_RESPONSE_CODE, &code);

    curl_slist_free_all(hdrs);

    if (rc != CURLE_OK || (code != 206 && code != 200)) return 1;

    *out_len = ctx.have;
    return 0;
}

struct _openslide_file* _openslide_fopen(const char* path, GError** err)
{
    char* url = build_https_url(path);
    if (!url)
    {
        g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED, "Couldnt open %s", path);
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

size_t
_openslide_fread(struct _openslide_file* file, void* buf, size_t size, GError** err)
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
    if ((off_t) size > remaining)
    {
        size = (size_t) remaining;
    }

    unsigned char* out = buf;
    size_t total = 0;

    while (total < size)
    {
        off_t cur_off = file->offset + (off_t) total;

        /* Serve from cache if we already have this region */
        if (file->cache &&
            file->cache_len > 0 &&
            cur_off >= file->cache_start &&
            cur_off <  file->cache_start + (off_t) file->cache_len)
        {
            size_t cache_off = (size_t) (cur_off - file->cache_start);
            size_t can_copy  = file->cache_len - cache_off;
            size_t need      = size - total;
            if (can_copy > need)
            {
                can_copy = need;
            }

            memcpy(out + total, file->cache + cache_off, can_copy);
            total += can_copy;
            continue;
        }

        /* Not in cache: fetch a new block aligned to S3_READAHEAD_BLOCK */
        off_t block_start = (cur_off / S3_READAHEAD_BLOCK) * S3_READAHEAD_BLOCK;
        size_t to_fetch   = S3_READAHEAD_BLOCK;
        if (block_start + (off_t) to_fetch > file->length)
        {
            to_fetch = (size_t) (file->length - block_start);
        }

        /* Nothing more to read */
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

        /* Retry the S3 range read a few times */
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
            /* On total failure, report an error. If we already read something,
             * let the caller see a short read instead.
             */
            if (total == 0 && err)
            {
                g_set_error(err, G_FILE_ERROR, G_FILE_ERROR_IO,
                            "I/O error reading file %s", file->path);
            }
            break;
        }

        file->cache_start = block_start;
        file->cache_len   = got;
        /* loop will now copy from the cache */
    }

    file->offset += (off_t) total;
    return total;
}


bool _openslide_fread_exact(struct _openslide_file* file, void* buf, size_t size, GError** err)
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
                    "Short read of file %s: %"PRIu64" < %"PRIu64,
                    file->path, (uint64_t)count, (uint64_t)size);
        return false;
    }
    return true;
}

bool _openslide_fseek(struct _openslide_file* file, off_t offset, int whence, GError** err)
{
    if (whence == SEEK_SET)
    {
        file->offset = offset;
    }
    else if (whence == SEEK_CUR)
    {
        file->offset += offset;
    }
    else if (whence == SEEK_END)
    {
        file->offset = file->length + offset;
    }
    else
    {
        g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED, "Invalid whence for seek on %s", file->path);
        return false;
    }
    return true;
}

off_t _openslide_ftell(struct _openslide_file* file, GError** err)
{
    if (!file)
    {
        g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED, "Bad file");
        return -1;
    }
    return file->offset;
}

off_t _openslide_fsize(struct _openslide_file* file, GError** err)
{
    if (!file)
    {
        g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED, "Bad file");
        return -1;
    }
    return file->length;
}

void _openslide_fclose(struct _openslide_file* file)
{
    if (!file) return;
    if (file->curl) curl_easy_cleanup(file->curl);
    g_free(file->cache);
    g_free(file->path);
    g_free(file->url);
    g_free(file);
}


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

    struct _openslide_file tmp = {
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


static int uri_encode_query(const char* in, char* out, size_t outsz)
{
    static const char* h = "0123456789ABCDEF";
    size_t o = 0;
    for (size_t i = 0; in[i]; i++)
    {
        char c = in[i];
        int unreserved = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' ||
            c == '.' || c == '~';
        if (!unreserved)
        {
            if (o + 3 >= outsz) return 0;
            out[o++] = '%';
            out[o++] = h[c >> 4];
            out[o++] = h[c & 0xF];
        }
        else
        {
            if (o + 1 >= outsz) return 0;
            out[o++] = c;
        }
    }
    if (o >= outsz) return 0;
    out[o] = 0;
    return 1;
}


static int s3_list_objects_once(const char* prefix,
                                char*** out_keys,
                                size_t* out_n,
                                GError** err)
{
    char enc_prefix[2048];
    if (!uri_encode_query(prefix ? prefix : "", enc_prefix, sizeof enc_prefix))
    {
        g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED,
                    "Prefix encode failed");
        return 1;
    }
    char query[4096];

    snprintf(query, sizeof(query),
             "delimiter=%2s&list-type=2&max-keys=1000&prefix=",
             enc_prefix);

    // Build URL without query (query only for signing & CURLOPT_URL full)
    char base[4096];
    snprintf(base, sizeof(base), "%s/%s", ENDPOINT, BUCKET);
    char full_url[8192];
    snprintf(full_url, sizeof(full_url), "%s?%s", base, query);

    struct curl_slist* hdrs = sign_request("GET", base, NULL, query);
    if (!hdrs)
    {
        g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED,
                    "Signing failed");
        return 1;
    }

    CURL* curl = curl_easy_init();
    if (!curl)
    {
        curl_slist_free_all(hdrs);
        g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED,
                    "curl init failed");
        return 1;
    }

    struct MemBufCtx buf = {.data = g_malloc(256 * 1024), .cap = 256 * 1024, .have = 0};
    if (!buf.data)
    {
        curl_slist_free_all(hdrs);
        curl_easy_cleanup(curl);
        g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED,
                    "OOM");
        return 1;
    }
    curl_easy_setopt(curl, CURLOPT_URL, full_url);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb_mem);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &buf);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, header_cb);

    CURLcode rc = curl_easy_perform(curl);
    long code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);

    curl_slist_free_all(hdrs);
    curl_easy_cleanup(curl);

    if (rc != CURLE_OK || code >= 400)
    {
        g_free(buf.data);
        g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED,
                    "ListObjectsV2 failed: %s (HTTP %ld)",
                    curl_easy_strerror(rc), code);
        return 1;
    }

    // Naive XML parse
    size_t cap = 32, n = 0;
    char** keys = g_malloc(cap * sizeof(char*));
    if (!keys)
    {
        g_free(buf.data);
        g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED, "OOM");
        return 1;
    }
    const char* p = (const char*)buf.data;
    const char* end = p + buf.have;
    while (p < end)
    {
        const char* k1 = strstr(p, "<Key>");
        if (!k1) break;
        k1 += 5;
        const char* k2 = strstr(k1, "</Key>");
        if (!k2) break;
        size_t klen = (size_t)(k2 - k1);
        char* k = g_malloc(klen + 1);
        if (!k)
        {
            /* abort */
            break;
        }
        memcpy(k, k1, klen);
        k[klen] = 0;
        // Skip keys that end with '/' (treat them as "directories")
        if (klen && k[klen - 1] == '/')
        {
            g_free(k);
        }
        else
        {
            if (n == cap)
            {
                cap *= 2;
                keys = g_realloc(keys, cap * sizeof(char*));
                if (!keys) break;
            }
            keys[n++] = k;
        }
        p = k2 + 6;
    }

    g_free(buf.data);
    *out_keys = keys;
    *out_n = n;
    return 0;
}

struct _openslide_dir* _openslide_dir_open(const char* dirname, GError** err)
{
    struct
        _openslide_dir* d = g_new0(struct _openslide_dir, 1);
    d->prefix = g_strdup(dirname ? dirname : "");
    if (s3_list_objects_once(d->prefix, &d->entries, &d->count, err) != 0)
    {
        g_free(d->prefix);
        g_free(d);
        return NULL;
    }
    d->pos = 0;
    d->done = 1;
    return d;
}

const char* _openslide_dir_next(struct _openslide_dir* d, GError** err)
{
    (void)err;
    if (!d || d->pos >= d->count) return NULL;
    return d->entries[d->pos++];
}

void _openslide_dir_close(struct _openslide_dir* d)
{
    if (!d) return;
    for (size_t i = 0; i < d->count; i++) g_free(d->entries[i]);
    g_free(d->entries);
    g_free(d->prefix);
    g_free(d);
}

#else /* S3 not enabled: use local filesystem implementation */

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

static void wrap_fclose(FILE* fp)
{
    fclose(fp); // ci-allow
}

G_DEFINE_AUTOPTR_CLEANUP_FUNC(FILE, wrap_fclose)

static void io_error(GError** err, const char* fmt, ...) G_GNUC_PRINTF(2, 3);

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

static FILE* do_fopen(const char* path, const char* mode, GError** err)
{
    FILE* f;

#ifdef _WIN32
    g_autofree wchar_t* path16 =
    (wchar_t*)g_utf8_to_utf16(path, -1, NULL, NULL, err);
    if (path16== NULL)
    {
        g_prefix_error(err, "Couldn't open %s: ", path);
        return NULL;
    }
    g_autofree wchar_t* mode16 =
    (wchar_t*)g_utf8_to_utf16(mode, -1, NULL, NULL, err);
    if (mode16== NULL)
    {
        g_prefix_error(err, "Bad file mode %s: ", mode);
        return NULL;
    }
f = _wfopen(path16, mode16);
    if (f== NULL)
    {
        io_error(err, "Couldn't open %s", path);
    }
#else
f = fopen(path, mode); // ci-allow
    if (f== NULL)
    {
        io_error(err, "Couldn't open %s", path);
    }
#endif

return f;
}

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
if (!FOPEN_CLOEXEC_FLAG[0])
    {
        int fd = fileno(f);
        if (fd == -1)
        {
            io_error(err, "Couldn't fileno() %s", path);
            return NULL;
        }
        long flags = fcntl(fd, F_GETFD);
        if (flags == -1)
        {
            io_error(err, "Couldn't F_GETFD %s", path);
            return NULL;
        }
        if (fcntl(fd, F_SETFD, flags | FD_CLOEXEC))
        {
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

// returns 0/NULL on EOF and 0/non-NULL on I/O error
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
                    "Short read of file %s: %"PRIu64" < %"PRIu64,
                    file->path, (uint64_t)count, (uint64_t)size);
        return false;
    }
    return true;
}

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

off_t _openslide_ftell(struct _openslide_file* file, GError** err)
{
    off_t ret = ftello(file->fp); // ci-allow
    if (ret == -1)
    {
        io_error(err, "Couldn't get offset of %s", file->path);
    }
    return ret;
}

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

void _openslide_fclose(struct _openslide_file* file)
{
    fclose(file->fp); // ci-allow
    g_free(file->path);
    g_free(file);
}

bool _openslide_fexists(const char* path, GError** err G_GNUC_UNUSED)
{
    return g_file_test(path, G_FILE_TEST_EXISTS); // ci-allow
}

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

void _openslide_dir_close(struct _openslide_dir* d)
{
    if (d->dir)
    {
        g_dir_close(d->dir);
    }
    g_free(d->path);
    g_free(d);
}
#endif
