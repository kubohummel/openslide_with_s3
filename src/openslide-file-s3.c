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
 * S3 helper functions for openslide-file.c
 * This file is compiled only when S3 backend is enabled
 */

#include "openslide.h"

#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <errno.h>
#include <glib.h>
#include <stdlib.h>

#include "openslide-private.h"
#include "openslide-file-s3.h"

/* S3 helper functions - always compiled for hybrid local/S3 support */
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

static bool USE_VIRTUAL_HOST;
static bool USE_UNSIGNED_PAYLOAD;
static const char* REGION;
static const char* ENDPOINT;
static const char* BUCKET;
static const char* ACCESS_KEY;
static const char* SECRET_KEY;

/* Owned copies for values set via public setters */
static char *user_region;
static char *user_endpoint;
static char *user_bucket;
static char *user_access_key;
static char *user_secret_key;

/* File-level signing key cache (so setters can invalidate it) */
static unsigned char cached_signing_key[32];
static char cached_signing_date[9] = {0};
static GMutex signing_key_mutex;
static gsize signing_key_mutex_initialized = 0;


/* struct _openslide_file is defined in openslide-file-s3.h */

typedef struct
{
    off_t size;
    time_t saved;
} HeadCacheEntry;

static GHashTable* head_cache = NULL;
static GMutex head_cache_mutex;
static int head_cache_ttl = 60; /* seconds; override with OPENSLIDE_S3_HEAD_CACHE_TTL */

struct MemBufCtx
{
    unsigned char* data;
    size_t cap;
    size_t have;
};

typedef struct
{
    char* name;
    char* value;
} H;

/**
 * Free function for entries in the S3 HEAD metadata cache.
 *
 * This is registered as the value destroy notifier for the
 * `head_cache` hash table and simply frees the `HeadCacheEntry`
 * structure allocated for each cached URL.
 *
 * @param data Pointer to a `HeadCacheEntry` previously allocated
 *             with `g_new()` / `g_new0()`.
 */
static void head_cache_entry_free(gpointer data)
{
    g_free(data);
}

/**
 * Initialize the S3 HEAD metadata cache.
 *
 * Sets up the global `head_cache` hash table and associated
 * mutex on first use, and reads the optional
 * `OPENSLIDE_S3_HEAD_CACHE_TTL` environment variable to determine
 * how long HEAD results are cached.
 *
 * This function is thread-safe and may be called multiple times;
 * initialization is performed only once.
 */
static void init_head_cache(void)
{
    static gsize initialized = 0;
    if (g_once_init_enter(&initialized))
    {
        g_mutex_init(&head_cache_mutex);
        const char* ttl_env = g_getenv("OPENSLIDE_S3_HEAD_CACHE_TTL");
        if (ttl_env)
        {
            const long v = strtol(ttl_env, NULL, 10);
            if (v >= 0) head_cache_ttl = (int) v; /* 0 disables caching */
        }
        head_cache = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, head_cache_entry_free);
        g_once_init_leave(&initialized, 1);
    }
}

/**
 * Load S3 credentials and configuration from the environment.
 *
 * On first call, this also performs a thread-safe global
 * initialization of libcurl. Subsequent calls are cheap and
 * simply ensure that the global configuration variables
 * (region, endpoint, bucket, access key, etc.) are populated
 * from the `S3_*` environment variables.
 *
 * This function does not report errors directly; missing or
 * invalid configuration is detected later by callers such as
 * `build_https_url()` and `sign_request()`.
 */
static void load_s3_creds(void)
{
    static gsize curl_initialized = 0;

    /* Initialize curl globally once (thread-safe) */
    if (g_once_init_enter(&curl_initialized))
    {
        CURLcode code = curl_global_init(CURL_GLOBAL_DEFAULT);
        if (code != CURLE_OK)
        {
            g_critical("curl_global_init failed: %s", curl_easy_strerror(code));
        }
        g_once_init_leave(&curl_initialized, 1);
    }

    if (!ACCESS_KEY) ACCESS_KEY = getenv("S3_ACCESS_KEY_ID");
    if (!SECRET_KEY) SECRET_KEY = getenv("S3_SECRET_ACCESS_KEY");
    if (!REGION) REGION = getenv("S3_REGION");
    if (!ENDPOINT) ENDPOINT = getenv("S3_ENDPOINT");
    if (!BUCKET) BUCKET = getenv("S3_BUCKET");
    if (!USE_UNSIGNED_PAYLOAD) USE_UNSIGNED_PAYLOAD = getenv("S3_USE_UNSIGNED_PAYLOAD") != NULL;
    if (!USE_VIRTUAL_HOST) USE_VIRTUAL_HOST = getenv("S3_USE_VIRTUAL_HOST") != NULL;
}

/**
 * Convert binary data to a lower-case hexadecimal string.
 *
 * @param in  Pointer to the input buffer.
 * @param len Number of bytes in @param in to encode.
 * @param out Output buffer, which must have space for at least
 *            `2 * len + 1` bytes including the terminating NUL.
 */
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

/**
 * Compute the SHA-256 digest of a buffer and return it as hex.
 *
 * The function is implemented using either the legacy OpenSSL
 * SHA-256 API or the EVP API depending on the OpenSSL version.
 *
 * @param data Pointer to the input buffer.
 * @param len  Size of the input buffer in bytes.
 * @param out  Output buffer for the hexadecimal digest. Must be
 *             at least 65 bytes long to hold 64 hex digits plus
 *             terminating NUL.
 */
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

/**
 * Compute an HMAC-SHA256 digest.
 *
 * This helper wraps OpenSSL's `HMAC()` function and writes the
 * first 32 bytes of the result into @param out.
 *
 *
 * @param key     HMAC key buffer.
 * @param keylen  Length of @p key in bytes.
 * @param data    Input data buffer.
 * @param datalen Length of @p data in bytes.
 * @param out     Output buffer for the 32-byte HMAC result.
 */
static void hmac_sha256(const unsigned char* key, size_t keylen,
                        const unsigned char* data, size_t datalen,
                        unsigned char out[32])
{
    unsigned int olen = 0;
    unsigned char* res = HMAC(EVP_sha256(), key, (int)keylen, data, datalen, NULL, &olen);
    if (res) memcpy(out, res, 32);
}

/**
 * Derive an AWS Signature Version 4 signing key.
 *
 * Given the secret access key, an 8-character date string
 * (`YYYYMMDD`), and a service name (typically "s3"), this
 * function computes the derived signing key for use with
 * SigV4 request signing.
 *
 * @param secret  AWS secret access key.
 * @param date    Date string in `YYYYMMDD` form.
 * @param service AWS service name (e.g. "s3").
 * @param out     Output buffer for the 32-byte signing key.
 */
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

/**
 * Get (and cache) the SigV4 signing key for a particular date.
 *
 * The key is derived from the global S3 configuration and cached
 * per `YYYYMMDD` date. Calls for the same date reuse the cached
 * key, avoiding repeated HMAC computations.
 *
 * This function is thread-safe.
 *
 * @param date Date string in `YYYYMMDD` form.
 * @param out  Output buffer for the 32-byte signing key.
 */
static void get_sigv4_key(const char* date, unsigned char out[32])
{
    if (g_once_init_enter(&signing_key_mutex_initialized))
    {
        g_mutex_init(&signing_key_mutex);
        g_once_init_leave(&signing_key_mutex_initialized, 1);
    }

    g_mutex_lock(&signing_key_mutex);

    if (cached_signing_date[0] != '\0' && strcmp(cached_signing_date, date) == 0)
    {
        memcpy(out, cached_signing_key, 32);
    }
    else
    {
        derive_sigv4_key(SECRET_KEY, date, "s3", cached_signing_key);
        memcpy(cached_signing_date, date, 9);
        memcpy(out, cached_signing_key, 32);
    }

    g_mutex_unlock(&signing_key_mutex);
}

/**
 * URI-encode an S3 object key for the path component of a URL.
 *
 * Path separators ('/') are preserved, while all other characters
 * outside the unreserved set are percent-encoded.
 *
 * @param in     NUL-terminated input path string.
 * @param out    Output buffer which receives the encoded path.
 * @param outsz  Size of the output buffer in bytes.
 *
 * @return 1 on success, 0 if the output buffer is too small.
 */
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

/**
 * Build an HTTPS URL for an S3 object under the configured bucket.
 *
 * The URL is constructed using the global S3 configuration loaded
 * by `load_s3_creds()`. Depending on `S3_USE_VIRTUAL_HOST`, the
 * bucket is either encoded in the hostname or in the path.
 *
 * The returned string must be freed with `free()` or `g_free()` by
 * the caller.
 *
 * @param path Object key (path within the bucket), without a
 *             leading slash.
 *
 * @return Newly-allocated HTTPS URL string on success, or NULL if
 *         configuration is missing/invalid or memory allocation
 *         fails.
 */
char* build_https_url(const char* path)
{
    load_s3_creds();
    if (!ENDPOINT || !BUCKET)
    {
        g_warning("S3 credentials not configured: ENDPOINT=%s, BUCKET=%s, REGION=%s",
                  ENDPOINT ? ENDPOINT : "(null)",
                  BUCKET ? BUCKET : "(null)",
                  REGION ? REGION : "(null)");
        return NULL;
    }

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

/**
 * Extract the path portion (including leading slash) from an HTTPS URL.
 *
 * @param https_url Full HTTPS URL.
 *
 * @return Newly-allocated string containing the path component, or
 *         NULL if the URL does not contain a scheme separator.
 */
static char* dup_path_only(const char* https_url)
{
    const char* p = strstr(https_url, "://");
    if (!p) return NULL;
    p += 3;
    const char* slash = strchr(p, '/');
    if (!slash) return strdup("/");
    return strdup(slash);
}

/**
 * libcurl write callback that appends data into a fixed-size buffer.
 *
 * Data is copied into the `MemBufCtx` until the buffer is full;
 * any excess bytes from libcurl are silently discarded.
 *
 * @param ptr   Pointer to the received data.
 * @param size  Size of each data element.
 * @param nmemb Number of elements pointed to by @p ptr.
 * @param ud    User data; must point to a `MemBufCtx` structure.
 *
 * @return Number of bytes actually taken from @p ptr.
 */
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

/**
 * libcurl header callback used to process response headers.
 *
 * Currently this callback only looks for the `Date:` header and
 * parses it into a normalized GMT format. The result is not stored
 * globally; the callback primarily exists to enforce a predictable
 * header parsing pathway.
 *
 * @param buffer Pointer to the received header line.
 * @param size   Size of each header element.
 * @param nitems Number of elements pointed to by @p buffer.
 * @param ud     Unused user data pointer.
 *
 * @return The number of bytes in the header line.
 */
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
        strftime(p, 256, "%a, %d %b %Y %H:%M:%S GMT", &gm);
    }
    return len;
}

/**
 * Get the current time in ISO 8601 basic format.
 *
 * The function writes the date component (`YYYYMMDD`) into
 * @p date8 and returns a newly-allocated string containing the
 * full timestamp (`YYYYMMDDThhmmssZ`).
 *
 * The returned string must be freed by the caller.
 *
 * @param date8 Output buffer of at least 9 bytes which receives
 *              the 8-character date plus terminating NUL.
 *
 * @return Newly-allocated timestamp string on success, or NULL on
 *         allocation failure.
 */
static char* iso8601_now(char date8[9])
{
    time_t t = time(NULL);
    struct tm gm;
#if defined(_WIN32)
    gmtime_s(&gm, &t);
#else
    gmtime_r(&t, &gm);
#endif
    char* full = malloc(17);
    if (!full) return NULL;
    strftime(full, 17, "%Y%m%dT%H%M%SZ", &gm);
    memcpy(date8, full, 8);
    date8[8] = '\0';
    return full;
}

/**
 * Normalize whitespace within a header value.
 *
 * Leading whitespace is removed, runs of internal whitespace are
 * collapsed to single spaces, and any trailing space is stripped.
 *
 * @param s Modifiable NUL-terminated string to be normalized.
 */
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

/**
 * Append a header name/value pair to a dynamic array.
 *
 * The header name and value strings are duplicated and stored in
 * the array pointed to by @p hs. The array is grown with
 * `g_realloc()` as needed.
 *
 * @param hs      Pointer to the header array pointer.
 * @param hcount  Pointer to the current number of headers stored.
 * @param n       Header name.
 * @param v       Header value.
 *
 * @return true on success, false on out-of-memory.
 */
static bool push_header(H** hs, size_t* hcount, const char* n, const char* v)
{
    H* temp = g_realloc(*hs, (*hcount + 1) * sizeof(H));
    if (!temp)
    {
        return false;
    }
    *hs = temp;
    size_t idx = *hcount;
    (*hs)[idx].name = g_strdup(n);
    (*hs)[idx].value = g_strdup(v);
    (*hcount)++;
    return true;
}

/**
 * Construct AWS SigV4 authorization headers for an HTTP request.
 *
 * This helper signs a request to the configured S3 endpoint using
 * the current AWS credentials and returns a libcurl header list
 * containing the `Authorization` header and all headers that were
 * included in the canonical request.
 *
 * The returned list must be freed with `curl_slist_free_all()` by
 * the caller.
 *
 * @param method              HTTP method (e.g. "GET", "HEAD").
 * @param https_url           Full HTTPS URL of the request.
 * @param range_opt           Optional `Range` header value, or
 *                            NULL if no range is requested.
 * @param canonical_query_opt Optional canonical query string as
 *                            used in SigV4 canonical requests, or
 *                            NULL if there is no query component.
 *
 * @return Newly-allocated curl header list on success, or NULL if
 *         credentials are missing or memory allocation fails.
 */
static struct curl_slist* sign_request(const char* method,
                                       const char* https_url,
                                       const char* range_opt,
                                       const char* canonical_query_opt)
{
    load_s3_creds();
    if (!ACCESS_KEY || !*ACCESS_KEY || !SECRET_KEY || !*SECRET_KEY || !REGION || !*REGION || !ENDPOINT || !*ENDPOINT ||
        !BUCKET || !*BUCKET)
    {
        return NULL;
    }

    char date8[9];
    char* amz_date = iso8601_now(date8);
    if (!amz_date) return NULL;
    char* path = dup_path_only(https_url);
    if (!path)
    {
        free(amz_date);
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

    H* hs = NULL;
    size_t hcount = 0;

    push_header(&hs, &hcount, "host", host);
    push_header(&hs, &hcount, "x-amz-date", amz_date);
    push_header(&hs, &hcount, "x-amz-content-sha256", payload_hash);
    if (range_opt)
    {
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
    get_sigv4_key(date8, signing_key);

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

/**
 * Issue an HTTP HEAD request against an S3 object to determine size.
 *
 * The function may cache successful results in an in-memory hash
 * table to avoid repeated network calls. Cached entries honor the
 * TTL configured by `OPENSLIDE_S3_HEAD_CACHE_TTL`.
 *
 * @param f    OpenSlide S3-backed file handle.
 * @param size Output location for the object size in bytes on
 *             success.
 *
 * @return 0 on success, non-zero on error (including network or
 *         protocol failures).
 */
int s3_head_size(struct _openslide_file* f, off_t* size)
{
    init_head_cache();
    if (head_cache_ttl > 0)
    {
        g_mutex_lock(&head_cache_mutex);
        HeadCacheEntry* e = (HeadCacheEntry*)g_hash_table_lookup(head_cache, f->url);
        time_t now = time(NULL);
        if (e && (now - e->saved) < head_cache_ttl)
        {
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

    if (head_cache_ttl > 0)
    {
        g_mutex_lock(&head_cache_mutex);

        /* Evict expired entries to prevent unbounded growth */
        time_t now = time(NULL);
        GHashTableIter iter;
        gpointer key, value;
        g_hash_table_iter_init(&iter, head_cache);
        while (g_hash_table_iter_next(&iter, &key, &value))
        {
            HeadCacheEntry *old = value;
            if ((now - old->saved) >= head_cache_ttl)
                g_hash_table_iter_remove(&iter);
        }

        HeadCacheEntry* e = g_new(HeadCacheEntry, 1);
        e->size = *size;
        e->saved = now;
        g_hash_table_replace(head_cache, g_strdup(f->url), e);
        g_mutex_unlock(&head_cache_mutex);
        g_debug("S3 HEAD cache store: url=%s size=%" PRId64, f->url, (int64_t)*size);
    }
    return 0;
}

/**
 * Fetch a byte range from an S3 object into a caller-provided buffer.
 *
 * A signed `GET` request with a `Range` header is issued via libcurl
 * and the received data is written into @p out_buf.
 *
 * @param f        OpenSlide S3-backed file handle.
 * @param offset   Starting byte offset within the object.
 * @param out_buf  Destination buffer that will receive up to
 *                 @p buf_size bytes.
 * @param buf_size Capacity of @p out_buf in bytes.
 * @param out_len  Output location that receives the number of
 *                 bytes actually read on success.
 *
 * @return 0 on success, non-zero on error.
 */
int s3_get_range_into(struct _openslide_file* f,
                      off_t offset,
                      unsigned char* out_buf,
                      size_t buf_size,
                      size_t* out_len)
{
    *out_len = 0;
    if (!f || !f->curl || !out_buf || !buf_size) return 1;

    char range_spec[256];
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

/**
 * URI-encode a query-string component.
 *
 * All characters outside the unreserved set are percent-encoded.
 *
 * @param in     NUL-terminated input string.
 * @param out    Output buffer that receives the encoded form.
 * @param outsz  Size of the output buffer in bytes.
 *
 * @return 1 on success, 0 if the output buffer is too small.
 */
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

/**
 * Convert a full S3 key into a directory-style relative entry.
 *
 * The function strips the requested @p prefix, removes any
 * trailing slash used as a directory marker, and returns only the
 * first path component, similar to how a directory listing behaves.
 *
 * @param full   Full key as returned in the S3 XML listing.
 * @param prefix Optional prefix that was used in the list request.
 *
 * @return Newly-allocated relative entry name, or NULL if the key
 *         does not fall under the prefix or corresponds to the
 *         prefix marker itself.
 */
static char* make_relative_entry(const char* full, const char* prefix)
{
    const char* base = prefix ? prefix : "";
    size_t plen = strlen(base);

    if (plen > 0)
    {
        if (strncmp(full, base, plen) != 0)
        {
            // Not under the requested prefix
            return NULL;
        }
        full += plen;
    }

    if (*full == '\0')
    {
        // This is the "directory marker" object itself; skip
        return NULL;
    }

    size_t len = strlen(full);

    // Strip trailing '/' so "dir/" becomes "dir"
    if (len > 0 && full[len - 1] == '/')
    {
        len--;
    }

    // Only return the first path component (behave like a directory listing)
    const char* slash = memchr(full, '/', len);
    if (slash)
    {
        len = (size_t)(slash - full);
    }

    if (len == 0)
    {
        return NULL;
    }

    char* out = g_malloc(len + 1);
    memcpy(out, full, len);
    out[len] = '\0';
    return out;
}

// Helper to append an entry to a dynamic array, growing it if needed
// De-duplicates entries (O(n^2) but fine for small N)
// Returns true on success, false on OOM
static bool append_entry_to_array(char* entry, char*** keys, size_t* n, size_t* cap)
{
    // De-duplicate simple cases (small N, so O(n^2) is fine)
    for (size_t i = 0; i < *n; i++)
    {
        if (strcmp((*keys)[i], entry) == 0)
        {
            g_free(entry);
            return true;
        }
    }

    if (*n == *cap)
    {
        *cap *= 2;
        char** tmp = g_realloc(*keys, *cap * sizeof(char*));
        if (!tmp)
        {
            g_free(entry);
            return false;
        }
        *keys = tmp;
    }
    (*keys)[(*n)++] = entry;
    return true;
}

/**
 * Perform a single S3 ListObjectsV2 request and parse the results.
 *
 * This helper issues a signed `GET` request against the configured
 * bucket, using @p prefix and a delimiter of `/` to emulate a
 * directory-like listing. Both object keys and common prefixes are
 * converted into relative entry names.
 *
 * The returned array and each of its elements must be freed by the
 * caller using `g_free()`.
 *
 * @param prefix   Optional object key prefix to list under. May be
 *                 NULL to list from the bucket root.
 * @param out_keys Output location for a newly-allocated array of
 *                 entry names.
 * @param out_n    Output location for the number of entries in
 *                 @p out_keys.
 * @param err      Return location for a `GError` on failure.
 *
 * @return 0 on success, non-zero on error.
 */
int s3_list_objects_once(const char* prefix,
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

    char enc_delim[16];
    if (!uri_encode_query("/", enc_delim, sizeof enc_delim))
    {
        g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED,
                    "Delimiter encode failed");
        return 1;
    }

    char query[4096];

    snprintf(query, sizeof(query),
             "delimiter=%s&list-type=2&max-keys=1000&prefix=%s",
             enc_delim, enc_prefix);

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

    struct MemBufCtx buf = {
        .data = g_malloc(256 * 1024 + 1), // +1 for NUL
        .cap = 256 * 1024,
        .have = 0
    };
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

    // NUL-terminate the XML so we can use strstr safely
    buf.data[buf.have] = '\0';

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

    // 1) Parse <Key> entries (files)
    while (p < end)
    {
        const char* k1 = strstr(p, "<Key>");
        if (!k1) break;
        k1 += 5;
        const char* k2 = strstr(k1, "</Key>");
        if (!k2) break;

        size_t klen = (size_t)(k2 - k1);
        char* full = g_malloc(klen + 1);
        if (!full)
        {
            break; // will be treated as partial success / later error
        }
        memcpy(full, k1, klen);
        full[klen] = '\0';

        char* entry = make_relative_entry(full, prefix);
        g_free(full);

        if (entry)
        {
            if (!append_entry_to_array(entry, &keys, &n, &cap))
            {
                // OOM: bail cleanly
                for (size_t i = 0; i < n; i++) g_free(keys[i]);
                g_free(keys);
                g_free(buf.data);
                g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED, "OOM");
                return 1;
            }
        }

        p = k2 + 6;
    }

    // 2) Parse <CommonPrefixes><Prefix> entries (subdirectories)
    p = (const char*)buf.data;
    while (p < end)
    {
        const char* cp = strstr(p, "<CommonPrefixes>");
        if (!cp) break;

        const char* pr1 = strstr(cp, "<Prefix>");
        if (!pr1)
        {
            p = cp + strlen("<CommonPrefixes>");
            continue;
        }
        pr1 += 8;
        const char* pr2 = strstr(pr1, "</Prefix>");
        if (!pr2) break;

        size_t plen = (size_t)(pr2 - pr1);
        char* full = g_malloc(plen + 1);
        if (!full)
        {
            break;
        }
        memcpy(full, pr1, plen);
        full[plen] = '\0';

        char* entry = make_relative_entry(full, prefix);
        g_free(full);

        if (entry)
        {
            if (!append_entry_to_array(entry, &keys, &n, &cap))
            {
                for (size_t i = 0; i < n; i++) g_free(keys[i]);
                g_free(keys);
                g_free(buf.data);
                g_set_error(err, OPENSLIDE_ERROR, OPENSLIDE_ERROR_FAILED, "OOM");
                return 1;
            }
        }

        p = pr2 + 9;
    }

    g_free(buf.data);

    *out_keys = keys;
    *out_n = n;
    return 0;
}

/* ================================================================
 *  Public S3 configuration setters
 * ================================================================ */

static void invalidate_signing_key_cache(void)
{
    if (g_once_init_enter(&signing_key_mutex_initialized))
    {
        g_mutex_init(&signing_key_mutex);
        g_once_init_leave(&signing_key_mutex_initialized, 1);
    }
    g_mutex_lock(&signing_key_mutex);
    cached_signing_date[0] = '\0';
    g_mutex_unlock(&signing_key_mutex);
}

OPENSLIDE_PUBLIC()
void openslide_set_s3_endpoint(const char *endpoint)
{
    g_free(user_endpoint);
    user_endpoint = g_strdup(endpoint);
    ENDPOINT = user_endpoint;
}

OPENSLIDE_PUBLIC()
void openslide_set_s3_bucket(const char *bucket)
{
    g_free(user_bucket);
    user_bucket = g_strdup(bucket);
    BUCKET = user_bucket;
}

OPENSLIDE_PUBLIC()
void openslide_set_s3_region(const char *region)
{
    g_free(user_region);
    user_region = g_strdup(region);
    REGION = user_region;
    invalidate_signing_key_cache();
}

OPENSLIDE_PUBLIC()
void openslide_set_s3_credentials(const char *access_key,
                                  const char *secret_key)
{
    g_free(user_access_key);
    g_free(user_secret_key);
    user_access_key = g_strdup(access_key);
    user_secret_key = g_strdup(secret_key);
    ACCESS_KEY = user_access_key;
    SECRET_KEY = user_secret_key;
    invalidate_signing_key_cache();
}

OPENSLIDE_PUBLIC()
void openslide_set_s3_virtual_host(bool use)
{
    USE_VIRTUAL_HOST = use;
}

OPENSLIDE_PUBLIC()
void openslide_set_s3_unsigned_payload(bool use)
{
    USE_UNSIGNED_PAYLOAD = use;
}

OPENSLIDE_PUBLIC()
void openslide_set_s3_head_cache_ttl(int ttl)
{
    if (ttl >= 0)
        head_cache_ttl = ttl;
}
