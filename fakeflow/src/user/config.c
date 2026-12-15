/* SPDX-License-Identifier: GPL-2.0-only */
#include "fakeflow.h"
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* UCI-backed configuration (OpenWrt only).
 *
 * The daemon reads /etc/config/fakeflow directly; there is no secondary
 * config file or export/sync layer. Known options map onto struct ff_options.
 */
static int set_text(char *out, size_t size, const char *v, const char *where,
                    char *error, size_t cap) {
    size_t n = strlen(v);
    if (n >= size) { snprintf(error, cap, "%s: value too long", where); return -1; }
    memcpy(out, v, n + 1);
    return 0;
}
static int set_number(__u32 *out, const char *v, unsigned lo, unsigned hi,
                      const char *where, char *error, size_t cap) {
    char *end;
    errno = 0;
    if (!isdigit((unsigned char)*v)) goto bad;
    unsigned long n = strtoul(v, &end, 10);
    if (*end || errno || n < lo || n > hi) goto bad;
    *out = (__u32)n;
    return 0;
bad:
    snprintf(error, cap, "%s: expected number %u..%u", where, lo, hi);
    return -1;
}
static int set_bool(__u32 *out, const char *v, const char *where,
                    char *error, size_t cap) {
    if (!strcmp(v, "1") || !strcmp(v, "true")) { *out = 1; return 0; }
    if (!strcmp(v, "0") || !strcmp(v, "false")) { *out = 0; return 0; }
    snprintf(error, cap, "%s: expected 0/1/true/false", where);
    return -1;
}
/* Parse "443" or "1000-2000" into an inclusive port range. */
static int portrange(char *v, __u16 *lo, __u16 *hi) {
    char *dash = strchr(v, '-');
    unsigned a, b;
    if (dash) *dash = 0;
    if (!isdigit((unsigned char)*v)) return -1;
    char *e; errno = 0; a = strtoul(v, &e, 10);
    if (*e || errno || a < 1 || a > 65535) return -1;
    if (dash) {
        if (!isdigit((unsigned char)*(dash + 1))) return -1;
        errno = 0; b = strtoul(dash + 1, &e, 10);
        if (*e || errno || b < 1 || b > 65535 || b < a) return -1;
    } else b = a;
    *lo = (__u16)a; *hi = (__u16)b; return 0;
}
static int parse_range(const char *tok, __u16 *lo, __u16 *hi) {
    char buf[64];
    size_t n = strlen(tok);
    if (!n || n >= sizeof(buf)) return -1;
    memcpy(buf, tok, n + 1);
    return portrange(buf, lo, hi);
}
static int add_range(struct ff_options *o, const char *tok, const char *where,
                     char *error, size_t cap) {
    __u16 lo, hi;
    if (o->kernel.port_count >= FF_PORT_RULES) {
        snprintf(error, cap, "%s: too many port ranges (max %u)", where, FF_PORT_RULES);
        return -1;
    }
    if (parse_range(tok, &lo, &hi)) {
        snprintf(error, cap, "%s: invalid port range '%s'", where, tok);
        return -1;
    }
    o->kernel.port_lo[o->kernel.port_count] = lo;
    o->kernel.port_hi[o->kernel.port_count] = hi;
    o->kernel.port_count++;
    return 0;
}
static int parse_ranges_csv(struct ff_options *o, const char *v, const char *where,
                            char *error, size_t cap) {
    const char *p = v;
    while (isspace((unsigned char)*p)) p++;
    if (!*p) return 0;
    for (;;) {
        const char *start, *end;
        while (isspace((unsigned char)*p)) p++;
        start = p;
        while (*p && *p != ',') p++;
        end = p;
        while (end > start && isspace((unsigned char)end[-1])) end--;
        if (end == start) {
            snprintf(error, cap, "%s: empty port range item", where);
            return -1;
        }
        char tok[64];
        size_t len = (size_t)(end - start);
        if (len >= sizeof(tok)) {
            snprintf(error, cap, "%s: port range item too long", where);
            return -1;
        }
        memcpy(tok, start, len);
        tok[len] = 0;
        if (add_range(o, tok, where, error, cap)) return -1;
        if (*p != ',') break;
        p++;
    }
    return 0;
}

/* Decode one shell-like UCI word at *pp. Quoted segments concatenate like the
 * UCI config parser (e.g. 'a'\''b' -> a'b). Returns 1 on a word, 0 at EOL or
 * comment, -1 on malformed/oversized input. */
static int next_word(char **pp, char *out, size_t cap) {
    char *p = *pp;
    while (*p && isspace((unsigned char)*p)) p++;
    if (!*p || *p == '#') { *pp = p; return 0; }
    size_t n = 0;
    int ok = 1;
    while (*p && !isspace((unsigned char)*p)) {
        if (*p == '\'') {
            p++;
            while (*p && *p != '\'') {
                if (n + 1 < cap) out[n++] = *p; else ok = 0;
                p++;
            }
            if (*p != '\'') return -1;
            p++;
        } else if (*p == '"') {
            p++;
            while (*p && *p != '"') {
                if (*p == '\\' && p[1]) p++;
                if (n + 1 < cap) out[n++] = *p; else ok = 0;
                p++;
            }
            if (*p != '"') return -1;
            p++;
        } else if (*p == '\\' && p[1]) {
            p++;
            if (n + 1 < cap) out[n++] = *p; else ok = 0;
            p++;
        } else {
            if (n + 1 < cap) out[n++] = *p; else ok = 0;
            p++;
        }
    }
    out[n] = 0;
    *pp = p;
    return ok ? 1 : -1;
}

enum uci_section { SEC_IGNORE = 0, SEC_CORE, SEC_INTERFACE, SEC_LEGACY_FILTER };

int ff_config_read(const char *path, struct ff_options *o, char *error, size_t cap) {
    memset(o, 0, sizeof(*o));
    o->kernel = (struct ff_config){.tcp_enabled=1,.udp_enabled=1,.directions=3,
        .strip_tfo=1,.tcp_batches=3,.udp_packets=5,.udp_idle=30,
        .ttl=3,.repeat=2,.estimate_hops=1,.rate=1000,.burst=2000};
    o->tcp_entries = 8192; o->udp_entries = 8192; o->lease = 10;
    strcpy(o->tcp_payload, "http"); strcpy(o->udp_payload, "sip");
    strcpy(o->payload_dir, "/etc/fakeflow/payloads");

    FILE *f = fopen(path, "r");
    if (!f) { snprintf(error, cap, "%s: %s", path, strerror(errno)); return -1; }

    char line[4096], word[2048], type[64], name[128], key[128], val[2048];
    enum uci_section sec = SEC_IGNORE;
    unsigned cur_iface = 0, lineno = 0;
    int core_seen = 0, has_core_ranges = 0;
    __u16 legacy_lo[FF_PORT_RULES], legacy_hi[FF_PORT_RULES];
    unsigned legacy_count = 0;

    while (fgets(line, sizeof(line), f)) {
        lineno++;
        if (!strchr(line, '\n') && !feof(f)) {
            snprintf(error, cap, "%s: line %u too long", path, lineno);
            fclose(f);
            return -1;
        }
        char *p = line;
        int nw = next_word(&p, word, sizeof(word));
        if (nw < 0) goto malformed;
        if (!nw) continue;
        if (!strcmp(word, "package")) continue;
        if (!strcmp(word, "config")) {
            nw = next_word(&p, type, sizeof(type));
            if (nw <= 0) goto malformed;
            name[0] = 0;
            nw = next_word(&p, name, sizeof(name));
            if (nw < 0) goto malformed;
            (void)name; /* optional UCI section name is not used */
            if (!strcmp(type, "settings")) {
                sec = SEC_CORE;
                core_seen = 1;
            } else if (!strcmp(type, "interface")) {
                if (o->device_count >= FF_INTERFACES) {
                    snprintf(error, cap, "%s: too many interfaces (max %u)", path, FF_INTERFACES);
                    fclose(f);
                    return -1;
                }
                cur_iface = o->device_count++;
                memset(&o->devices[cur_iface], 0, sizeof(o->devices[cur_iface]));
                o->devices[cur_iface].mode = FF_ETHERNET;
                sec = SEC_INTERFACE;
            } else if (!strcmp(type, "port_ranges")) {
                sec = SEC_LEGACY_FILTER;
            } else {
                sec = SEC_IGNORE;
            }
            continue;
        }
        int is_list;
        if (!strcmp(word, "option")) is_list = 0;
        else if (!strcmp(word, "list")) is_list = 1;
        else goto malformed;
        if (next_word(&p, key, sizeof(key)) <= 0) goto malformed;
        if (next_word(&p, val, sizeof(val)) <= 0) goto malformed;

        if (sec == SEC_IGNORE) continue;
        if (sec == SEC_INTERFACE) {
            char where[200];
            snprintf(where, sizeof(where), "%s: option %s", path, key);
            if (!strcmp(key, "name")) {
                if (set_text(o->devices[cur_iface].name, IF_NAMESIZE, val, where, error, cap)) {
                    fclose(f);
                    return -1;
                }
            } else if (!strcmp(key, "mode")) {
                if (!strcmp(val, "ethernet")) o->devices[cur_iface].mode = FF_ETHERNET;
                else if (!strcmp(val, "l3")) o->devices[cur_iface].mode = FF_L3;
                else if (!strcmp(val, "pppoe")) o->devices[cur_iface].mode = FF_PPPOE;
                else {
                    snprintf(error, cap, "%s: invalid mode '%s'", where, val);
                    fclose(f);
                    return -1;
                }
            } else {
                snprintf(error, cap, "%s: unsupported interface option", where);
                fclose(f);
                return -1;
            }
            continue;
        }
        if (sec == SEC_LEGACY_FILTER) {
            if (strcmp(key, "range")) continue;
            __u16 lo, hi;
            if (legacy_count >= FF_PORT_RULES) {
                snprintf(error, cap, "%s: too many legacy port ranges", path);
                fclose(f);
                return -1;
            }
            if (parse_range(val, &lo, &hi)) {
                snprintf(error, cap, "%s: invalid port range '%s'", path, val);
                fclose(f);
                return -1;
            }
            legacy_lo[legacy_count] = lo;
            legacy_hi[legacy_count] = hi;
            legacy_count++;
            continue;
        }

        /* SEC_CORE */
        char where[200], keywhere[160];
        snprintf(keywhere, sizeof(keywhere), "fakeflow.core.%s", key);
        snprintf(where, sizeof(where), "%s: %s", path, keywhere);
        int rc = 1; /* unmatched unless a known option sets it */
        if (is_list) {
            if (!strcmp(key, "filter_range")) {
                has_core_ranges = 1;
                rc = add_range(o, val, where, error, cap);
            } else {
                snprintf(error, cap, "%s: unsupported list option", where);
                rc = -1;
            }
            if (rc) { fclose(f); return -1; }
            continue;
        }
#define OPT_NUM(name, field, lo, hi) \
        if (!strcmp(key, name)) rc = set_number(&(field), val, lo, hi, where, error, cap)
#define OPT_BOOL(name, field) \
        if (!strcmp(key, name)) rc = set_bool(&(field), val, where, error, cap)
#define OPT_TEXT(name, field) \
        if (!strcmp(key, name)) rc = set_text(field, sizeof(field), val, where, error, cap)
        if (!strcmp(key, "version")) rc = 0;
        OPT_BOOL("tcp_enabled", o->kernel.tcp_enabled);
        OPT_BOOL("udp_enabled", o->kernel.udp_enabled);
        if (!strcmp(key, "tcp_directions")) {
            if (!strcmp(val, "both")) { o->kernel.directions = 3; rc = 0; }
            else if (!strcmp(val, "active")) { o->kernel.directions = 1; rc = 0; }
            else if (!strcmp(val, "passive")) { o->kernel.directions = 2; rc = 0; }
            else { snprintf(error, cap, "%s: invalid value '%s'", where, val); rc = -1; }
        }
        if (!strcmp(key, "tcp_payload")) {
            if (!strcmp(val, "http") || !strcmp(val, "tls") || !strcmp(val, "https") || !strcmp(val, "custom"))
                rc = set_text(o->tcp_payload, sizeof(o->tcp_payload), val, where, error, cap);
            else { snprintf(error, cap, "%s: invalid value '%s'", where, val); rc = -1; }
        }
        if (!strcmp(key, "udp_payload")) {
            if (!strcmp(val, "sip") || !strcmp(val, "custom"))
                rc = set_text(o->udp_payload, sizeof(o->udp_payload), val, where, error, cap);
            else { snprintf(error, cap, "%s: invalid value '%s'", where, val); rc = -1; }
        }
        if (!strcmp(key, "tcp_tfo")) {
            if (!strcmp(val, "strip-syn")) { o->kernel.strip_tfo = 1; rc = 0; }
            else if (!strcmp(val, "preserve")) { o->kernel.strip_tfo = 0; rc = 0; }
            else { snprintf(error, cap, "%s: invalid value '%s'", where, val); rc = -1; }
        }
        if (!strcmp(key, "udp_trigger")) {
            if (!strcmp(val, "egress")) { o->kernel.udp_both = 0; rc = 0; }
            else if (!strcmp(val, "both")) { o->kernel.udp_both = 1; rc = 0; }
            else { snprintf(error, cap, "%s: invalid value '%s'", where, val); rc = -1; }
        }
        OPT_TEXT("tcp_domains", o->tcp_domains);
        OPT_TEXT("udp_sip_uris", o->udp_sip_uris);
        OPT_TEXT("payloads_directory", o->payload_dir);
        OPT_TEXT("payloads_tcp_active", o->tcp_active);
        OPT_TEXT("payloads_udp_active", o->udp_active);
        OPT_NUM("tcp_max_batches", o->kernel.tcp_batches, 1, 32);
        OPT_NUM("udp_initial_packets", o->kernel.udp_packets, 1, 32);
        OPT_NUM("udp_idle_timeout_seconds", o->kernel.udp_idle, 1, 3600);
        OPT_NUM("injection_ttl", o->kernel.ttl, 1, 255);
        OPT_NUM("injection_repeat", o->kernel.repeat, 1, 8);
        OPT_BOOL("injection_estimate_hops", o->kernel.estimate_hops);
        OPT_NUM("injection_dynamic_percent", o->kernel.percent, 0, 99);
        OPT_NUM("injection_max_packets_per_second", o->kernel.rate, 1, 1000000);
        OPT_NUM("injection_burst", o->kernel.burst, 1, 1000000);
        OPT_BOOL("injection_allow_private", o->kernel.allow_private);
        OPT_NUM("injection_manual_remote_ttl", o->kernel.manual_remote_ttl, 0, 255);
        if (!strcmp(key, "filter_mode")) {
            if (!strcmp(val, "off")) { o->kernel.port_mode = FF_PORT_OFF; rc = 0; }
            else if (!strcmp(val, "allow")) { o->kernel.port_mode = FF_PORT_ALLOW; rc = 0; }
            else if (!strcmp(val, "deny")) { o->kernel.port_mode = FF_PORT_DENY; rc = 0; }
            else { snprintf(error, cap, "%s: invalid value '%s'", where, val); rc = -1; }
        }
        if (!strcmp(key, "filter_ranges")) {
            has_core_ranges = 1;
            rc = parse_ranges_csv(o, val, where, error, cap);
        }
        OPT_NUM("runtime_tcp_entries", o->tcp_entries, 64, 1048576);
        OPT_NUM("runtime_udp_entries", o->udp_entries, 64, 1048576);
        OPT_NUM("runtime_lease_seconds", o->lease, 4, 60);
#undef OPT_NUM
#undef OPT_BOOL
#undef OPT_TEXT
        if (rc) {
            if (!error[0]) snprintf(error, cap, "%s: unsupported option", where);
            fclose(f);
            return -1;
        }
        continue;
    malformed:
        snprintf(error, cap, "%s: malformed UCI syntax at line %u", path, lineno);
        fclose(f);
        return -1;
    }
    if (ferror(f)) { snprintf(error, cap, "%s: read error", path); fclose(f); return -1; }
    fclose(f);

    if (!core_seen) {
        snprintf(error, cap, "%s: missing settings 'core' section", path);
        return -1;
    }
    if (!o->device_count) {
        snprintf(error, cap, "%s: at least one interface section is required", path);
        return -1;
    }
    int have_pppoe = 0, have_l3 = 0;
    for (unsigned i = 0; i < o->device_count; i++) {
        const char *n = o->devices[i].name;
        if (!*n || strspn(n, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-:") != strlen(n)) {
            snprintf(error, cap, "%s: invalid interface name '%s'", path, n);
            return -1;
        }
        for (unsigned j = 0; j < i; j++) if (!strcmp(n, o->devices[j].name)) {
            snprintf(error, cap, "%s: duplicate interface %s", path, n);
            return -1;
        }
        if (o->devices[i].mode == FF_PPPOE) have_pppoe = 1;
        if (o->devices[i].mode == FF_L3) have_l3 = 1;
    }
    if (have_pppoe && have_l3) {
        snprintf(error, cap, "%s: cannot combine l3 and physical pppoe interfaces", path);
        return -1;
    }
    if (!has_core_ranges) {
        o->kernel.port_count = legacy_count;
        for (unsigned i = 0; i < legacy_count; i++) {
            o->kernel.port_lo[i] = legacy_lo[i];
            o->kernel.port_hi[i] = legacy_hi[i];
        }
    }
    if (o->kernel.burst < o->kernel.repeat) {
        snprintf(error, cap, "%s: injection_burst must be >= injection_repeat", path);
        return -1;
    }
    return ff_templates(o, error, cap);
}
