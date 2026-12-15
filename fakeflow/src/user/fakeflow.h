/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef FAKEFLOW_USER_H
#define FAKEFLOW_USER_H
#include "../include/abi.h"
#include <stddef.h>
#include <net/if.h>
struct ff_device { char name[IF_NAMESIZE]; unsigned mode; };
/* P0-1: a payload source is one slot in the published pool. kind is a short
 * label used by P1-5 to build the port->slot-range policy table. */
struct ff_payload {
    char path[1024];
    char kind[16];   /* any/http/tls/sip/quic/stun/custom */
    unsigned port;   /* 0 = any; preferred remote port for this payload */
};
struct ff_options {
    struct ff_config kernel;
    struct ff_device devices[FF_INTERFACES];
    unsigned device_count, tcp_entries, udp_entries, lease;
    char tcp_payload[16], udp_payload[16];
    /* P0-1+: comma-separated rotation lists. tcp_domains drives one generated
     * HTTP/TLS template per domain; udp_sip_uris drives one SIP INVITE
     * template per URI; tcp_active/udp_active are the basenames of payload
     * files that may join the rotation pool. */
    char tcp_domains[1024], udp_sip_uris[1024], tcp_active[1024], udp_active[1024];
    char payload_dir[1024];
    struct ff_template tcp_templates[FF_SLOT_MAX], udp_templates[FF_SLOT_MAX];
    struct ff_payload tcp_payloads[FF_SLOT_MAX], udp_payloads[FF_SLOT_MAX];
};
int ff_config_read(const char *path, struct ff_options *out, char *error, size_t cap);
int ff_templates(struct ff_options *o, char *error, size_t cap);
int ff_check(const struct ff_options *o);
int ff_run(const char *path, const char *object, const char *runtime);
int ff_client(const char *runtime, const char *command);
extern const char *ff_stat_names[FF_STATS_MAX];
#endif
