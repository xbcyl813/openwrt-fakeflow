/* SPDX-License-Identifier: GPL-2.0-only */
#include "fakeflow.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <dirent.h>
#include <ctype.h>
#include <sys/random.h>

static int custom(const char *path, struct ff_template *t) {
    FILE *f=fopen(path,"rb"); if(!f) return -1;
    t->len=fread(t->data,1,FF_PAYLOAD_MAX,f);
    int extra=fgetc(f), bad=ferror(f);
    fclose(f); return (!t->len || extra!=EOF || bad) ? -1 : 0;
}
static int safe_text(const char *s) {
    if(!*s) return 0;
    for(;*s;s++) if((unsigned char)*s<=32 || (unsigned char)*s>=127) return 0;
    return 1;
}
static void put16(unsigned char *p, unsigned n) {p[0]=n>>8;p[1]=n;}
static unsigned rnd(void) {
    unsigned v=0;
    /* Entropy is normally available; fall back to a counter so SIP fields
     * still differ between slots if getrandom() ever fails. */
    if(getrandom(&v,sizeof(v),0)<0) { static unsigned seed; v=++seed; }
    return v;
}

/* Split a comma-separated list, trimming spaces, into out[][]. Empty items
 * are skipped. Never writes more than max entries. */
static unsigned split_csv(const char *s,char out[][256],unsigned max) {
    unsigned n=0; const char *p=s;
    while(*p && n<max) {
        const char *q=strchr(p,',');
        size_t len=q?(size_t)(q-p):strlen(p);
        while(len && (*p==' '||*p=='\t')) {p++;len--;}
        while(len && (p[len-1]==' '||p[len-1]=='\t')) len--;
        if(len>=sizeof(out[0])) len=sizeof(out[0])-1;
        if(len) {memcpy(out[n],p,len);out[n][len]=0;n++;}
        if(!q) break;
        p=q+1;
    }
    return n;
}
static int list_contains(const char *csv,const char *name) {
    char items[FF_SLOT_MAX][256];
    unsigned n=split_csv(csv,items,FF_SLOT_MAX);
    for(unsigned i=0;i<n;i++) if(!strcmp(items[i],name)) return 1;
    return 0;
}

/* TLS ClientHello with per-slot random, SNI and a single cipher suite. */
static int tls(struct ff_template *t,const char *hostname) {
    size_t n=strlen(hostname); unsigned char *p=t->data;
    memset(t,0,sizeof(*t));
    p[0]=22;p[1]=3;p[2]=1;p[5]=1;
    p[9]=3;p[10]=3;
    if(getrandom(p+11,32,0)!=32) return -1;   /* 32B random, unique per slot */
    unsigned pos=43;
    p[pos++]=0; put16(p+pos,2);pos+=2;put16(p+pos,0xc02f);pos+=2;
    p[pos++]=1;p[pos++]=0;
    put16(p+pos,n+9);pos+=2;put16(p+pos,0);pos+=2;
    put16(p+pos,n+5);pos+=2;put16(p+pos,n+3);pos+=2;p[pos++]=0;
    put16(p+pos,n);pos+=2;memcpy(p+pos,hostname,n);pos+=n;
    put16(p+3,pos-5); p[6]=(pos-9)>>16;p[7]=(pos-9)>>8;p[8]=pos-9;
    t->len=pos;return 0;
}
/* Build one generated HTTP/TLS variant for a single disguised domain. Each
 * domain becomes its own rotation slot, so the domain list is the rotation
 * list for HTTP/HTTPS payloads. */
static int generated(struct ff_template *t,const char *type,const char *domain) {
    if(!*domain || !safe_text(domain) || strlen(domain)>=250) return -1;
    if(!strcmp(type,"http")) {
        memset(t,0,sizeof(*t));
        int n=snprintf((char*)t->data,FF_PAYLOAD_MAX,
            "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",domain);
        if(n<0 || n>=FF_PAYLOAD_MAX) return -1;
        t->len=n;return 0;
    }
    if(!strcmp(type,"tls") || !strcmp(type,"https")) return tls(t,domain);
    return -1;
}
/* SIP INVITE. branch/tag/Call-ID and the SDP session id are randomized per
 * slot (the fakesip approach); lengths therefore vary slightly as well. */
static int sip(struct ff_template *t,const char *uri) {
    char branch[24],tag[16],callid[48],sess[16];
    snprintf(branch,sizeof(branch),"%08x%08x",rnd(),rnd());
    snprintf(tag,sizeof(tag),"%08x",rnd());
    snprintf(callid,sizeof(callid),"%08x%08x@example.com",rnd(),rnd());
    snprintf(sess,sizeof(sess),"%u",rnd()%1000000u);
    char body[256];
    int bl=snprintf(body,sizeof(body),
        "v=0\r\no=- %s %s IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\n"
        "t=0 0\r\nm=audio 49170 RTP/AVP 0\r\n",sess,sess);
    if(bl<0 || bl>=(int)sizeof(body)) return -1;
    int n=snprintf((char*)t->data,FF_PAYLOAD_MAX,
        "INVITE %s SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK%s\r\n"
        "Max-Forwards: 70\r\nFrom: <sip:caller@192.0.2.1>;tag=%s\r\nTo: <%s>\r\n"
        "Call-ID: %s\r\nCSeq: 1 INVITE\r\nContact: <sip:caller@192.0.2.1>\r\n"
        "Content-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s",uri,branch,tag,uri,callid,bl,body);
    if(n<0 || n>=FF_PAYLOAD_MAX) return -1;
    t->len=n;
    return 0;
}
/* P1-5: classify a payload by file name and leading bytes. */
static const char *detect_kind(const char *path,const struct ff_template *t) {
    char base[128]; const char *slash=strrchr(path,'/');
    /* Explicit clamp: avoid -Wformat-truncation without losing filename tail. */
    const char *bname=slash?slash+1:path;
    size_t blen=strlen(bname);
    if(blen>=sizeof(base)) blen=sizeof(base)-1;
    memcpy(base,bname,blen); base[blen]=0;
    if(strstr(base,"quic")) return "quic";
    if(strstr(base,"stun")) return "stun";
    if(strstr(base,"tls")) return "tls";
    if(strstr(base,"sip")) return "sip";
    const unsigned char *d=t->data; __u32 n=t->len;
    if(n>=5 && d[0]==22 && d[1]==3) return "tls";
    if(n>=5 && (d[0]=='G'||d[0]=='P'||d[0]=='H')) return "http";
    if(n>=4 && d[0]==0xc3) return "quic";
    if(n>=20 && d[0]==0x00 && d[1]==0x01 && d[4]==0x21) return "stun";
    if(n>=6 && !memcmp(d,"INVITE",6)) return "sip";
    return "custom";
}
static unsigned kind_port(const char *kind) {
    if(!strcmp(kind,"tls")||!strcmp(kind,"http")||!strcmp(kind,"quic")) return 443;
    if(!strcmp(kind,"sip")) return 5060;
    if(!strcmp(kind,"stun")) return 3478;
    return 0;
}

/* P1-5: turn the collected payload ports into policy rules. Slots are grouped
 * by port so every candidate for a destination port stays in one rotatable
 * window. Slots with port=0 (kind "custom") are left out of the policy and
 * remain reachable via the default full-pool window when no rule matches. */
static void build_policy(struct ff_options *o) {
    struct ff_config *c=&o->kernel;
    unsigned n=0;
    for(int udp=0;udp<2 && n<FF_POLICY_RULES;udp++) {
        unsigned count=udp?c->udp_slots:c->tcp_slots;
        struct ff_payload *pl=udp?o->udp_payloads:o->tcp_payloads;
        /* Reorder slots so equal ports are contiguous, carrying the template
         * alongside the metadata. Stable within the same port. */
        struct ff_template tp[FF_SLOT_MAX];
        struct ff_payload pm[FF_SLOT_MAX];
        unsigned m=0;
        for(unsigned pass=0;pass<2;pass++)
            for(unsigned i=0;i<count;i++)
                if((pass==0 && pl[i].port) || (pass==1 && !pl[i].port)) {
                    tp[m]=udp?o->udp_templates[i]:o->tcp_templates[i];
                    pm[m]=pl[i];m++;
                }
        memcpy(udp?o->udp_templates:o->tcp_templates,tp,sizeof(tp));
        memcpy(pl,pm,sizeof(pm));
        for(unsigned i=0;i<m && n<FF_POLICY_RULES;) {
            if(!pl[i].port) {i++;continue;}
            unsigned port=pl[i].port,lo=i,hi=i+1;
            while(hi<m && pl[hi].port==port) hi++;
            if(n<FF_POLICY_RULES) {
                c->policy_port[n]=port;
                c->policy_proto[n]=udp?17:6;
                c->policy_lo[n]=(__u8)lo;
                c->policy_hi[n]=(__u8)hi;
                n++;
            }
            i=hi;
        }
    }
    c->policy_count=n;
}
int ff_templates(struct ff_options *o,char *error,size_t cap) {
    memset(o->tcp_templates,0,sizeof(o->tcp_templates));
    memset(o->udp_templates,0,sizeof(o->udp_templates));
    memset(o->tcp_payloads,0,sizeof(o->tcp_payloads));
    memset(o->udp_payloads,0,sizeof(o->udp_payloads));
    o->kernel.tcp_slots=0; o->kernel.udp_slots=0;
    o->kernel.policy_count=0;

    /* TCP: HTTP/HTTPS rotates across the configured domain list. "custom"
     * adds no generated slot and relies solely on activated payload files. */
    if(strcmp(o->tcp_payload,"custom")) {
        char domains[FF_SLOT_MAX][256];
        unsigned nd=split_csv(o->tcp_domains,domains,FF_SLOT_MAX);
        if(!nd) {
            snprintf(error,cap,"TCP domain rotation list is empty; add at least one disguised domain");
            return -1;
        }
        for(unsigned i=0;i<nd;i++) {
            if(generated(&o->tcp_templates[i],o->tcp_payload,domains[i])) {
                snprintf(error,cap,"invalid payload type or disguised domain in domains list");return -1;
            }
            /* normalize "https" alias to tls for the P1-5 port policy */
            const char *kind=!strcmp(o->tcp_payload,"https")?"tls":o->tcp_payload;
            strcpy(o->tcp_payloads[i].kind,kind);
            o->tcp_payloads[i].port=kind_port(kind);
        }
        o->kernel.tcp_slots=nd;
    }

    /* UDP: SIP payload rotates across the configured URI list. "custom"
     * adds no generated slot and relies solely on activated payload files. */
    if(strcmp(o->udp_payload,"custom")) {
        if(strcmp(o->udp_payload,"sip")) {
            snprintf(error,cap,"invalid UDP payload type");return -1;
        }
        char uris[FF_SLOT_MAX][256];
        unsigned nu=split_csv(o->udp_sip_uris,uris,FF_SLOT_MAX);
        if(!nu) {
            snprintf(error,cap,"UDP SIP URI rotation list is empty; add at least one SIP URI");
            return -1;
        }
        for(unsigned i=0;i<nu;i++) {
            if(!safe_text(uris[i]) || strncmp(uris[i],"sip:",4)) {
                snprintf(error,cap,"invalid SIP URI in sip_uris list");return -1;
            }
            if(sip(&o->udp_templates[i],uris[i])) {
                snprintf(error,cap,"invalid SIP URI");return -1;
            }
            strcpy(o->udp_payloads[i].kind,"sip");
            o->udp_payloads[i].port=kind_port("sip");
        }
        o->kernel.udp_slots=nu;
    }

    /* Load binary payloads from the directory, but only the ones the user
     * explicitly activated. Files named tcp-*.bin / udp-*.bin /
     * preset_quic_*.bin / preset_stun_*.bin matching the capture/mock output. */
    if(*o->payload_dir) {
        DIR *dir=opendir(o->payload_dir);
        if(dir) {
            struct dirent *de;
            while((de=readdir(dir))) {
                const char *name=de->d_name;
                int udp=0; size_t len=strlen(name);
                if(len<5 || strcmp(name+len-4,".bin")) continue;
                if(!strncmp(name,"tcp-",4)) udp=0;
                else if(!strncmp(name,"udp-",4) ||
                        !strncmp(name,"preset_quic_",12) ||
                        !strncmp(name,"preset_stun_",12)) udp=1;
                else continue;
                /* Activation gate: only checked payloads join rotation. */
                if(!list_contains(udp?o->udp_active:o->tcp_active,name)) continue;
                struct ff_template tmp;
                char path[1200];
                snprintf(path,sizeof(path),"%s/%s",o->payload_dir,name);
                if(custom(path,&tmp)) continue;
                struct ff_template *dst=udp?o->udp_templates:o->tcp_templates;
                struct ff_payload *pl=udp?o->udp_payloads:o->tcp_payloads;
                unsigned *count=udp?&o->kernel.udp_slots:&o->kernel.tcp_slots;
                if(*count>=FF_SLOT_MAX) continue;
                dst[*count]=tmp;
                /* path[] may be longer than the diagnostic-only copy; clamp
                 * explicitly so no bytes are lost silently. */
                size_t plen=strlen(path);
                if(plen>=sizeof(pl[*count].path)) plen=sizeof(pl[*count].path)-1;
                memcpy(pl[*count].path,path,plen);
                pl[*count].path[plen]=0;
                strcpy(pl[*count].kind,detect_kind(path,&tmp));
                pl[*count].port=kind_port(pl[*count].kind);
                (*count)++;
            }
            closedir(dir);
        }
    }
    if(!o->kernel.tcp_slots || !o->kernel.udp_slots) {
        snprintf(error,cap,"custom payload type requires at least one activated payload file in %s",o->payload_dir);
        return -1;
    }
    build_policy(o);
    return 0;
}
