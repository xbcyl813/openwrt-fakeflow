/* SPDX-License-Identifier: GPL-2.0-only */
#include "tcp.h"
#include "udp.h"
#include "builder.bpf.c"
static __always_inline int reserve(struct ff_interface *iface,struct ff_config *c,__u64 now) {
    __u32 slot=iface->slot;
    struct ff_budget *b=bpf_map_lookup_elem(&budgets,&slot);
    if(!b) return 0;
    int ok=0;
    bpf_spin_lock(&b->lock);
    if(!b->at) {b->tokens=(__u64)c->burst*FF_NS;b->at=now;}
    __u64 elapsed=now-b->at;
    __u64 limit=(__u64)c->burst*FF_NS, tokens=limit;
    if(c->rate && elapsed<=limit/c->rate) tokens=b->tokens+elapsed*c->rate;
    if(tokens>limit) tokens=limit;
    b->at=now;b->tokens=tokens;
    if(tokens>=(__u64)c->repeat*FF_NS) {b->tokens-=(__u64)c->repeat*FF_NS;ok=1;}
    bpf_spin_unlock(&b->lock);
    if(!ok) stat(FF_RATE_LIMITED);
    return ok;
}
/* P1-5: narrow the slot window for a flow by the first matching policy rule.
 * policy_port=0, policy_proto=0 mean "any". Result is a half-open [lo,hi)
 * inside [0,slots). Bounds beyond the published slot count are clamped. */
static __always_inline void slot_window(struct ff_config *c,__u32 proto,
                                        __u16 port,__u32 slots,__u32 *lo,__u32 *hi) {
    *lo=0;*hi=slots;
    for(int i=0;i<FF_POLICY_RULES;i++) {
        if(i>=c->policy_count) break;
        if(c->policy_port[i] && c->policy_port[i]!=port) continue;
        __u8 pp=c->policy_proto[i];
        if(pp && pp!=proto) continue;
        __u32 plo=c->policy_lo[i],phi=c->policy_hi[i];
        if(phi<=plo) continue;
        if(plo<slots) *lo=plo;
        if(phi<slots) *hi=phi;
        break;
    }
    if(*hi<=*lo) {*lo=0;*hi=slots;}
}
/* BPF calls take at most 5 register arguments; a 6th spills to the stack,
 * which the verifier rejects. Pack the trigger context (peer TTL, port,
 * protocol, direction) into one u64 so emit() stays within the convention. */
static __always_inline __u64 emit_ctx(__u32 remote_ttl,__u16 port,__u32 proto,int reverse) {
    return ((__u64)remote_ttl<<32)|((__u64)port<<16)|((__u64)(proto&0xff)<<8)|(__u64)(reverse&0xff);
}
static __noinline int emit(struct __sk_buff *skb,struct ff_interface *iface,
                           struct ff_config *c,__u64 ctx) {
    __u32 remote_ttl=(__u32)(ctx>>32);
    __u16 port=(__u16)(ctx>>16);
    __u32 proto=(__u32)((ctx>>8)&0xff);
    int reverse=(int)(ctx&0xff);
    __u64 now=bpf_ktime_get_ns();__u32 ttl=c->ttl,z=0;
    /* P0-3: fall back to a manually supplied peer TTL when the flow was seen
     * in one direction only and remote_ttl was never populated. */
    if(!remote_ttl) remote_ttl=c->manual_remote_ttl;
    if(c->estimate_hops && remote_ttl) {
        __u32 initial=remote_ttl<=64?64:remote_ttl<=128?128:255;
        __u32 hops=initial-remote_ttl;
        __u32 dynamic=hops*c->percent/100;
        if(dynamic>ttl) ttl=dynamic;
        if(ttl>=hops) {stat(FF_SKIP_NEAR);return 0;}
    } else if(!remote_ttl) stat(FF_TTL_UNKNOWN);
    if(!reserve(iface,c,now)) return 0;
    __u64 *seq=bpf_map_lookup_elem(&sequence,&z);
    if(!seq) return 0;

    /* P0-1: resolve the payload pool. P1-5 may narrow it to the slots whose
     * payload type matches the destination port. */
    __u32 udp=proto==17;
    __u32 slots=udp?c->udp_slots:c->tcp_slots;
    if(!slots) slots=1;
    if(slots>FF_SLOT_MAX) slots=FF_SLOT_MAX;
    __u32 lo=0,hi=slots;
    slot_window(c,proto,port,slots,&lo,&hi);
    __u32 span=hi-lo;
    /* Explicit nonzero bound for the verifier before any modulo. */
    if(!span) return 0;
    __u32 base=lo+(bpf_get_prandom_u32()%span);

    /* Build the request once outside the loop. Its saved_cb doubles as the
     * scratch copy of skb->cb, so no separate saved[] array is needed -- this
     * keeps emit's stack frame small enough for the 512-byte verifier limit
     * when observe()'s struct packet is live on the call stack. */
    struct ff_request r={.expires=now+FF_REQUEST_NS,.ifindex=skb->ifindex,
        .ifgen=iface->generation,.config_gen=c->generation,.mode=iface->mode,
        .reverse=reverse,.ttl=ttl};
    #pragma clang loop unroll(disable)
    for(int i=0;i<8;i++) {
        if(i>=c->repeat) break;
        if(!alive(bpf_ktime_get_ns()))break;
        stat(FF_ATTEMPT);
        /* Consecutive replicas walk the window, so one burst rotates across
         * payloads; the random base decorrelates distinct flows. */
        __u32 slot=lo+((base-lo+(__u32)i)%span);
        __u64 id=__sync_fetch_and_add(seq,1)+1;
        if(!i) {
            r.saved_cb[0]=skb->cb[0];r.saved_cb[1]=skb->cb[1];
            r.saved_cb[2]=skb->cb[2];r.saved_cb[3]=skb->cb[3];
            r.saved_cb[4]=skb->cb[4];
        }
        r.slot=slot;
        if(bpf_map_update_elem(&requests,&id,&r,BPF_NOEXIST)) {stat(FF_MAP_FAILED);continue;}
        skb->cb[0]=id;skb->cb[1]=id>>32;
        long rc=bpf_clone_redirect(skb,iface->builder,0);
        skb->cb[0]=r.saved_cb[0];skb->cb[1]=r.saved_cb[1];
        struct ff_request *result=bpf_map_lookup_elem(&requests,&id);
        if(rc) stat(FF_CLONE_FAILED);
        else if(result && result->state==3) {
            stat(FF_SUBMIT_OK);
            /* P2-6: count accepted injections per protocol and slot. */
            stat_slot((udp?FF_SLOT_MAX:0)+slot);
        }
        else if(!result || result->state!=1) stat(FF_BUILD_FAILED);
        bpf_map_delete_elem(&requests,&id);
    }
    return 0;
}
static __always_inline int observe(struct __sk_buff *skb,int in) {
    __u64 id=((__u64)skb->cb[1]<<32)|skb->cb[0];
    struct ff_request *r=bpf_map_lookup_elem(&requests,&id);
    if(r && r->state==2 && r->ifindex==skb->ifindex && !in) {
        __u32 idx=skb->ifindex;
        struct ff_interface *iface=bpf_map_lookup_elem(&interfaces,&idx);
        if(!iface || iface->generation!=r->ifgen || __sync_val_compare_and_swap(&r->state,2,3)!=2) return TC_ACT_SHOT;
        skb->cb[0]=r->saved_cb[0];skb->cb[1]=r->saved_cb[1];
        skb->cb[2]=r->saved_cb[2];skb->cb[3]=r->saved_cb[3];skb->cb[4]=r->saved_cb[4];
        stat(FF_INTERNAL);return TC_ACT_UNSPEC;
    }
    __u64 now=bpf_ktime_get_ns();
    if(!alive(now)) {stat(FF_LEASE_EXPIRED);return TC_ACT_UNSPEC;}
    struct ff_config *c=configuration();
    __u32 idx=skb->ifindex;
    struct ff_interface *iface=bpf_map_lookup_elem(&interfaces,&idx);
    if(!c || !iface) return TC_ACT_UNSPEC;
    struct packet p={};
    if(parse(skb,iface,in,&p)) {stat(FF_SKIP_LAYOUT);return TC_ACT_UNSPEC;}
    if(!remote_allowed(&p,c)) {stat(FF_SKIP_PRIVATE);return TC_ACT_UNSPEC;}
    /* P1-4: port filter runs after the private-network check. */
    if(!port_allowed(&p,c)) {stat(FF_SKIP_PORT);return TC_ACT_UNSPEC;}
    __u32 remote_ttl=0;int trigger=0;
    if(p.key.protocol==6 && c->tcp_enabled) trigger=tcp_trigger(skb,&p,c,in,now,&remote_ttl);
    else if(p.key.protocol==17 && c->udp_enabled) trigger=udp_trigger(&p,c,in,now,&remote_ttl);
    if(trigger) emit(skb,iface,c,emit_ctx(remote_ttl,p.key.remote_port,p.key.protocol,in));
    return TC_ACT_UNSPEC;
}
SEC("tc") int ff_ingress(struct __sk_buff *skb) {return observe(skb,1);}
SEC("tc") int ff_egress(struct __sk_buff *skb) {return observe(skb,0);}
char LICENSE[] SEC("license")="GPL";
