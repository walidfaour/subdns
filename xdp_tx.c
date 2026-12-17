#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <xdp/xsk.h>
#include <linux/if_xdp.h>

enum { FRAME_SIZE=2048, FRAME_COUNT=4096, RING_SIZE=2048 };

struct dns_xdp_tx {
    struct xsk_umem *umem;
    struct xsk_socket *socket;
    struct xsk_ring_prod fill, tx;
    struct xsk_ring_cons comp;
    void *area;
    uint64_t free_offsets[FRAME_COUNT];
    uint32_t available, queued;
};

static void reclaim(struct dns_xdp_tx *h) {
    uint32_t pos, n;
    while ((n=xsk_ring_cons__peek(&h->comp, 256, &pos)) != 0) {
        for (uint32_t i=0;i<n;i++) {
            uint64_t off=*xsk_ring_cons__comp_addr(&h->comp,pos+i);
            if (off < (uint64_t)FRAME_COUNT*FRAME_SIZE && off%FRAME_SIZE==0 &&
                h->available<FRAME_COUNT)
                h->free_offsets[h->available++]=off;
        }
        xsk_ring_cons__release(&h->comp,n);
    }
}

int dns_xdp_flush(struct dns_xdp_tx *h) {
    if (!h) return -EINVAL;
    if (h->queued) {
        xsk_ring_prod__submit(&h->tx,h->queued);
        h->queued=0;
    }
    // A full TX ring can need a kick even when this call submitted nothing.
    // In particular, a saturated sender must keep polling for completions.
    if (xsk_ring_prod__needs_wakeup(&h->tx) || !h->available) {
        int rc=sendto(xsk_socket__fd(h->socket),NULL,0,MSG_DONTWAIT,NULL,0);
        if (rc<0 && errno!=EAGAIN && errno!=EWOULDBLOCK && errno!=ENOBUFS) return -errno;
    }
    reclaim(h);
    return 0;
}

int dns_xdp_drain(struct dns_xdp_tx *h, uint32_t timeout_ms) {
    if (!h) return -EINVAL;
    int rc=dns_xdp_flush(h);
    if (rc) return rc;
    struct timespec start, now;
    clock_gettime(CLOCK_MONOTONIC,&start);
    while (h->available<FRAME_COUNT) {
        // Kick any descriptors that the driver has not consumed yet.
        rc=sendto(xsk_socket__fd(h->socket),NULL,0,MSG_DONTWAIT,NULL,0);
        if (rc<0 && errno!=EAGAIN && errno!=EWOULDBLOCK && errno!=ENOBUFS) return -errno;
        reclaim(h);
        if (h->available==FRAME_COUNT) break;
        clock_gettime(CLOCK_MONOTONIC,&now);
        int64_t elapsed=(int64_t)(now.tv_sec-start.tv_sec)*1000+
            (now.tv_nsec-start.tv_nsec)/1000000;
        if (elapsed>=(int64_t)timeout_ms) return -ETIMEDOUT;
        usleep(100);
    }
    return 0;
}

int dns_xdp_send(struct dns_xdp_tx *h,const uint8_t *packet,uint32_t length) {
    if (!h || !packet || length<42 || length>FRAME_SIZE) return -EINVAL;
    reclaim(h);
    if (!h->available) {
        int rc=dns_xdp_flush(h);
        if (rc) return rc;
        if (!h->available) return -EAGAIN;
    }
    uint32_t idx;
    if (xsk_ring_prod__reserve(&h->tx,1,&idx)!=1) {
        int rc=dns_xdp_flush(h);
        if (rc) return rc;
        if (xsk_ring_prod__reserve(&h->tx,1,&idx)!=1) return -EAGAIN;
    }
    uint64_t off=h->free_offsets[--h->available];
    memcpy((uint8_t*)h->area+off,packet,length);
    struct xdp_desc *desc=xsk_ring_prod__tx_desc(&h->tx,idx);
    desc->addr=off;
    desc->len=length;
    desc->options=0;
    h->queued++;
    return 0;
}

int dns_xdp_open(const char *ifname,uint32_t queue,int zero_copy,struct dns_xdp_tx **out) {
    if (!ifname || !out) return -EINVAL;
    *out=NULL;
    struct dns_xdp_tx *h=calloc(1,sizeof(*h));
    if (!h) return -ENOMEM;
    int rc=posix_memalign(&h->area,4096,(size_t)FRAME_SIZE*FRAME_COUNT);
    if (rc) {free(h);return -rc;}
    memset(h->area,0,(size_t)FRAME_SIZE*FRAME_COUNT);
    struct xsk_umem_config uc={.fill_size=RING_SIZE,.comp_size=RING_SIZE,
        .frame_size=FRAME_SIZE,.frame_headroom=0,.flags=0};
    rc=xsk_umem__create(&h->umem,h->area,(uint64_t)FRAME_SIZE*FRAME_COUNT,
        &h->fill,&h->comp,&uc);
    if (rc) goto failed;
    struct xsk_socket_config sc={.rx_size=0,.tx_size=RING_SIZE,
        .libxdp_flags=XSK_LIBXDP_FLAGS__INHIBIT_PROG_LOAD,
        .xdp_flags=0,.bind_flags=XDP_USE_NEED_WAKEUP |
            (zero_copy ? XDP_ZEROCOPY : XDP_COPY)};
    rc=xsk_socket__create(&h->socket,ifname,queue,h->umem,NULL,&h->tx,&sc);
    if (rc) goto failed;
    for (uint32_t i=0;i<FRAME_COUNT;i++) h->free_offsets[h->available++]=(uint64_t)i*FRAME_SIZE;
    *out=h;
    return 0;
failed:
    if (h->socket) xsk_socket__delete(h->socket);
    if (h->umem) xsk_umem__delete(h->umem);
    free(h->area);free(h);
    return rc;
}

void dns_xdp_close(struct dns_xdp_tx *h) {
    if (!h) return;
    dns_xdp_flush(h);
    if (h->socket) xsk_socket__delete(h->socket);
    if (h->umem) xsk_umem__delete(h->umem);
    free(h->area);free(h);
}
