#define _GNU_SOURCE
#include <errno.h>
#include <liburing.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

enum { FRAME_SIZE=512, FRAME_COUNT=4096, RING_SIZE=2048 };

struct dns_uring_tx {
    struct io_uring ring;
    uint8_t *area;
    uint32_t free_slots[FRAME_COUNT];
    uint32_t lengths[FRAME_COUNT];
    uint64_t tokens[FRAME_COUNT];
    uint64_t failed_tokens[FRAME_COUNT];
    int32_t failed_codes[FRAME_COUNT];
    uint32_t failed_count;
    int error_overflow;
    uint32_t free_count, queued, inflight;
    int fd;
    uint64_t send_errors;
};

static void reclaim(struct dns_uring_tx *h) {
    struct io_uring_cqe *cqes[256];
    unsigned n;
    while ((n=io_uring_peek_batch_cqe(&h->ring,cqes,256))!=0) {
        for (unsigned i=0;i<n;i++) {
            uint64_t slot=io_uring_cqe_get_data64(cqes[i]);
            if (slot<FRAME_COUNT) {
                if (cqes[i]->res!=(int)h->lengths[slot]) {
                    h->send_errors++;
                    if (h->failed_count<FRAME_COUNT) {
                        uint32_t at=h->failed_count++;
                        h->failed_tokens[at]=h->tokens[slot];
                        h->failed_codes[at]=cqes[i]->res<0 ? cqes[i]->res : -EIO;
                    } else h->error_overflow=1;
                }
                if (h->free_count<FRAME_COUNT)
                    h->free_slots[h->free_count++]=(uint32_t)slot;
                else h->error_overflow=1;
            } else h->error_overflow=1;
            if (h->inflight) h->inflight--;
        }
        io_uring_cq_advance(&h->ring,n);
    }
}

int dns_uring_flush(struct dns_uring_tx *h) {
    if (!h) return -EINVAL;
    while (h->queued) {
        int rc=io_uring_submit(&h->ring);
        if (rc<0) return rc;
        if (rc==0) break;
        h->queued-=rc;
        h->inflight+=rc;
    }
    reclaim(h);
    return 0;
}

int dns_uring_send(struct dns_uring_tx *h,const uint8_t *packet,uint32_t length,
    uint64_t token) {
    if (!h || !packet || length==0 || length>FRAME_SIZE) return -EINVAL;
    reclaim(h);
    if (!h->free_count) {
        int rc=dns_uring_flush(h);
        if (rc) return rc;
        if (!h->free_count) return -EAGAIN;
    }
    struct io_uring_sqe *sqe=io_uring_get_sqe(&h->ring);
    if (!sqe) {
        int rc=dns_uring_flush(h);
        if (rc) return rc;
        sqe=io_uring_get_sqe(&h->ring);
        if (!sqe) return -EAGAIN;
    }
    uint32_t slot=h->free_slots[--h->free_count];
    h->tokens[slot]=token;
    h->lengths[slot]=length;
    uint8_t *buffer=h->area+(size_t)slot*FRAME_SIZE;
    memcpy(buffer,packet,length);
    // Let io_uring poll and retry a temporarily full send queue. Passing
    // MSG_DONTWAIT marks the request NOWAIT and completes it with EAGAIN.
    io_uring_prep_send(sqe,h->fd,buffer,length,0);
    io_uring_sqe_set_data64(sqe,slot);
    h->queued++;
    return 0;
}

int dns_uring_drain(struct dns_uring_tx *h,uint32_t timeout_ms) {
    if (!h) return -EINVAL;
    int rc=dns_uring_flush(h);
    if (rc) return rc;
    struct timespec start,now;
    clock_gettime(CLOCK_MONOTONIC,&start);
    while (h->free_count<FRAME_COUNT || h->queued) {
        rc=dns_uring_flush(h);
        if (rc) return rc;
        if (h->free_count==FRAME_COUNT && !h->queued) break;
        clock_gettime(CLOCK_MONOTONIC,&now);
        int64_t elapsed=(int64_t)(now.tv_sec-start.tv_sec)*1000+
            (now.tv_nsec-start.tv_nsec)/1000000;
        if (elapsed>=(int64_t)timeout_ms) return -ETIMEDOUT;
        struct __kernel_timespec wait={.tv_sec=0,.tv_nsec=1000000};
        struct io_uring_cqe *cqe;
        rc=io_uring_wait_cqe_timeout(&h->ring,&cqe,&wait);
        if (rc<0 && rc!=-ETIME && rc!=-EINTR) return rc;
        reclaim(h);
    }
    return 0;
}

uint64_t dns_uring_take_errors(struct dns_uring_tx *h) {
    if (!h) return 0;
    reclaim(h);
    uint64_t errors=h->send_errors;
    h->send_errors=0;
    h->failed_count=0;
    h->error_overflow=0;
    return errors;
}

int dns_uring_pop_error(struct dns_uring_tx *h,uint64_t *token,int32_t *code) {
    if (!h || !token || !code) return -EINVAL;
    reclaim(h);
    if (h->error_overflow) return -EOVERFLOW;
    if (!h->failed_count) return 0;
    uint32_t at=--h->failed_count;
    *token=h->failed_tokens[at];
    *code=h->failed_codes[at];
    if (h->send_errors) h->send_errors--;
    return 1;
}

int dns_uring_open(int fd,struct dns_uring_tx **out) {
    if (fd<0 || !out) return -EINVAL;
    *out=NULL;
    struct dns_uring_tx *h=calloc(1,sizeof(*h));
    if (!h) return -ENOMEM;
    int rc=io_uring_queue_init(RING_SIZE,&h->ring,0);
    if (rc) {free(h);return rc;}
    h->area=malloc((size_t)FRAME_SIZE*FRAME_COUNT);
    if (!h->area) {io_uring_queue_exit(&h->ring);free(h);return -ENOMEM;}
    h->fd=fd;
    for (uint32_t i=0;i<FRAME_COUNT;i++) h->free_slots[h->free_count++]=i;
    *out=h;
    return 0;
}

void dns_uring_close(struct dns_uring_tx *h) {
    if (!h) return;
    dns_uring_drain(h,5000);
    io_uring_queue_exit(&h->ring);
    free(h->area);
    free(h);
}
