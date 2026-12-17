#define _GNU_SOURCE
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <linux/if_link.h>
#include <linux/if_xdp.h>
#include <net/if.h>
#include <poll.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <xdp/xsk.h>

enum { FRAME_SIZE=2048, TX_FRAMES=4096, RX_FRAMES=2048,
       FRAME_COUNT=TX_FRAMES+RX_FRAMES, RING_SIZE=2048 };

struct dns_flow { uint32_t resolver_ip; uint16_t resolver_port,pad; };
struct dns_endpoint { uint8_t ip[4]; uint16_t port,local_port; };
struct dns_xdp_full {
    struct xsk_umem *umem;
    struct xsk_socket *socket;
    struct xsk_ring_prod fill,tx;
    struct xsk_ring_cons comp,rx;
    struct bpf_object *object;
    void *area;
    uint64_t free_tx[TX_FRAMES];
    uint32_t available,queued,queue;
    uint16_t local_ports[128];
    uint32_t port_count;
    int ifindex,attach_flags,attached,port_map,socket_map;
    uint32_t program_id;
};

static void reclaim(struct dns_xdp_full *h) {
    uint32_t pos,n;
    while ((n=xsk_ring_cons__peek(&h->comp,256,&pos))!=0) {
        for (uint32_t i=0;i<n;i++) {
            uint64_t off=*xsk_ring_cons__comp_addr(&h->comp,pos+i);
            if (off<(uint64_t)TX_FRAMES*FRAME_SIZE && off%FRAME_SIZE==0 &&
                h->available<TX_FRAMES) h->free_tx[h->available++]=off;
        }
        xsk_ring_cons__release(&h->comp,n);
    }
}

int dns_xdp_full_flush(struct dns_xdp_full *h) {
    if (!h) return -EINVAL;
    if (h->queued) {
        xsk_ring_prod__submit(&h->tx,h->queued);
        h->queued=0;
    }
    if (xsk_ring_prod__needs_wakeup(&h->tx) || !h->available) {
        int rc=sendto(xsk_socket__fd(h->socket),NULL,0,MSG_DONTWAIT,NULL,0);
        if (rc<0 && errno!=EAGAIN && errno!=EWOULDBLOCK && errno!=ENOBUFS) return -errno;
    }
    reclaim(h);
    return 0;
}

int dns_xdp_full_send(struct dns_xdp_full *h,const uint8_t *packet,uint32_t length) {
    if (!h || !packet || length<42 || length>FRAME_SIZE) return -EINVAL;
    reclaim(h);
    if (!h->available) {
        int rc=dns_xdp_full_flush(h);
        if (rc) return rc;
        if (!h->available) return -EAGAIN;
    }
    uint32_t pos;
    if (xsk_ring_prod__reserve(&h->tx,1,&pos)!=1) {
        int rc=dns_xdp_full_flush(h);
        if (rc) return rc;
        if (xsk_ring_prod__reserve(&h->tx,1,&pos)!=1) return -EAGAIN;
    }
    uint64_t off=h->free_tx[--h->available];
    memcpy((uint8_t*)h->area+off,packet,length);
    struct xdp_desc *desc=xsk_ring_prod__tx_desc(&h->tx,pos);
    desc->addr=off;desc->len=length;desc->options=0;
    h->queued++;
    return 0;
}

static uint32_t word_sum(const uint8_t *bytes,uint32_t length) {
    uint32_t sum=0;
    for (uint32_t i=0;i+1<length;i+=2)
        sum+=((uint32_t)bytes[i]<<8)|bytes[i+1];
    if (length&1) sum+=(uint32_t)bytes[length-1]<<8;
    return sum;
}

static uint16_t folded_sum(uint32_t sum) {
    while (sum>>16) sum=(sum&0xffff)+(sum>>16);
    return (uint16_t)sum;
}

// Returns zero for a malformed frame. A zero-length DNS reply is invalid, so
// the caller can count it as a rejected packet without aborting the scan.
int dns_xdp_packet_parse(const uint8_t *frame,uint32_t length,uint8_t *out,
    uint32_t capacity,uint8_t source_ip[4],uint16_t *source_port,
    uint16_t *local_port) {
    if (!frame || !out || !source_ip || !source_port || !local_port || length<42)
        return 0;
    if (frame[12]!=8 || frame[13]!=0 || frame[14]!=0x45 || frame[23]!=17)
        return 0;
    uint16_t fragment=((uint16_t)frame[20]<<8)|frame[21];
    if (fragment&0x3fff) return 0;
    uint16_t ip_length=((uint16_t)frame[16]<<8)|frame[17];
    uint16_t udp_length=((uint16_t)frame[38]<<8)|frame[39];
    if (ip_length<28 || (uint32_t)ip_length+14>length ||
        udp_length<8 || udp_length!=ip_length-20 ||
        (uint32_t)udp_length-8>capacity) return 0;
    if (folded_sum(word_sum(frame+14,20))!=0xffff) return 0;
    uint16_t udp_checksum=((uint16_t)frame[40]<<8)|frame[41];
    if (udp_checksum) {
        uint32_t sum=word_sum(frame+26,8)+17+udp_length+
            word_sum(frame+34,udp_length);
        if (folded_sum(sum)!=0xffff) return 0;
    }
    int result=(int)udp_length-8;
    memcpy(out,frame+42,(size_t)result);
    memcpy(source_ip,frame+26,4);
    *source_port=((uint16_t)frame[34]<<8)|frame[35];
    *local_port=((uint16_t)frame[36]<<8)|frame[37];
    return result;
}

int dns_xdp_full_recv(struct dns_xdp_full *h,uint8_t *out,uint32_t capacity,
    uint8_t source_ip[4],uint16_t *source_port,uint16_t *local_port) {
    if (!h || !out || !source_ip || !source_port || !local_port) return -EINVAL;
    uint32_t pos;
    if (xsk_ring_cons__peek(&h->rx,1,&pos)!=1) {
        if (xsk_ring_prod__needs_wakeup(&h->fill)) {
            struct pollfd pfd={.fd=xsk_socket__fd(h->socket),.events=POLLIN};
            poll(&pfd,1,0);
        }
        return -EAGAIN;
    }
    struct xdp_desc desc=*xsk_ring_cons__rx_desc(&h->rx,pos);
    // RX data can start after the frame base because the kernel reserves XDP
    // packet headroom. Refill needs the aligned UMEM frame address, not the
    // packet address in the RX descriptor.
    uint64_t frame_base=desc.addr&~((uint64_t)FRAME_SIZE-1);
    if (frame_base<(uint64_t)TX_FRAMES*FRAME_SIZE ||
        frame_base>=(uint64_t)FRAME_COUNT*FRAME_SIZE ||
        desc.len>FRAME_SIZE || desc.addr+desc.len>frame_base+FRAME_SIZE) {
        xsk_ring_cons__release(&h->rx,1);
        return -EIO;
    }
    // Keep ownership of the RX descriptor if no replacement FILL slot is
    // available. Releasing it first permanently loses its UMEM frame.
    uint32_t fill_pos;
    if (xsk_ring_prod__reserve(&h->fill,1,&fill_pos)!=1) return -EAGAIN;
    int result=dns_xdp_packet_parse((const uint8_t*)h->area+desc.addr,
        desc.len,out,capacity,source_ip,source_port,local_port);
    xsk_ring_cons__release(&h->rx,1);
    *xsk_ring_prod__fill_addr(&h->fill,fill_pos)=frame_base;
    xsk_ring_prod__submit(&h->fill,1);
    if (xsk_ring_prod__needs_wakeup(&h->fill)) {
        struct pollfd pfd={.fd=xsk_socket__fd(h->socket),.events=POLLIN};
        poll(&pfd,1,0);
    }
    return result;
}

int dns_xdp_full_drain(struct dns_xdp_full *h,uint32_t timeout_ms) {
    if (!h) return -EINVAL;
    int rc=dns_xdp_full_flush(h);
    if (rc) return rc;
    struct timespec start,now;
    clock_gettime(CLOCK_MONOTONIC,&start);
    while (h->available<TX_FRAMES) {
        rc=sendto(xsk_socket__fd(h->socket),NULL,0,MSG_DONTWAIT,NULL,0);
        if (rc<0 && errno!=EAGAIN && errno!=EWOULDBLOCK && errno!=ENOBUFS) return -errno;
        reclaim(h);
        if (h->available==TX_FRAMES) break;
        clock_gettime(CLOCK_MONOTONIC,&now);
        int64_t elapsed=(int64_t)(now.tv_sec-start.tv_sec)*1000+
            (now.tv_nsec-start.tv_nsec)/1000000;
        if (elapsed>=(int64_t)timeout_ms) return -ETIMEDOUT;
        usleep(100);
    }
    return 0;
}

static void clean(struct dns_xdp_full *h) {
    if (h->attached) {
        for (uint32_t i=0;i<h->port_count;i++) {
            uint16_t key=htons(h->local_ports[i]);
            bpf_map_delete_elem(h->port_map,&key);
        }
        bpf_map_delete_elem(h->socket_map,&h->queue);
        uint32_t current=0;
        if (bpf_xdp_query_id(h->ifindex,h->attach_flags,&current)==0 &&
            current==h->program_id)
            bpf_xdp_detach(h->ifindex,h->attach_flags,NULL);
    }
    if (h->object) bpf_object__close(h->object);
    if (h->socket) xsk_socket__delete(h->socket);
    if (h->umem) xsk_umem__delete(h->umem);
    free(h->area);free(h);
}

int dns_xdp_full_open(const char *ifname,uint32_t queue,int zero_copy,
    const struct dns_endpoint *endpoints,uint32_t endpoint_count,
    const uint8_t *program,size_t program_len,struct dns_xdp_full **out) {
    if (!ifname || !endpoints || !program || !out || queue>=64 ||
        !endpoint_count || endpoint_count>128) return -EINVAL;
    *out=NULL;
    struct dns_xdp_full *h=calloc(1,sizeof(*h));
    if (!h) return -ENOMEM;
    h->ifindex=if_nametoindex(ifname);
    if (!h->ifindex) {free(h);return -ENODEV;}
    h->queue=queue;
    h->attach_flags=zero_copy ? XDP_FLAGS_DRV_MODE : XDP_FLAGS_SKB_MODE;
    int rc=posix_memalign(&h->area,4096,(size_t)FRAME_SIZE*FRAME_COUNT);
    if (rc) {free(h);return -rc;}
    memset(h->area,0,(size_t)FRAME_SIZE*FRAME_COUNT);
    struct xsk_umem_config uc={.fill_size=RING_SIZE,.comp_size=RING_SIZE,
        .frame_size=FRAME_SIZE,.frame_headroom=0,.flags=0};
    rc=xsk_umem__create(&h->umem,h->area,(uint64_t)FRAME_SIZE*FRAME_COUNT,
        &h->fill,&h->comp,&uc);
    if (rc) goto failed;
    struct xsk_socket_config sc={.rx_size=RING_SIZE,.tx_size=RING_SIZE,
        .libxdp_flags=XSK_LIBXDP_FLAGS__INHIBIT_PROG_LOAD,
        .xdp_flags=h->attach_flags,.bind_flags=XDP_USE_NEED_WAKEUP |
            (zero_copy ? XDP_ZEROCOPY : XDP_COPY)};
    rc=xsk_socket__create(&h->socket,ifname,queue,h->umem,&h->rx,&h->tx,&sc);
    if (rc) goto failed;
    for (uint32_t i=0;i<TX_FRAMES;i++) h->free_tx[h->available++]=(uint64_t)i*FRAME_SIZE;
    uint32_t fill_pos;
    if (xsk_ring_prod__reserve(&h->fill,RX_FRAMES,&fill_pos)!=RX_FRAMES) {
        rc=-ENOBUFS;goto failed;
    }
    for (uint32_t i=0;i<RX_FRAMES;i++)
        *xsk_ring_prod__fill_addr(&h->fill,fill_pos+i)=(uint64_t)(TX_FRAMES+i)*FRAME_SIZE;
    xsk_ring_prod__submit(&h->fill,RX_FRAMES);
    h->object=bpf_object__open_mem(program,program_len,NULL);
    if (!h->object) {rc=errno ? -errno : -EINVAL;goto failed;}
    rc=libbpf_get_error(h->object);
    if (rc) {h->object=NULL;goto failed;}
    rc=bpf_object__load(h->object);
    if (rc) goto failed;
    struct bpf_program *prog=bpf_object__find_program_by_name(h->object,"dns_xdp_filter");
    if (!prog) {rc=-ENOENT;goto failed;}
    int prog_fd=bpf_program__fd(prog);
    h->socket_map=bpf_object__find_map_fd_by_name(h->object,"dns_sockets");
    h->port_map=bpf_object__find_map_fd_by_name(h->object,"dns_ports");
    if (h->socket_map<0 || h->port_map<0) {rc=-ENOENT;goto failed;}
    struct bpf_prog_info info={0};uint32_t info_len=sizeof(info);
    rc=bpf_obj_get_info_by_fd(prog_fd,&info,&info_len);
    if (rc) {rc=-errno;goto failed;}
    h->program_id=info.id;
    rc=bpf_xdp_attach(h->ifindex,prog_fd,h->attach_flags|XDP_FLAGS_UPDATE_IF_NOEXIST,NULL);
    if (rc) goto failed;
    h->attached=1;
    int xsk_fd=xsk_socket__fd(h->socket);
    rc=bpf_map_update_elem(h->socket_map,&queue,&xsk_fd,BPF_ANY);
    if (rc) {rc=-errno;goto failed;}
    for (uint32_t i=0;i<endpoint_count;i++) {
        uint16_t port_key=htons(endpoints[i].local_port);
        struct dns_flow flow={0};
        memcpy(&flow.resolver_ip,endpoints[i].ip,4);
        flow.resolver_port=htons(endpoints[i].port);
        rc=bpf_map_update_elem(h->port_map,&port_key,&flow,BPF_ANY);
        if (rc) {rc=-errno;goto failed;}
        h->local_ports[h->port_count++]=endpoints[i].local_port;
    }
    *out=h;
    return 0;
failed:
    clean(h);
    return rc;
}

void dns_xdp_full_close(struct dns_xdp_full *h) {
    if (!h) return;
    dns_xdp_full_drain(h,5000);
    clean(h);
}
