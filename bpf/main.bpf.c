#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

#define TC_ACT_OK      0
#define TC_ACT_SHOT    2
#define ETH_P_IP       0x0800

#define MAX_LABELS 50
#define MAX_LABEL_LENGTH 64
#define MAX_DOMAIN_LENGTH 254

struct dns_event {
    __u32 pid;
    char domain[MAX_DOMAIN_LENGTH];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 16); // 64KB buffer
} rb SEC(".maps");

SEC("tc")
int cls_main(struct __sk_buff *skb) {
    void *data_end = (void *)(long)skb->data_end;
    void *data     = (void *)(long)skb->data;

    // Ethernet Header
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return TC_ACT_OK;
    if (eth->h_proto != bpf_htons(ETH_P_IP)) return TC_ACT_OK;

    // IP Header
    struct iphdr *ip = data + sizeof(struct ethhdr);
    if ((void *)(ip + 1) > data_end) return TC_ACT_OK;
    if (ip->protocol != IPPROTO_UDP) return TC_ACT_OK;

    // UDP Header
    struct udphdr *udp = (void *)ip + (ip->ihl * 4);
    if ((void *)(udp + 1) > data_end) return TC_ACT_OK;
    if (udp->dest != bpf_htons(53)) return TC_ACT_OK;

    // DNS Header (12 bytes)
    void *dns_header = (void *)(udp + 1);
    if (dns_header + 12 > data_end) return TC_ACT_OK;

    // Check question count
    __u16 *dns_header_qcount = (dns_header + 4);
    __u16 question_count = bpf_ntohs(*dns_header_qcount);
    if (question_count != 1) return TC_ACT_OK;

    // Domain Name (QNAME) starts here!
    unsigned char *query = dns_header + 12;
    if ((void *)query + 1 > data_end) return TC_ACT_OK;
    
    uint8_t *curr = query;
    uint8_t dom_len = 0;

    #pragma unroll
    for (uint8_t i = 0; i < MAX_DOMAIN_LENGTH; i++) {
        if ((void *)(curr + i) >= data_end) return TC_ACT_OK;
        
        if (curr[i] == 0) {
            dom_len = i;
            break;
        }
    }
    if (dom_len == 0 || dom_len > MAX_DOMAIN_LENGTH) return TC_ACT_OK;

    struct dns_event* event = bpf_ringbuf_reserve(&rb, sizeof(struct dns_event), 0);
    if (!event) return TC_ACT_OK;

    for (int i = 0; i < MAX_DOMAIN_LENGTH; i++) {
        if (i >= dom_len) break;
        if ((void *)(query + i) >= data_end) break;
        
        event->domain[i] = query[i];
    }

    struct task_struct *task;
    u32 pid = 0;

    task = (struct task_struct *)bpf_get_current_task();
    if (task)
        pid = BPF_CORE_READ(task, tgid);

    event->pid = pid;

    bpf_ringbuf_submit(event, 0);

    return TC_ACT_OK;
}